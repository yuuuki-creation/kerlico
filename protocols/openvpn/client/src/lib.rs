use std::{io, sync::Arc, time::Duration};

use kerlico_openvpn::{Carrier, Session, TcpCarrier};
use kerlico_outbound::connect_system_tcp;
use kerlico_shared::{ClientEntry, DataPlane, OpenError, Packet, PeerAddr, PlaneFault, Settings};

#[cfg(unix)]
pub const CLIENT: ClientEntry = ClientEntry::TunnelWithTun(connect, run_tun);
#[cfg(not(unix))]
pub const CLIENT: ClientEntry = ClientEntry::Tunnel(connect);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn connect(peer: &PeerAddr, settings: &Settings) -> Result<Box<dyn DataPlane>, OpenError> {
    Ok(Box::new(OpenvpnPlane(Some(open(peer, settings)?))))
}

fn open(peer: &PeerAddr, settings: &Settings) -> Result<Session, OpenError> {
    if settings.keys().any(|key| {
        !matches!(
            key,
            "ca" | "certificate" | "privateKey" | "serverName" | "transport"
        )
    }) {
        return Err(OpenError::Settings);
    }
    let tls = kerlico_openvpn::client_tls(
        settings.text("ca")?,
        settings.text("certificate")?,
        settings.text("privateKey")?,
    )
    .map_err(|_| OpenError::Settings)?;
    let server_name = settings.optional_text("serverName")?.unwrap_or(peer.host());
    if !matches!(settings.optional_text("transport")?, None | Some("tcp")) {
        return Err(OpenError::Settings);
    }
    let carrier: Box<dyn Carrier> = Box::new(
        connect_system_tcp(peer.host(), peer.port(), CONNECT_TIMEOUT)
            .and_then(TcpCarrier::new)
            .map_err(|_| OpenError::Transport)?,
    );
    kerlico_openvpn::client(carrier, Arc::new(tls), server_name).map_err(|error| {
        eprintln!("OpenVPN: {error}");
        OpenError::Transport
    })
}

struct OpenvpnPlane(Option<Session>);

impl OpenvpnPlane {
    fn exchange<T>(
        &mut self,
        operation: impl FnOnce(&mut Session) -> io::Result<T>,
    ) -> Result<T, PlaneFault> {
        let session = self.0.as_mut().ok_or(PlaneFault::Closed)?;
        let result = operation(session).map_err(fault);
        if matches!(result, Err(PlaneFault::Closed)) {
            self.0 = None;
        }
        result
    }
}

impl DataPlane for OpenvpnPlane {
    fn send(&mut self, packet: Packet) -> Result<(), PlaneFault> {
        self.exchange(|session| session.send(packet.as_bytes()))
    }

    fn recv(&mut self) -> Result<Packet, PlaneFault> {
        let packet = self.exchange(Session::receive)?.ok_or(PlaneFault::Again)?;
        Packet::from_ip_packet(packet).map_err(|_| PlaneFault::Transport)
    }
}

fn fault(error: io::Error) -> PlaneFault {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => PlaneFault::Again,
        // The carrier translates a normal receive timeout to Ok(None). A timeout
        // propagated by Session is a session deadline.
        io::ErrorKind::TimedOut
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

#[cfg(unix)]
fn run_tun(peer: &PeerAddr, settings: &Settings, interface: &str) -> Result<(), OpenError> {
    let mut session = open(peer, settings)?;
    let tunnel = session.tunnel();
    let result = (|| -> io::Result<()> {
        let destination = if cfg!(target_os = "macos") {
            tunnel.gateway
        } else {
            None
        };
        let device = tun_rs::DeviceBuilder::new()
            .name(interface)
            .mtu(tunnel.mtu)
            .ipv4(tunnel.address, tunnel.netmask, destination)
            .enable(true)
            .build_sync()?;
        device.set_nonblocking(true)?;
        let mut input = vec![0; usize::from(tunnel.mtu) + 1];
        loop {
            for _ in 0..64 {
                match device.recv(&mut input) {
                    Ok(0) => return Ok(()),
                    Ok(n) if n <= usize::from(tunnel.mtu) => session.send(&input[..n])?,
                    Ok(_) => continue,
                    Err(error) if kerlico_openvpn::retry(&error) => break,
                    Err(error) => return Err(error),
                }
            }
            if let Some(packet) = session.receive()? {
                match device.send(&packet) {
                    Ok(n) if n == packet.len() => {}
                    Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                    Err(error) if kerlico_openvpn::retry(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    })();
    result.map_err(|error| {
        eprintln!("OpenVPN TUN: {error}");
        OpenError::Transport
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    type Frame = io::Result<Option<Vec<u8>>>;

    struct Queue {
        tx: mpsc::Sender<Frame>,
        rx: mpsc::Receiver<Frame>,
        stall: Arc<AtomicBool>,
    }

    impl Carrier for Queue {
        fn ipv6(&self) -> bool { false }
        fn send(&mut self, frame: &[u8]) -> io::Result<()> {
            if self.stall.swap(false, Ordering::AcqRel) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.tx.send(Ok(Some(frame.to_vec()))).map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
        fn receive(&mut self) -> Frame {
            self.rx.recv_timeout(Duration::from_secs(3)).map_err(|_| io::ErrorKind::TimedOut)?
        }
    }

    struct Fixture {
        plane: OpenvpnPlane,
        server: Session,
        input: mpsc::Sender<Frame>,
        stall: Arc<AtomicBool>,
    }

    fn connected() -> io::Result<Fixture> {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.pem();
        let key = identity.key_pair.serialize_pem();
        let server_tls = kerlico_openvpn::server_tls(&cert, &cert, &key)?;
        let client_tls = kerlico_openvpn::client_tls(&cert, &cert, &key)?;
        let (up, requests) = mpsc::channel();
        let (input, replies) = mpsc::channel();
        let server = Queue { tx: input.clone(), rx: requests, stall: Arc::default() };
        let worker = std::thread::spawn(move || {
            kerlico_openvpn::server(Box::new(server), Arc::new(server_tls), |_| {
                Ok(kerlico_openvpn::Tunnel {
                    address: "10.8.0.2".parse().unwrap(),
                    netmask: "255.255.255.0".parse().unwrap(),
                    gateway: Some("10.8.0.1".parse().unwrap()),
                    mtu: 1400,
                    peer_id: 1,
                })
            })
        });
        let stall = Arc::new(AtomicBool::new(false));
        let queue = Queue { tx: up, rx: replies, stall: stall.clone() };
        let client = kerlico_openvpn::client(Box::new(queue), Arc::new(client_tls), "localhost")?;
        let server = worker.join().unwrap()?;
        Ok(Fixture { plane: OpenvpnPlane(Some(client)), server, input, stall })
    }

    fn packet(len: u16) -> Packet {
        let mut data = vec![0; usize::from(len)];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&len.to_be_bytes());
        Packet::from_ip_packet(data).unwrap()
    }

    #[test]
    fn terminal_receive_releases_carrier_and_stops_both_directions() -> io::Result<()> {
        for kind in [io::ErrorKind::ConnectionAborted, io::ErrorKind::TimedOut] {
            let mut f = connected()?;
            f.input.send(Err(kind.into())).unwrap();
            assert_eq!(f.plane.recv(), Err(PlaneFault::Closed));
            assert_eq!(f.plane.send(packet(20)), Err(PlaneFault::Closed));
            assert!(f.input.send(Ok(None)).is_err());
            assert_eq!(f.plane.recv(), Err(PlaneFault::Closed));
        }
        Ok(())
    }

    #[test]
    fn terminal_send_releases_the_receive_side() -> io::Result<()> {
        let mut f = connected()?;
        drop(f.server);
        assert_eq!(f.plane.send(packet(20)), Err(PlaneFault::Closed));
        assert!(f.input.send(Ok(None)).is_err());
        assert_eq!(f.plane.recv(), Err(PlaneFault::Closed));
        Ok(())
    }

    #[test]
    fn temporary_stalls_and_local_mtu_errors_allow_later_packets() -> io::Result<()> {
        let mut f = connected()?;
        f.input.send(Ok(None)).unwrap();
        assert_eq!(f.plane.recv(), Err(PlaneFault::Again));
        assert_eq!(f.plane.send(packet(1401)), Err(PlaneFault::Transport));
        f.stall.store(true, Ordering::Release);
        assert_eq!(f.plane.send(packet(20)), Err(PlaneFault::Again));
        assert_eq!(f.plane.send(packet(20)), Ok(()));
        f.server.send(packet(24).as_bytes())?;
        assert_eq!(f.plane.recv(), Ok(packet(24)));
        Ok(())
    }
    #[test]
    fn only_the_tcp_carrier_is_accepted() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.pem();
        let key = identity.key_pair.serialize_pem();
        let peer = PeerAddr::parse("127.0.0.1:1194").unwrap();
        let mut settings = Settings::default();
        settings.insert_text("ca", &cert);
        settings.insert_text("certificate", &cert);
        settings.insert_text("privateKey", &key);
        settings.insert_text("transport", "udp");
        assert!(matches!(open(&peer, &settings), Err(OpenError::Settings)));
        settings.insert_text("transport", "tcp");
        settings.insert_text("udpClientReceiveBuffer", "1");
        assert!(matches!(open(&peer, &settings), Err(OpenError::Settings)));
    }

}
