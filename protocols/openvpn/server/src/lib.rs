use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use ipnet::Ipv4Net;
use kerlico_openvpn::{Carrier, Session, TcpCarrier, Tunnel, FRAME_BATCH, POLL};
#[cfg(target_os = "linux")]
use kerlico_openvpn::SocketRegistration;
use kerlico_shared::dispatch;
use kerlico_shared::{
    Accept, Destination, Handoff, InboundStream, ListenAddr, NodeTag, OpenError, PlaneFault,
    Settings, Transport, UserEmail,
};
use kerlico_wg::{Incoming, PeerId, Pipe, Protocol, Stack};
use socket2::{Domain, Socket, Type};

const MAX_SESSIONS: usize = 64;
const MAX_FLOWS: usize = 128;

struct Config {
    tag: NodeTag,
    tls: Arc<rustls::ServerConfig>,
    subnet: Ipv4Net,
    mtu: u16,
    users: Mutex<HashMap<UserEmail, Arc<User>>>,
    stopped: AtomicBool,
    next_peer: AtomicU32,
    ready: dispatch::SyncSender<Pending>,
}

struct User {
    email: UserEmail,
    fingerprint: [u8; 32],
    address: Ipv4Addr,
    revoked: AtomicBool,
    generation: AtomicU64,
}

impl User {
    fn live(&self, generation: u64) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == generation
    }
}

struct Pending {
    user: Arc<User>,
    generation: u64,
    incoming: Incoming,
    #[cfg(target_os = "linux")]
    registration: Option<SocketRegistration>,
}

impl Pending {
    fn into_handoff(self, tag: &NodeTag) -> Option<Handoff> {
        let incoming = self.incoming;
        // A reconnect may supersede the peer before its worker drops the stack.
        if !self.user.live(self.generation) || incoming.pipe.is_closed() {
            return None;
        }
        let transport = match incoming.protocol {
            Protocol::Tcp => Transport::Tcp,
            Protocol::Udp => Transport::Udp,
        };
        let destination = Destination::new(
            incoming.target.ip().to_string(),
            incoming.target.port(),
            transport,
        )
        .ok()?;
        let mut handoff = Handoff::new(
            tag.clone(),
            self.user.email.clone(),
            destination,
            Box::new(Flow {
                user: self.user,
                generation: self.generation,
                pipe: incoming.pipe,
                #[cfg(target_os = "linux")]
                native: self.registration.map(|registry| (registry, incoming.endpoint)),
            }),
        );
        handoff.set_peer(incoming.endpoint);
        Some(handoff)
    }
}

struct Node {
    config: Arc<Config>,
    ready: mpsc::Receiver<Pending>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.config.stopped.store(true, Ordering::Release);
    }
}

impl Accept for Node {
    fn add_user(&mut self, email: &UserEmail, settings: &Settings) -> Result<(), OpenError> {
        if settings
            .keys()
            .any(|key| !matches!(key, "certificateSha256" | "address"))
        {
            return Err(OpenError::Settings);
        }
        let mut fingerprint = [0; 32];
        hex::decode_to_slice(settings.text("certificateSha256")?, &mut fingerprint)
            .map_err(|_| OpenError::Settings)?;
        let address: Ipv4Addr = settings
            .text("address")?
            .parse()
            .map_err(|_| OpenError::Settings)?;
        let net = self.config.subnet;
        if !net.contains(&address)
            || [net.addr(), net.network(), net.broadcast()].contains(&address)
        {
            return Err(OpenError::Settings);
        }
        let mut users = self.config.users.lock().expect("OpenVPN users");
        if users.contains_key(email)
            || users
                .values()
                .any(|user| user.address == address || user.fingerprint == fingerprint)
        {
            return Err(OpenError::Settings);
        }
        users.insert(
            email.clone(),
            Arc::new(User {
                email: email.clone(),
                fingerprint,
                address,
                revoked: AtomicBool::new(false),
                generation: AtomicU64::new(0),
            }),
        );
        Ok(())
    }

    fn remove_user(&mut self, email: &UserEmail) -> Result<(), OpenError> {
        let mut users = self.config.users.lock().expect("OpenVPN users");
        let user = users.remove(email).ok_or(OpenError::Settings)?;
        user.revoked.store(true, Ordering::Release);
        Ok(())
    }

    fn accept(&mut self) -> Result<Handoff, OpenError> {
        loop {
            let pending = self.ready.try_recv().map_err(|error| match error {
                mpsc::TryRecvError::Empty => OpenError::Again,
                mpsc::TryRecvError::Disconnected => OpenError::Transport,
            })?;
            if let Some(handoff) = pending.into_handoff(&self.config.tag) {
                return Ok(handoff);
            }
        }
    }
}

pub fn listen(
    tag: &NodeTag,
    bind: &ListenAddr,
    settings: &Settings,
) -> Result<Box<dyn Accept>, OpenError> {
    if settings.keys().any(|key| {
        !matches!(
            key,
            "ca" | "certificate" | "privateKey" | "subnet" | "transport" | "mtu"
        )
    }) {
        return Err(OpenError::Settings);
    }
    let tls = kerlico_openvpn::server_tls(
        settings.text("ca")?,
        settings.text("certificate")?,
        settings.text("privateKey")?,
    )
    .map_err(|_| OpenError::Settings)?;
    let subnet: Ipv4Net = settings
        .text("subnet")?
        .parse()
        .map_err(|_| OpenError::Settings)?;
    if !(1..=30).contains(&subnet.prefix_len())
        || subnet.addr().is_multicast()
        || subnet.addr() == subnet.network()
        || subnet.addr() == subnet.broadcast()
    {
        return Err(OpenError::Settings);
    }
    let mtu: u16 = settings
        .optional_text("mtu")?
        .unwrap_or("1400")
        .parse()
        .map_err(|_| OpenError::Settings)?;
    if !(576..=1500).contains(&mtu) {
        return Err(OpenError::Settings);
    }
    if !matches!(settings.optional_text("transport")?, None | Some("tcp")) {
        return Err(OpenError::Settings);
    }
    let (ready, receive) = dispatch::sync_channel(256, settings.dispatch_wake());
    let config = Arc::new(Config {
        tag: tag.clone(),
        tls: Arc::new(tls),
        subnet,
        mtu,
        users: Mutex::new(HashMap::new()),
        stopped: AtomicBool::new(false),
        next_peer: AtomicU32::new(0),
        ready,
    });
    let addr = bind.socket_addr();
    let socket = bind_socket(addr).map_err(|_| OpenError::Transport)?;
    socket.listen(128).map_err(|_| OpenError::Transport)?;
    socket
        .set_nonblocking(true)
        .map_err(|_| OpenError::Transport)?;
    let listener_config = Arc::clone(&config);
    let listener: TcpListener = socket.into();
    std::thread::Builder::new()
        .name("openvpn-listener".into())
        .spawn(move || tcp_node(listener, listener_config))
        .map_err(|_| OpenError::Transport)?;
    Ok(Box::new(Node {
        config,
        ready: receive,
    }))
}

fn bind_socket(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn tcp_node(listener: TcpListener, config: Arc<Config>) {
    let mut workers = Vec::<std::thread::JoinHandle<()>>::new();
    while !config.stopped.load(Ordering::Acquire) {
        workers.retain(|worker| !worker.is_finished());
        match listener.accept() {
            Ok((socket, addr)) => {
                if workers.len() >= MAX_SESSIONS {
                    drop(socket);
                    std::thread::sleep(POLL);
                    continue;
                }
                let Ok(mut carrier) = socket
                    .set_nonblocking(false)
                    .and_then(|_| TcpCarrier::new(socket))
                else {
                    continue;
                };
                let Ok(wake) = carrier.enable_wake() else {
                    continue;
                };
                #[cfg(target_os = "linux")]
                let registration = carrier.registration();
                let config = config.clone();
                if let Ok(worker) = std::thread::Builder::new()
                    .name("openvpn-peer".into())
                    .spawn(move || {
                        if let Ok(mut peer) =
                            Peer::establish(
                                Box::new(carrier), addr, &config, wake,
                                #[cfg(target_os = "linux")]
                                registration,
                            )
                        {
                            if peer.activate() {
                                while peer.live() && peer.drive(&config).is_ok() {}
                            }
                        }
                    })
                {
                    workers.push(worker);
                }
            }
            Err(error) if kerlico_openvpn::retry(&error) => std::thread::sleep(POLL),
            Err(_) => break,
        }
    }
}

struct NodeCarrier {
    inner: Box<dyn Carrier>,
    config: Arc<Config>,
}

impl Carrier for NodeCarrier {
    fn ipv6(&self) -> bool {
        self.inner.ipv6()
    }
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.inner.send(frame)
    }
    fn send_batch(&mut self, frames: &[Vec<u8>]) -> io::Result<()> {
        self.inner.send_batch(frames)
    }
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.config.stopped.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.inner.receive()
    }

    fn receive_ready(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.inner.receive_ready()
    }
}

struct Peer {
    session: Session,
    stack: Stack,
    user: Arc<User>,
    generation: u64,
    addr: SocketAddr,
    packets: Vec<Vec<u8>>,
    #[cfg(target_os = "linux")]
    registration: Option<SocketRegistration>,
    #[cfg(target_os = "linux")]
    ready_peers: Vec<SocketAddr>,
}

impl Peer {
    fn establish(
        carrier: Box<dyn Carrier>,
        addr: SocketAddr,
        config: &Arc<Config>,
        wake: impl Fn() + Send + Sync + 'static,
        #[cfg(target_os = "linux")] registration: Option<SocketRegistration>,
    ) -> io::Result<Self> {
        let carrier = Box::new(NodeCarrier {
            inner: carrier,
            config: config.clone(),
        });
        let mut user = None;
        let session = kerlico_openvpn::server(
            carrier,
            config.tls.clone(),
            |certificate| {
                let fingerprint = kerlico_openvpn::fingerprint(certificate);
                let users = config.users.lock().expect("OpenVPN users");
                let account = users
                    .values()
                    .find(|user| user.fingerprint == fingerprint)
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                let peer_id = config.next_peer.fetch_add(1, Ordering::Relaxed) % 0xff_ffff;
                user = Some(account.clone());
                Ok(Tunnel {
                    address: account.address,
                    netmask: config.subnet.netmask(),
                    gateway: Some(config.subnet.addr()),
                    mtu: config.mtu,
                    peer_id,
                })
            },
        )?;
        let user = user.expect("authenticated OpenVPN account");
        let mut stack = Stack::with_limits(usize::from(config.mtu), MAX_FLOWS, MAX_FLOWS)?;
        stack.enable_tcp_nodelay();
        stack.enable_tcp_cubic();
        stack.set_tcp_buffers(128 * 1024, 128 * 1024);
        stack.set_wake(wake);
        Ok(Self {
            session,
            stack,
            user,
            generation: 0,
            addr,
            packets: Vec::with_capacity(FRAME_BATCH),
            #[cfg(target_os = "linux")]
            registration,
            #[cfg(target_os = "linux")]
            ready_peers: Vec::new(),
        })
    }

    // Certificate authentication precedes key negotiation and PUSH. Activate
    // only a finished session accepted by the owner of this carrier.
    fn activate(&mut self) -> bool {
        if self.user.revoked.load(Ordering::Acquire) {
            return false;
        }
        self.generation = self.user.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.live()
    }

    fn live(&self) -> bool {
        self.user.live(self.generation)
    }

    fn drive(&mut self, config: &Config) -> io::Result<()> {
        let Self {
            session,
            stack,
            user,
            generation,
            addr,
            packets,
            #[cfg(target_os = "linux")]
            registration,
            #[cfg(target_os = "linux")]
            ready_peers,
        } = self;
        let source = user.address.octets();
        let live = || user.live(*generation);
        let offer = |incoming: Incoming| {
            if !live() {
                return;
            }
            let _ = config.ready.try_send(Pending {
                user: user.clone(),
                generation: *generation,
                #[cfg(target_os = "linux")]
                registration: registration
                    .as_ref()
                    .filter(|_| incoming.protocol == Protocol::Udp)
                    .cloned(),
                incoming,
            });
        };
        let receive = |packet: Vec<u8>| {
            // The carrier may have blocked while the account was removed
            // or a new session took over. Existing routes bypass Pending.
            if live()
                && packet.first().is_some_and(|byte| byte >> 4 == 4)
                && packet.get(12..16) == Some(&source)
            {
                if let Some(incoming) = stack.receive_owned(PeerId::SINGLE, *addr, packet) {
                    offer(incoming);
                }
            }
        };
        session.receive_batch(FRAME_BATCH, receive)?;
        if !live() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        #[cfg(target_os = "linux")]
        let native_ready = registration.as_ref().is_some_and(|registry| {
            registry.take_datagram_peers(ready_peers);
            !ready_peers.is_empty()
        });
        #[cfg(not(target_os = "linux"))]
        let native_ready = false;
        let mut flush = |packets: &mut Vec<Vec<u8>>| {
            if !live() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            session.send_batch(packets)?;
            packets.clear();
            Ok(())
        };
        let mut sent = Ok(());
        let emit = |_, packet| {
            if sent.is_ok() {
                packets.push(packet);
                if packets.len() == FRAME_BATCH {
                    sent = flush(packets);
                }
            }
        };
        stack.poll_with_udp(native_ready, offer, emit);
        sent?;
        flush(packets)
    }
}

struct Flow {
    user: Arc<User>,
    generation: u64,
    pipe: Pipe,
    #[cfg(target_os = "linux")]
    native: Option<(SocketRegistration, SocketAddr)>,
}

impl Flow {
    fn require_live(&self) -> Result<(), PlaneFault> {
        if self.user.live(self.generation) {
            Ok(())
        } else {
            Err(PlaneFault::Closed)
        }
    }
}

impl InboundStream for Flow {
    fn check_datagram(&self) -> Result<(), PlaneFault> {
        self.require_live()?;
        if self.pipe.is_closed() { Err(PlaneFault::Closed) } else { Ok(()) }
    }

    #[cfg(target_os = "linux")]
    fn connected_datagrams(&self) -> bool {
        self.native.is_some()
    }

    #[cfg(target_os = "linux")]
    fn attach_datagrams(
        &self,
        mut relay: Box<dyn kerlico_shared::ConnectedDatagrams>,
    ) -> Result<(), PlaneFault> {
        self.check_datagram()?;
        let (registration, peer) = self.native.as_ref().ok_or(PlaneFault::Transport)?;
        let interest = registration
            .add_datagram(relay.descriptor(), *peer)
            .map_err(fault)?;
        self.require_live()?;
        let user = self.user.clone();
        let generation = self.generation;
        self.pipe
            .install_udp_driver(Box::new(move |packets, receive, reply| {
                if !user.live(generation) {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                if !packets.is_empty() {
                    interest.note_datagram_requests(packets.len());
                }
                let mut replies = 0;
                let result = relay.drive(
                    packets,
                    receive.filter(|_| interest.take_ready()),
                    &mut |packet| {
                        if !user.live(generation) {
                            return false;
                        }
                        replies += 1;
                        reply(packet)
                    },
                );
                if replies != 0 {
                    interest.note_datagram_replies(replies);
                }
                result
            }))
            .map_err(fault)
    }

    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        self.require_live()?;
        let result = self.pipe.read_for(buf, POLL);
        self.require_live()?;
        result.map_err(fault)
    }
    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        self.require_live()?;
        let result = self.pipe.write_for(buf, POLL);
        self.require_live()?;
        result.map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => PlaneFault::Again, // Oversized UDP packet.
            _ => fault(error),
        })
    }
    fn finish_to_user(&self) -> Result<bool, PlaneFault> {
        self.require_live()?;
        Ok(self.pipe.finish())
    }
    fn report_connect(&self, connected: Result<(), OpenError>) -> Result<(), PlaneFault> {
        if connected.is_err() {
            self.pipe.abort();
        }
        self.require_live()
    }
}

fn fault(error: io::Error) -> PlaneFault {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PlaneFault::Again,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::UnexpectedEof => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(port: u8) -> [u8; 28] {
        [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0xae, 0xce, 10, 0, 0, 2, 192, 0, 2, 1,
            4, 210, 0, port, 0, 8, 0, 0,
        ]
    }

    fn test_node() -> io::Result<(Node, String, String)> {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.pem();
        let key = identity.key_pair.serialize_pem();
        let user = Arc::new(User {
            email: UserEmail::parse("alice").unwrap(),
            fingerprint: kerlico_openvpn::fingerprint(identity.cert.der()),
            address: Ipv4Addr::new(10, 0, 0, 2),
            revoked: AtomicBool::new(false),
            generation: AtomicU64::new(0),
        });
        let (ready, receive) = dispatch::sync_channel(8, None);
        let config = Arc::new(Config {
            tag: NodeTag::parse("vpn").unwrap(),
            tls: Arc::new(kerlico_openvpn::server_tls(&cert, &cert, &key)?),
            subnet: "10.0.0.1/24".parse().unwrap(),
            mtu: 1400,
            users: Mutex::new(HashMap::from([(user.email.clone(), user)])),
            stopped: AtomicBool::new(false),
            next_peer: AtomicU32::new(0),
            ready,
        });
        Ok((Node { config, ready: receive }, cert, key))
    }

    #[test]
    fn invalidation_during_receive_stops_existing_datagram_routes() -> io::Result<()> {
        // Cross two frame queues for a real TLS exchange. Change the account
        // exactly as the server's blocking carrier read returns the next packet.
        struct CarrierQueue {
            send: mpsc::Sender<Vec<u8>>,
            receive: mpsc::Receiver<Vec<u8>>,
            change: Option<(Arc<User>, bool)>,
        }
        impl Carrier for CarrierQueue {
            fn ipv6(&self) -> bool { false }
            fn send(&mut self, frame: &[u8]) -> io::Result<()> {
                self.send.send(frame.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe.into())
            }
            fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
                let frame = self.receive.recv_timeout(std::time::Duration::from_secs(3))
                    .map_err(|_| io::ErrorKind::TimedOut)?;
                if frame.first().is_some_and(|opcode| opcode >> 3 == 9) {
                    if let Some((user, remove)) = self.change.take() {
                        if remove {
                            user.revoked.store(true, Ordering::Release);
                        } else {
                            user.generation.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                }
                Ok(Some(frame))
            }
        }

        for remove in [true, false] {
            let (node, cert, key) = test_node()?;
            let user = node.config.users.lock().unwrap().values().next().unwrap().clone();
            let (up, incoming) = mpsc::channel();
            let (down, outgoing) = mpsc::channel();
            let server = CarrierQueue { receive: incoming, send: down, change: Some((user, remove)) };
            let client = CarrierQueue { receive: outgoing, send: up, change: None };
            let tls = kerlico_openvpn::client_tls(&cert, &cert, &key)?;
            let connect = std::thread::spawn(move || {
                kerlico_openvpn::client(Box::new(client), Arc::new(tls), "localhost")
            });
            let addr = "127.0.0.1:1194".parse().unwrap();
            let mut peer = Peer::establish(
                Box::new(server), addr, &node.config, || {},
                #[cfg(target_os = "linux")]
                None,
            )?;
            assert!(peer.activate());
            let mut session = connect.join().unwrap()?;
            let initial = peer.stack.receive(PeerId::SINGLE, addr, &packet(53)).unwrap();
            let count = Arc::new(AtomicU32::new(0));
            let captured = count.clone();
            initial.pipe.install_udp_driver(Box::new(move |requests, _, _| {
                captured.fetch_add(requests.len() as u32, Ordering::Relaxed);
                requests.clear();
                Ok(())
            }))?;
            drop(initial);
            peer.stack.poll_udp(false, |_, _| unreachable!());
            assert_eq!(count.load(Ordering::Relaxed), 1);
            session.send(&packet(53))?;
            // The client's final control acknowledgments may precede the data.
            let result = loop {
                let result = peer.drive(&node.config);
                if !peer.live() || result.is_err() {
                    break result;
                }
            };
            assert!(!peer.live());
            assert_eq!(count.load(Ordering::Relaxed), 1);
            assert!(result.is_err());
        }
        Ok(())
    }

    #[test]
    fn queued_handoffs_require_the_current_openvpn_session() -> io::Result<()> {
        let tag = NodeTag::parse("vpn").unwrap();
        let user = Arc::new(User {
            email: UserEmail::parse("alice").unwrap(),
            fingerprint: [7; 32],
            address: Ipv4Addr::new(10, 0, 0, 2),
            revoked: AtomicBool::new(false),
            generation: AtomicU64::new(1),
        });
        let mut stack = Stack::new(1280)?;
        let peer = "127.0.0.1:1194".parse().unwrap();
        let mut offer = |port: u8| {
            // Vary the UDP destination port across flows in the same stack.
            Pending {
                user: user.clone(),
                generation: user.generation.load(Ordering::Acquire),
                incoming: stack.receive(PeerId::SINGLE, peer, &packet(port)).unwrap(),
                #[cfg(target_os = "linux")]
                registration: None,
            }
        };
        let old = offer(53);
        let mut sniffed = offer(52).into_handoff(&tag).unwrap();
        assert_eq!(sniffed.read_into_prefix(&mut [0]), Ok(0));
        user.generation.fetch_add(1, Ordering::AcqRel);
        assert!(old.into_handoff(&tag).is_none());
        assert_eq!(sniffed.stream().read_from_user(&mut [0]), Err(PlaneFault::Closed));
        let current = offer(54).into_handoff(&tag).unwrap();
        assert_eq!(current.peer(), Some(peer));
        assert_eq!(current.user(), &user.email);
        let revoked = offer(55);
        user.revoked.store(true, Ordering::Release);
        assert!(revoked.into_handoff(&tag).is_none());
        let delivered = current.stream();
        assert_eq!(delivered.read_from_user(&mut [0]), Err(PlaneFault::Closed));
        assert_eq!(delivered.write_to_user(b"late"), Err(PlaneFault::Closed));
        Ok(())
    }
    #[test]
    fn only_the_tcp_carrier_is_accepted() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.pem();
        let key = identity.key_pair.serialize_pem();
        let bind = ListenAddr::v4(Ipv4Addr::LOCALHOST, 9).unwrap();
        let mut settings = Settings::default();
        settings.insert_text("ca", &cert);
        settings.insert_text("certificate", &cert);
        settings.insert_text("privateKey", &key);
        settings.insert_text("subnet", "10.8.0.1/24");
        settings.insert_text("transport", "udp");
        assert!(matches!(
            listen(&NodeTag::parse("vpn").unwrap(), &bind, &settings),
            Err(OpenError::Settings)
        ));
        settings.insert_text("transport", "tcp");
        settings.insert_text("udpClientReceiveBuffer", "1");
        assert!(matches!(
            listen(&NodeTag::parse("vpn").unwrap(), &bind, &settings),
            Err(OpenError::Settings)
        ));
    }

}
