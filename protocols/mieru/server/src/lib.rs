use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use kerlico_mieru::{Account, Conn, Ready, ServerAccounts, ServerHandle};
use kerlico_shared::dispatch;
use kerlico_shared::{
    Accept, Destination, Handoff, InboundStream, ListenAddr, NodeTag, OpenError, PlaneFault,
    Settings, Transport, UserEmail,
};
use socket2::{Domain, Protocol, Socket, Type};

struct User {
    email: UserEmail,
    account: Account,
}

enum Underlay {
    Tcp,
    Udp,
}

struct Plan {
    underlay: Underlay,
    ports: Vec<u16>,
    mtu: u16,
}

pub struct MieruInbound {
    tag: NodeTag,
    users: BTreeMap<String, User>,
    accounts: ServerAccounts,
    /// Kept so the session queue stays open after the worker threads are the other senders.
    #[allow(dead_code)]
    ready_tx: dispatch::Sender<Ready>,
    ready_rx: Receiver<Ready>,
    control: Arc<Control>,
    listeners: Vec<thread::JoinHandle<()>>,
}

struct Control {
    closed: AtomicBool,
    connections: Mutex<Vec<ServerHandle>>,
}

impl Control {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for connection in self.connections.lock().expect("连接句柄").drain(..) {
            connection.close();
        }
    }
}

impl Drop for MieruInbound {
    fn drop(&mut self) {
        self.control.close();
        for task in self.listeners.drain(..) {
            let _ = task.join();
        }
    }
}

impl Accept for MieruInbound {
    fn add_user(&mut self, email: &UserEmail, account: &Settings) -> Result<(), OpenError> {
        let username = account
            .optional_text("username")?
            .unwrap_or(email.as_str())
            .to_string();
        let password = account.text("password")?.to_string();
        if username.is_empty()
            || password.is_empty()
            || self
                .users
                .get(&username)
                .is_some_and(|user| &user.email != email)
        {
            return Err(OpenError::Settings);
        }
        self.users.retain(|_, user| &user.email != email);
        self.users.insert(
            username.clone(),
            User {
                email: email.clone(),
                account: Account { username, password },
            },
        );
        self.publish();
        Ok(())
    }

    fn remove_user(&mut self, email: &UserEmail) -> Result<(), OpenError> {
        let key = self
            .users
            .iter()
            .find(|(_, user)| &user.email == email)
            .map(|(key, _)| key.clone());
        let Some(key) = key else {
            return Err(OpenError::Settings);
        };
        self.users.remove(&key);
        self.publish();
        Ok(())
    }

    fn accept(&mut self) -> Result<Handoff, OpenError> {
        loop {
            match self.ready_rx.try_recv() {
                Ok(ready) => {
                    if let Ok(handoff) = self.handoff(ready) {
                        return Ok(handoff);
                    }
                }
                Err(TryRecvError::Empty) => return Err(OpenError::Again),
                Err(TryRecvError::Disconnected) => return Err(OpenError::Transport),
            }
        }
    }
}

impl MieruInbound {
    fn publish(&self) {
        let accounts = self
            .users
            .values()
            .map(|user| user.account.clone())
            .collect();
        self.accounts.replace(accounts);
    }

    fn handoff(&self, ready: Ready) -> Result<Handoff, OpenError> {
        if !ready.conn.account_is_current() || (ready.udp && !ready.conn.datagram_is_open()) {
            return Err(OpenError::Settings);
        }
        let email = self
            .users
            .get(&ready.username)
            .map(|user| user.email.clone())
            .ok_or(OpenError::Settings)?;
        let transport = if ready.udp {
            Transport::Udp
        } else {
            Transport::Tcp
        };
        let destination = Destination::new(ready.target.host, ready.target.port, transport)
            .map_err(|_| OpenError::Settings)?;
        let datagrams = ready.conn.datagram_session().cloned();
        let mut handoff = Handoff::new(
            self.tag.clone(),
            email,
            destination,
            Box::new(Stream(Some(ready.conn), Mutex::new(VecDeque::new()))),
        );
        if ready.udp {
            handoff.set_peer(ready.peer);
        }
        if let Some(datagrams) = datagrams {
            handoff.set_datagram_session(datagrams);
        }
        Ok(handoff)
    }
}

struct Stream(Option<Conn>, Mutex<VecDeque<u8>>);

const READ_WAIT: Duration = Duration::from_millis(200);

impl InboundStream for Stream {
    fn check_datagram(&self) -> Result<(), PlaneFault> {
        if self.0.as_ref().is_some_and(Conn::datagram_is_open) {
            Ok(())
        } else {
            Err(PlaneFault::Closed)
        }
    }

    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.read_for(buf, READ_WAIT).map_err(map_io)
    }

    /// A stream session gives the copy loop its whole queue, so the bytes reach the exit
    /// without a copy into the loop's buffer.
    fn read_from_user_to(
        &self,
        buf: &mut [u8],
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<usize, PlaneFault> {
        let mut spare = self.1.lock().expect("spare");
        let Some(read) = self.0.as_ref().ok_or(PlaneFault::Closed)?.read_queued_for(&mut spare, READ_WAIT) else {
            drop(spare);
            let n = self.read_from_user(buf)?;
            sink(&buf[..n]);
            return Ok(n);
        };
        let n = read.map_err(map_io)?;
        let (front, back) = spare.as_slices();
        sink(front);
        if !back.is_empty() {
            sink(back);
        }
        spare.clear();
        Ok(n)
    }

    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.write_user(buf).map_err(map_io)?;
        Ok(buf.len())
    }

    fn write_datagram_to_user(&self, buf: &[u8], source: SocketAddr) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.write_datagram(source, buf).map_err(map_io)?;
        Ok(buf.len())
    }

    fn take_async_tcp(&mut self) -> Result<Option<kerlico_shared::AsyncTcp>, PlaneFault> {
        if self.0.as_ref().is_some_and(Conn::supports_async) {
            Ok(Some(self.0.take().expect("native mieru flow").into_async()))
        } else { Ok(None) }
    }
}

fn map_io(error: std::io::Error) -> PlaneFault {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => PlaneFault::Again,
        // The engine reports a close that arrived short of its announced
        // sequence as ConnectionReset. That flow was truncated, not ended:
        // surface it as a transport fault instead of a clean close.
        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

pub fn listen(
    tag: &NodeTag,
    bind: &ListenAddr,
    settings: &Settings,
) -> Result<Box<dyn Accept>, OpenError> {
    let plan = plan(bind, settings)?;
    let accounts = ServerAccounts::default();
    let (ready_tx, ready_rx) = dispatch::channel(settings.dispatch_wake());
    let control = Arc::new(Control {
        closed: AtomicBool::new(false),
        connections: Mutex::new(Vec::new()),
    });
    let mut listeners = Vec::new();
    enum Bound {
        Tcp(TcpListener),
        Udp(UdpSocket),
    }
    let mut bound = Vec::new();
    // 完整绑定成功后才启动；后续端口失败不会遗留已启动的监听器。
    for port in plan.ports {
        let addr = with_port(*bind, port);
        match plan.underlay {
            Underlay::Tcp => {
                let listener = bind_tcp(addr).map_err(|_| OpenError::Transport)?;
                listener
                    .set_nonblocking(true)
                    .map_err(|_| OpenError::Transport)?;
                bound.push(Bound::Tcp(listener));
            }
            Underlay::Udp => {
                let socket = bind_udp(addr).map_err(|_| OpenError::Transport)?;
                bound.push(Bound::Udp(socket));
            }
        }
    }
    for socket in bound {
        match socket {
            Bound::Tcp(listener) => {
                let accounts = accounts.clone();
                let ready = ready_tx.clone();
                let control = Arc::clone(&control);
                listeners.push(thread::spawn(move || {
                    accept_loop(listener, accounts, ready, plan.mtu, control)
                }));
            }
            Bound::Udp(socket) => {
                match accounts.serve_udp(socket, plan.mtu, ready_tx.clone()) {
                    Ok(handle) => control.connections.lock().expect("连接句柄").push(handle),
                    Err(_) => {
                        control.close();
                        for task in listeners {
                            let _ = task.join();
                        }
                        return Err(OpenError::Transport);
                    }
                }
            }
        }
    }
    Ok(Box::new(MieruInbound {
        tag: tag.clone(),
        users: BTreeMap::new(),
        accounts,
        ready_tx,
        ready_rx,
        control,
        listeners,
    }))
}

fn accept_loop(
    listener: TcpListener,
    accounts: ServerAccounts,
    ready: dispatch::Sender<Ready>,
    mtu: u16,
    control: Arc<Control>,
) {
    while !control.closed.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((tcp, peer)) => {
                let mut connections = control.connections.lock().expect("连接句柄");
                if control.closed.load(Ordering::Acquire) {
                    break;
                }
                connections.retain(|connection| !connection.is_closed());
                if connections.len() >= 1024 {
                    continue;
                }
                if let Ok(handle) = accounts.serve_tcp(tcp, peer, mtu, ready.clone())
                {
                    connections.push(handle);
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn plan(bind: &ListenAddr, settings: &Settings) -> Result<Plan, OpenError> {
    let port = bind.socket_addr().port();
    if port < 1025 {
        return Err(OpenError::Settings);
    }
    let underlay = match settings.optional_text("transport")? {
        None | Some("TCP") => Underlay::Tcp,
        Some("UDP") => Underlay::Udp,
        Some(_) => return Err(OpenError::Settings),
    };
    let ports = match settings.optional_text("portRange")? {
        None => vec![port],
        Some(text) => parse_range(text, port)?,
    };
    let mtu = match settings.optional_text("mtu")? {
        None => 1400,
        Some(text) => {
            let mtu = text.parse::<u16>().map_err(|_| OpenError::Settings)?;
            if !(1280..=1400).contains(&mtu) {
                return Err(OpenError::Settings);
            }
            mtu
        }
    };
    Ok(Plan {
        underlay,
        ports,
        mtu,
    })
}

fn parse_range(text: &str, port: u16) -> Result<Vec<u16>, OpenError> {
    let (start, end) = text.split_once('-').ok_or(OpenError::Settings)?;
    if start.is_empty()
        || end.is_empty()
        || !start.bytes().all(|byte| byte.is_ascii_digit())
        || !end.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(OpenError::Settings);
    }
    let start = start.parse::<u16>().map_err(|_| OpenError::Settings)?;
    let end = end.parse::<u16>().map_err(|_| OpenError::Settings)?;
    if start < 1025 || end < start || port < start || port > end {
        return Err(OpenError::Settings);
    }
    Ok((start..=end).collect())
}

fn with_port(bind: ListenAddr, port: u16) -> SocketAddr {
    let mut addr = bind.socket_addr();
    addr.set_port(port);
    addr
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = stream_socket(addr)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(TcpListener::from(socket))
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = match addr {
        SocketAddr::V4(_) => Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?,
        SocketAddr::V6(_) => {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_only_v6(true)?;
            socket
        }
    };
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    Ok(UdpSocket::from(socket))
}

fn stream_socket(addr: SocketAddr) -> std::io::Result<Socket> {
    match addr {
        SocketAddr::V4(_) => Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)),
        SocketAddr::V6(_) => {
            let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
            socket.set_only_v6(true)?;
            Ok(socket)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_node() -> std::io::Result<(MieruInbound, SocketAddr)> {
        let (ready_tx, ready_rx) = dispatch::channel(None);
        let node = MieruInbound {
            tag: NodeTag::parse("mieru").unwrap(),
            users: BTreeMap::new(),
            accounts: ServerAccounts::default(),
            ready_tx,
            ready_rx,
            control: Arc::new(Control {
                closed: AtomicBool::new(false),
                connections: Mutex::new(Vec::new()),
            }),
            listeners: Vec::new(),
        };
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let peer = socket.local_addr()?;
        let handle = node.accounts.serve_udp(socket, 1400, node.ready_tx.clone())?;
        node.control.connections.lock().unwrap().push(handle);
        Ok((node, peer))
    }

    #[test]
    fn closed_udp_session_discards_pending_queued_and_sniffed_datagrams() -> std::io::Result<()> {
        let (mut node, peer) = udp_node()?;
        let email = UserEmail::parse("alice").unwrap();
        let mut settings = Settings::default();
        settings.insert_text("username", "alice");
        settings.insert_text("password", "secret");
        node.add_user(&email, &settings).unwrap();
        let account = Account { username: "alice".into(), password: "secret".into() };
        let client = kerlico_mieru::associate(peer, &account, true)?;
        let open = |port, packet: &[u8]| {
            client.send_to("192.0.2.1", port, packet).unwrap();
            node.ready_rx.recv_timeout(Duration::from_secs(5)).unwrap()
        };
        let mut sniffed = node.handoff(open(53, b"")).unwrap();
        let mut buf = [0; 8];
        assert_eq!(sniffed.read_into_prefix(&mut buf), Ok(0));
        let queued = node.handoff(open(54, b"queued")).unwrap().stream();
        let pending = open(55, b"pending");
        assert!(node.ready_tx.send(pending).is_ok());

        node.control.connections.lock().unwrap()[0].close();
        assert_eq!(sniffed.read_into_prefix(&mut buf), Err(PlaneFault::Closed));
        assert_eq!(sniffed.stream().read_from_user(&mut buf), Err(PlaneFault::Closed));
        assert_eq!(queued.read_from_user(&mut buf), Err(PlaneFault::Closed));
        assert!(matches!(node.accept(), Err(OpenError::Again)));
        Ok(())
    }

    #[test]
    fn queued_mieru_flows_cannot_switch_to_a_reused_username() -> std::io::Result<()> {
        let (mut node, peer) = udp_node()?;
        let mut clients = Vec::new();
        let mut queued = Vec::new();
        let mut settings = Settings::default();
        settings.insert_text("password", "secret");
        for username in ["alice", "bob"] {
            let email = UserEmail::parse(username).unwrap();
            settings.insert_text("username", username);
            node.add_user(&email, &settings).unwrap();
            let account = Account { username: username.into(), password: "secret".into() };
            let client = kerlico_mieru::associate(peer, &account, true)?;
            client.send_to("192.0.2.1", 53, username.as_bytes())?;
            clients.push(client);
            queued.push(node.ready_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        }
        for ready in queued {
            assert!(node.ready_tx.send(ready).is_ok());
        }
        // Publishing Bob's unchanged settings must leave his queued flow live.
        let bob = UserEmail::parse("bob").unwrap();
        node.add_user(&bob, &settings).unwrap();
        node.remove_user(&UserEmail::parse("alice").unwrap()).unwrap();
        settings.insert_text("username", "alice");
        node.add_user(&UserEmail::parse("replacement").unwrap(), &settings).unwrap();
        let accepted = node.accept().unwrap();
        assert_eq!(accepted.user(), &bob);
        assert!(matches!(node.accept(), Err(OpenError::Again)));
        // Retiring a login keeps a previously accepted destination usable.
        node.remove_user(&bob).unwrap();
        let mut data = [0; 3];
        assert_eq!(accepted.stream().read_from_user(&mut data).unwrap(), 3);
        assert_eq!(&data, b"bob");
        Ok(())
    }
}
