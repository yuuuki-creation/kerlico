//! AnyTLS inbound: TLS, the password, then one `Handoff` per stream and per UDP destination.

use std::collections::HashMap;
use std::io::{self, Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::Duration;

use kerlico_anytls::session::{Flow, Inbound, Leg, Opened, Session, Stream};
use kerlico_anytls::tls::{ServerTransport, HANDSHAKE_TIMEOUT};
use kerlico_anytls::{password_hash, shadow, Scheme, SchemeCell};
use kerlico_shared::runtime::{FallbackRate, Network, NetworkConnection, NetworkDial, NetworkRoute};
use kerlico_shared::dispatch;
use kerlico_shared::{
    Accept, Destination, Handoff, InboundStream, ListenAddr, NodeTag, OpenError, PeerAddr, PlaneFault, Settings, Transport,
    UserEmail,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

const WAIT: Duration = Duration::from_millis(200);

// Each registration has its own identity, even when a removed email and
// password are later reused. Existing sessions keep the old registration.
type Users = Arc<RwLock<HashMap<[u8; 32], Arc<UserEmail>>>>;

fn current_user(users: &Users, hash: &[u8; 32], account: &Arc<UserEmail>) -> bool {
    users.read().expect("users").get(hash).is_some_and(|active| Arc::ptr_eq(active, account))
}

pub struct AnyTlsInbound {
    tag: NodeTag,
    users: Users,
    ready: Receiver<Ready>,
    control: Arc<Control>,
    accept_loop: Option<thread::JoinHandle<()>>,
}

enum Ready {
    Stream(Opened, Arc<UserEmail>),
    Fallback(Destination, FallbackFlow),
}

struct Control {
    closed: AtomicBool,
    listener: TcpListener,
    next: AtomicU64,
    connections: Mutex<HashMap<u64, TcpStream>>,
}

impl Drop for AnyTlsInbound {
    fn drop(&mut self) {
        self.control.closed.store(true, Ordering::Release);
        let _ = SockRef::from(&self.control.listener).shutdown(std::net::Shutdown::Both);
        if let Some(task) = self.accept_loop.take() {
            let _ = task.join();
        }
        for (_, tcp) in self.control.connections.lock().expect("connections").drain() {
            let _ = tcp.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Accept for AnyTlsInbound {
    /// `password` is the account; mihomo's `users` maps a name to it. Two accounts cannot share a
    /// password, since the password is what the server looks the user up by.
    fn add_user(&mut self, email: &UserEmail, account: &Settings) -> Result<(), OpenError> {
        if account.keys().any(|key| key != "password") {
            return Err(OpenError::Settings);
        }
        let password = account.text("password")?;
        if password.is_empty() {
            return Err(OpenError::Settings);
        }
        let hash = password_hash(password);
        let mut users = self.users.write().expect("users");
        if let Some(owner) = users.get(&hash) {
            return if owner.as_ref() == email { Ok(()) } else { Err(OpenError::Settings) };
        }
        users.retain(|_, owner| owner.as_ref() != email);
        users.insert(hash, Arc::new(email.clone()));
        Ok(())
    }

    fn remove_user(&mut self, email: &UserEmail) -> Result<(), OpenError> {
        let mut users = self.users.write().expect("users");
        let before = users.len();
        users.retain(|_, owner| owner.as_ref() != email);
        if users.len() == before {
            return Err(OpenError::Settings);
        }
        Ok(())
    }

    fn accept(&mut self) -> Result<Handoff, OpenError> {
        loop {
            let (opened, account) = match self.ready.try_recv() {
                Ok(Ready::Stream(opened, account)) => (opened, account),
                Ok(Ready::Fallback(dest, flow)) => {
                    let email = UserEmail::parse("fallback").expect("fallback account");
                    return Ok(Handoff::new(self.tag.clone(), email, dest, Box::new(flow)));
                }
                Err(TryRecvError::Empty) => return Err(OpenError::Again),
                Err(TryRecvError::Disconnected) => return Err(OpenError::Transport),
            };
            // Removal can race with a stream already in the dispatch queue.
            if !current_user(&self.users, &opened.user, &account) {
                continue;
            }
            let transport = match opened.flow {
                Flow::Tcp(_) => Transport::Tcp,
                Flow::Udp(_) => Transport::Udp,
            };
            let Ok(destination) = Destination::new(opened.target.host.clone(), opened.target.port, transport) else {
                continue;
            };
            let (stream, group): (Box<dyn InboundStream>, _) = match opened.flow {
                Flow::Tcp(stream) => (Box::new(TcpFlow(Some(stream))), None),
                Flow::Udp(leg) => {
                    let group = leg.datagram_session().cloned();
                    (Box::new(UdpFlow(leg)), group)
                }
            };
            let mut handoff = Handoff::new(self.tag.clone(), account.as_ref().clone(), destination, stream);
            if transport == Transport::Udp {
                handoff.set_peer(opened.peer);
            }
            if let Some(group) = group {
                handoff.set_datagram_session(group);
            }
            return Ok(handoff);
        }
    }
}

struct TcpFlow(Option<Stream>);

struct FallbackFlow {
    tcp: TcpStream,
    prefix: Mutex<Cursor<Vec<u8>>>,
    upload: FallbackRate,
    download: FallbackRate,
}

impl FallbackFlow {
    fn new(tcp: TcpStream, prefix: Vec<u8>, rate: u64) -> io::Result<Self> {
        tcp.set_read_timeout(Some(WAIT))?;
        tcp.set_write_timeout(Some(WAIT))?;
        Ok(Self {
            tcp,
            prefix: Mutex::new(Cursor::new(prefix)),
            upload: FallbackRate::new(rate),
            download: FallbackRate::new(rate),
        })
    }
}

impl InboundStream for FallbackFlow {
    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        let limit = self.upload.limit(buf.len());
        let buf = &mut buf[..limit];
        let prefix = self.prefix.lock().expect("fallback prefix").read(buf).map_err(map_io)?;
        let n = if prefix > 0 { prefix } else { (&self.tcp).read(buf).map_err(map_io)? };
        self.upload.wait(n);
        Ok(n)
    }

    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        let n = (&self.tcp).write(&buf[..self.download.limit(buf.len())]).map_err(map_io)?;
        self.download.wait(n);
        Ok(n)
    }

    fn finish_to_user(&self) -> Result<bool, PlaneFault> {
        // Fallback owns a dedicated plain socket, outside AnyTLS multiplexing.
        self.tcp.shutdown(std::net::Shutdown::Write).map_err(map_io)?;
        Ok(true)
    }
}

impl InboundStream for TcpFlow {
    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.read_for(buf, WAIT).map_err(map_io)
    }

    fn read_from_user_vectored_to(
        &self,
        buf: &mut [u8],
        sink: &mut dyn FnMut(&[io::IoSlice<'_>]),
    ) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.read_vectored_for(buf, WAIT, sink).map_err(map_io)
    }

    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        self.0.as_ref().ok_or(PlaneFault::Closed)?.write(buf).map_err(map_io)?;
        Ok(buf.len())
    }

    fn take_async_tcp(&mut self) -> Result<Option<kerlico_shared::AsyncTcp>, PlaneFault> {
        if self.0.as_ref().is_some_and(Stream::supports_async) {
            Ok(Some(self.0.take().expect("native AnyTLS stream").into_async()))
        } else { Ok(None) }
    }
}

/// One whole datagram per call; `Ok(0)` is an empty datagram.
struct UdpFlow(Leg);

impl InboundStream for UdpFlow {
    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        self.0.recv_for(buf, WAIT).map_err(map_io)
    }

    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        self.0.send(buf).map_err(map_io)?;
        Ok(buf.len())
    }

    fn write_datagram_to_user(&self, buf: &[u8], source: SocketAddr) -> Result<usize, PlaneFault> {
        self.0.send_from(source, buf).map_err(map_io)?;
        Ok(buf.len())
    }
}

fn map_io(error: io::Error) -> PlaneFault {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PlaneFault::Again,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

struct Listener {
    users: Users,
    ready: Arc<Mutex<dispatch::Sender<Ready>>>,
    authenticated: OnceLock<Arc<UserEmail>>,
}

impl Listener {
    fn new(users: &Users, ready: &Arc<Mutex<dispatch::Sender<Ready>>>) -> Self {
        Self { users: Arc::clone(users), ready: Arc::clone(ready), authenticated: OnceLock::new() }
    }
}

impl Inbound for Listener {
    fn authenticate(&self, hash: &[u8; 32]) -> bool {
        let users = self.users.read().expect("users");
        users.get(hash).is_some_and(|account| self.authenticated.set(Arc::clone(account)).is_ok())
    }

    fn open(&self, opened: Opened) {
        let Some(account) = self.authenticated.get() else { return; };
        if current_user(&self.users, &opened.user, account) {
            let _ = self.ready.lock().expect("ready").send(Ready::Stream(opened, Arc::clone(account)));
        }
    }
}

struct Node {
    carrier: Arc<Carrier>,
    padding: SchemeCell,
}

enum Carrier {
    Tls(ServerTransport),
    Shadow(ShadowServer),
}

fn connect_handshake(network: &dyn Network, peer: &PeerAddr) -> io::Result<TcpStream> {
    let connection = network.connect(&NetworkDial {
        host: peer.host().to_owned(), port: peer.port(), transport: Transport::Tcp, addresses: Vec::new(),
        route: NetworkRoute::Direct, timeout: HANDSHAKE_TIMEOUT, socket_factory: None, race: None,
    })?;
    match connection {
        NetworkConnection::Tcp(target) => Ok(target),
        _ => Err(io::Error::new(io::ErrorKind::Unsupported, "TLS handshake target needs a native carrier")),
    }
}

struct ShadowServer {
    version: shadow::Version,
    password: String,
    users: Vec<ShadowUser>,
    network: Arc<dyn Network>,
    handshake: Option<PeerAddr>,
    by_name: HashMap<String, PeerAddr>,
    strict: bool,
    wildcard: Wildcard,
}

enum Wildcard {
    Off,
    Authenticated,
    Any,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct ShadowConfig {
    enable: bool,
    version: u8,
    password: String,
    users: Vec<ShadowUser>,
    handshake: ShadowTarget,
    handshake_for_server_name: HashMap<String, ShadowTarget>,
    strict_mode: bool,
    wildcard_sni: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowUser {
    #[serde(default, rename = "name")]
    _name: String,
    password: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowTarget {
    dest: String,
    proxy: String,
}

impl ShadowTarget {
    fn peer(self) -> Result<PeerAddr, OpenError> {
        if !self.proxy.is_empty() && !self.proxy.eq_ignore_ascii_case("direct") {
            return Err(OpenError::Settings);
        }
        PeerAddr::parse(&self.dest).map_err(|_| OpenError::Settings)
    }
}

impl ShadowConfig {
    fn carrier(self, settings: &Settings) -> Result<Carrier, OpenError> {
        let version = shadow::Version::parse(self.version).map_err(|_| OpenError::Settings)?;
        let wildcard = match self.wildcard_sni.as_str() {
            "" | "off" => Wildcard::Off,
            "authed" => Wildcard::Authenticated,
            "all" => Wildcard::Any,
            _ => return Err(OpenError::Settings),
        };
        let v3 = matches!(version, shadow::Version::V3);
        if v3 && (self.users.is_empty() || self.users.iter().any(|user| user.password.is_empty())) {
            return Err(OpenError::Settings);
        }
        let handshake = if v3 && !matches!(wildcard, Wildcard::Off) && self.handshake.dest.is_empty() {
            None
        } else {
            Some(self.handshake.peer()?)
        };
        let network = settings.runtime().ok_or(OpenError::Settings)?.network.clone();
        let by_name = self.handshake_for_server_name.into_iter()
            .map(|(name, target)| Ok((name, target.peer()?))).collect::<Result<_, OpenError>>()?;
        Ok(Carrier::Shadow(ShadowServer {
            version, password: self.password, users: self.users, network, handshake, by_name,
            strict: self.strict_mode, wildcard,
        }))
    }
}

impl ShadowServer {
    fn accept(&self, mut tcp: TcpStream, ready: &Mutex<dispatch::Sender<Ready>>) -> io::Result<Option<kerlico_anytls::tls::Established>> {
        let first = if matches!(self.version, shadow::Version::V1) {
            Vec::new()
        } else {
            shadow::record(&mut tcp)?
        };
        let v3 = matches!(self.version, shadow::Version::V3);
        let name = shadow::server_name(&first);
        let password = v3.then(|| shadow::find_password(&first, self.users.iter().map(|user| user.password.as_str()))).flatten();
        let direct_name = v3 && (matches!(self.wildcard, Wildcard::Any)
            || (matches!(self.wildcard, Wildcard::Authenticated) && password.is_some()));
        let wildcard = name.filter(|_| direct_name)
            .and_then(|name| PeerAddr::parse(&format!("{name}:443")).ok());
        let peer = name.and_then(|name| self.by_name.get(name)).or(wildcard.as_ref()).or(self.handshake.as_ref())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ShadowTLS handshake has no target"))?;
        if v3 && password.is_none() {
            let dest = Destination::new(peer.host(), peer.port(), Transport::Tcp).map_err(|_| io::ErrorKind::InvalidInput)?;
            send_fallback(ready, dest, tcp, first, 0)?;
            return Ok(None);
        }
        let target = connect_handshake(&*self.network, peer)?;
        let fallback = |client: &TcpStream, target: &TcpStream| self.network.relay_connected_tcp(client, target, 0);
        if let Some(password) = password {
            shadow::accept_v3(tcp, target, &first, password, self.strict, fallback)
        } else {
            shadow::accept(tcp, target, first, self.version, &self.password, fallback)
        }
    }
}

/// Node settings are mihomo's listener fields: `certificate` and `private-key` (PEM or a file),
/// optional `padding-scheme` and client authentication policy, or a ShadowTLS carrier.
fn node(settings: &Settings) -> Result<Node, OpenError> {
    for key in settings.keys() {
        if !matches!(key, "certificate" | "private-key" | "padding-scheme" | "client-auth-type" | "client-auth-cert" | "ech-key" | "shadow-tls") {
            return Err(OpenError::Settings);
        }
    }
    let certificate = settings.optional_text("certificate")?.filter(|value| !value.is_empty());
    let private_key = settings.optional_text("private-key")?.filter(|value| !value.is_empty());
    let client_auth = settings.optional_text("client-auth-type")?.unwrap_or_default();
    let client_ca = settings.optional_text("client-auth-cert")?.filter(|value| !value.is_empty());
    let ech = settings.optional_text("ech-key")?.filter(|value| !value.is_empty());
    let shadow = settings.optional_text("shadow-tls")?.map(serde_json::from_str::<ShadowConfig>)
        .transpose().map_err(|_| OpenError::Settings)?.filter(|config| config.enable);
    let tls_settings = !client_auth.is_empty() || client_ca.is_some() || ech.is_some();
    let carrier = match (certificate, private_key, shadow) {
        (Some(cert), Some(key), None) => Carrier::Tls(ServerTransport::new(cert, key, client_auth, client_ca, ech)
            .map_err(|_| OpenError::Settings)?),
        (None, None, Some(shadow)) if !tls_settings => shadow.carrier(settings)?,
        _ => return Err(OpenError::Settings),
    };
    let scheme = match settings.optional_text("padding-scheme")? {
        None | Some("") => Scheme::default_scheme(),
        Some(text) => Scheme::parse(text.as_bytes()).ok_or(OpenError::Settings)?,
    };
    Ok(Node { carrier: Arc::new(carrier), padding: SchemeCell::new(scheme) })
}

pub fn listen(tag: &NodeTag, bind: &ListenAddr, settings: &Settings) -> Result<Box<dyn Accept>, OpenError> {
    let node = node(settings)?;
    let listener = bind_tcp(bind.socket_addr()).map_err(|_| OpenError::Transport)?;
    let users: Users = Arc::new(RwLock::new(HashMap::new()));
    let (ready_tx, ready) = dispatch::channel(settings.dispatch_wake());
    let control = Arc::new(Control {
        closed: AtomicBool::new(false),
        listener,
        next: AtomicU64::new(0),
        connections: Mutex::new(HashMap::new()),
    });
    let ready_tx = Arc::new(Mutex::new(ready_tx));
    let task = {
        let control = Arc::clone(&control);
        let users = Arc::clone(&users);
        thread::Builder::new()
            .name("anytls-accept".into())
            .spawn(move || accept_loop(control, node, users, ready_tx))
            .map_err(|_| OpenError::Transport)?
    };
    Ok(Box::new(AnyTlsInbound { tag: tag.clone(), users, ready, control, accept_loop: Some(task) }))
}

fn accept_loop(control: Arc<Control>, node: Node, users: Users, ready: Arc<Mutex<dispatch::Sender<Ready>>>) {
    while !control.closed.load(Ordering::Acquire) {
        let tcp = match control.listener.accept() {
            Ok((tcp, _)) => tcp,
            Err(_) if control.closed.load(Ordering::Acquire) => return,
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let id = control.next.fetch_add(1, Ordering::Relaxed);
        if let Ok(clone) = tcp.try_clone() {
            control.connections.lock().expect("connections").insert(id, clone);
        }
        let control = Arc::clone(&control);
        let carrier = Arc::clone(&node.carrier);
        let padding = node.padding.clone();
        let inbound = Arc::new(Listener::new(&users, &ready));
        let ready = ready.clone();
        struct Registration { control: Arc<Control>, id: u64 }
        impl Drop for Registration {
            fn drop(&mut self) { self.control.connections.lock().expect("connections").remove(&self.id); }
        }
        let registration = Registration { control, id };
        let spawned = thread::Builder::new().name("anytls-conn".into()).spawn(move || {
            let _ = serve(tcp, &carrier, padding, inbound, &ready, Box::new(move || drop(registration)));
        });
        if spawned.is_err() {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// mihomo has no deadline for the handshake and the password; this one shares ten seconds.
fn serve(tcp: TcpStream, config: &Carrier, padding: SchemeCell, inbound: Arc<dyn Inbound>, ready: &Mutex<dispatch::Sender<Ready>>, close: Box<dyn FnOnce() + Send>) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let link = match config {
        Carrier::Tls(tls) => tls.accept(tcp)?,
        Carrier::Shadow(shadow) => match shadow.accept(tcp, ready)? {
            Some(link) => link,
            None => return Ok(()),
        },
    };
    Session::serve_detached(link, padding, inbound, close)
}

fn send_fallback(
    ready: &Mutex<dispatch::Sender<Ready>>, dest: Destination, tcp: TcpStream, prefix: Vec<u8>, rate: u64,
) -> io::Result<()> {
    let flow = FallbackFlow::new(tcp, prefix, rate)?;
    let _ = ready.lock().expect("ready").send(Ready::Fallback(dest, flow));
    Ok(())
}

fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?,
        SocketAddr::V6(_) => {
            let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
            socket.set_only_v6(true)?;
            socket
        }
    };
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from(socket))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reusing_a_password_never_reauthorizes_old_or_queued_streams() {
        let (tx, ready) = dispatch::channel(None);
        let tx = Arc::new(Mutex::new(tx));
        let control = Arc::new(Control {
            closed: AtomicBool::new(false),
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
            next: AtomicU64::new(0),
            connections: Mutex::new(HashMap::new()),
        });
        let users: Users = Arc::new(RwLock::new(HashMap::new()));
        let mut node = AnyTlsInbound {
            tag: NodeTag::parse("test").unwrap(), users: users.clone(), ready,
            control: control.clone(), accept_loop: None,
        };
        let email = UserEmail::parse("first").unwrap();
        let mut account = Settings::default();
        account.insert_text("password", "reused");
        let hash = password_hash("reused");
        node.add_user(&email, &account).unwrap();
        let original = Listener::new(&users, &tx);
        assert!(original.authenticate(&hash));

        // Generate real stream handles, driving the callbacks synchronously so
        // we can remove an account between queueing and accepting a stream.
        let tcp = TcpStream::connect(control.listener.local_addr().unwrap()).unwrap();
        let (_peer, peer) = control.listener.accept().unwrap();
        let session = Session::client(kerlico_anytls::tls::Established::plaintext(tcp),
            SchemeCell::new(Scheme::default_scheme()), "test", &hash).unwrap();
        let opened = || Opened {
            user: hash, peer, target: kerlico_anytls::Target::new("example.test", 443),
            flow: Flow::Tcp(session.open_stream().unwrap()),
        };
        node.add_user(&email, &account).unwrap();
        original.open(opened());
        assert_eq!(node.accept().unwrap().user(), &email);
        original.open(opened());
        node.remove_user(&email).unwrap();
        node.add_user(&email, &account).unwrap();
        assert!(matches!(node.accept(), Err(OpenError::Again)), "stale queued stream");
        original.open(opened());
        assert!(matches!(node.accept(), Err(OpenError::Again)), "stale session");

        let replacement = Listener::new(&users, &tx);
        assert!(replacement.authenticate(&hash));
        replacement.open(opened());
        assert_eq!(node.accept().unwrap().user(), &email);
        let other = UserEmail::parse("second").unwrap();
        assert!(node.add_user(&other, &account).is_err());
        node.remove_user(&email).unwrap();
        node.add_user(&other, &account).unwrap();
        replacement.open(opened());
        assert!(matches!(node.accept(), Err(OpenError::Again)), "wrong account");
        let fresh = Listener::new(&users, &tx);
        assert!(fresh.authenticate(&hash));
        fresh.open(opened());
        assert_eq!(node.accept().unwrap().user(), &other);
        session.close();
    }

    #[test]
    fn fallback_keeps_the_upload_open_after_downlink_fin() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        let (tcp, _) = listener.accept()?;
        let flow = FallbackFlow::new(tcp, b"pre".to_vec(), 0)?;
        assert_eq!(flow.finish_to_user(), Ok(true));
        let mut buf = [0; 3];
        assert_eq!(client.read(&mut buf)?, 0);
        client.write_all(b"x")?;
        client.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(flow.read_from_user(&mut buf), Ok(3));
        assert_eq!(&buf, b"pre");
        assert_eq!(flow.read_from_user(&mut buf), Ok(1));
        assert_eq!(buf[0], b'x');
        assert_eq!(flow.read_from_user(&mut buf), Ok(0));
        Ok(())
    }

    #[test]
    fn node_settings_follow_the_mihomo_names() {
        let mut settings = Settings::default();
        settings.insert_text("certificate", "x");
        settings.insert_text("private-key", "y");
        assert!(node(&settings).is_err(), "not PEM and not a file");
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        settings.insert_text("certificate", key.cert.pem());
        settings.insert_text("private-key", key.key_pair.serialize_pem());
        assert!(node(&settings).is_ok());
        settings.insert_text("padding-scheme", "garbage");
        assert!(node(&settings).is_err());
        settings.insert_text("padding-scheme", "stop=2\n1=10-20");
        assert!(node(&settings).is_ok());
        settings.insert_text("shadow-tls", "{\"enable\":true}");
        assert!(node(&settings).is_err());
    }

    #[test]
    fn plaintext_and_removed_carriers_are_refused() {
        let mut settings = Settings::default();
        assert!(node(&settings).is_err());
        settings.insert_text("allow-insecure", "true");
        assert!(node(&settings).is_err());
        let mut settings = Settings::default();
        settings.insert_text("jls-config", "{\"enable\":true}");
        assert!(node(&settings).is_err());
        let mut settings = Settings::default();
        settings.insert_text("res-tls", "{\"enable\":true}");
        assert!(node(&settings).is_err());
    }
}
