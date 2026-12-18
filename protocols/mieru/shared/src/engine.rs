use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::task::Waker;
use std::thread;
use std::time::{Duration, Instant};

use kerlico_shared::dispatch::{self, Sender};
use kerlico_shared::runtime::{Network, NetworkConnection, NetworkDial, NetworkRoute};
use kerlico_shared::DatagramSession;

use crate::crypto::{self, Direction};
use crate::meta::{
    self, Meta, ACK_C2S, ACK_S2C, CLOSE_REQUEST, CLOSE_RESPONSE, DATA_C2S, DATA_C2S_LOW, DATA_S2C,
    DATA_S2C_LOW, OPEN_REQUEST, OPEN_RESPONSE,
};
use crate::{ClientOptions, HandshakeMode, Multiplexing, Transport};

const PIPE_LIMIT: usize = 2 * 1024 * 1024;
const WINDOW: u16 = 4096;
const INITIAL_WINDOW: u32 = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const LINK_IDLE: Duration = Duration::from_secs(60);
const DATA_IDLE: Duration = Duration::from_secs(300);
/// Maximum retransmissions of a closeSessionRequest once all prior segments
/// are acknowledged.
const CLOSE_TX_LIMIT: u8 = 5;
/// How long a closing session waits for acknowledgement progress before it
/// stops retransmitting the remaining data and sends the close request.
const CLOSE_STALL: Duration = Duration::from_secs(5);
/// A remote close with missing segments waits this long for the retransmitted
/// gaps before the reader is told that the flow was truncated. The peer's own
/// recovery timers are the reference: with a measured RTT the deadline is
/// twice its retransmission timeout, clamped to the bounds below.
const CLOSE_GRACE_MIN: Duration = Duration::from_millis(200);
const CLOSE_GRACE_MAX: Duration = Duration::from_secs(2);
const CLOSE_GRACE_DEFAULT: Duration = Duration::from_millis(500);
/// What one read from a TCP underlay takes at most. The longest payload fits twice, so segments
/// that arrive together come in with one read.
const TCP_INPUT: usize = 128 * 1024;
/// How many sealed bytes one write to a TCP underlay carries at most. A write that makes several
/// segments sends them together.
const TCP_BATCH: usize = 128 * 1024;

mod udp;
mod receive;
mod native;

#[derive(Clone)]
pub struct Account {
    pub username: String,
    pub password: String,
}

/// Publishing a new account list preserves credentials that did not change.
/// Only this table holds strong references to the registration tokens.
#[derive(Clone, Default)]
pub struct ServerAccounts(Arc<Mutex<BTreeMap<String, Registration>>>);

struct Registration {
    password: String,
    token: Arc<()>,
}

impl ServerAccounts {
    pub fn replace(&self, accounts: Vec<Account>) {
        let mut current = self.0.lock().expect("accounts");
        let next = accounts.into_iter().map(|Account { username, password }| {
            let token = current.get(&username)
                .filter(|entry| entry.password == password)
                .map(|entry| entry.token.clone())
                .unwrap_or_default();
            (username, Registration { password, token })
        }).collect();
        *current = next;
    }
}

enum Accounts {
    Shared(Arc<Mutex<Vec<Account>>>),
    Registered(ServerAccounts),
}

impl Accounts {
    fn open(&self, header: &[u8]) -> Option<(crypto::Opened, Option<Weak<()>>)> {
        // Snapshot each password and its registration together. Key derivation
        // does not hold up account changes or other peers' handshakes.
        let snapshot: Vec<_> = match self {
            Self::Shared(accounts) => accounts.lock().expect("accounts").iter()
                .map(|account| (account.clone(), None))
                .collect(),
            Self::Registered(accounts) => accounts.0.lock().expect("accounts").iter()
                .map(|(name, entry)| (
                    Account { username: name.clone(), password: entry.password.clone() },
                    Some(Arc::downgrade(&entry.token)),
                ))
                .collect(),
        };
        snapshot.into_iter().find_map(|(account, registration)| {
            crypto::open_first(&account.username, &account.password, header, meta::unix_now())
                .map(|opened| (opened, registration))
        })
    }
}

#[derive(Clone)]
struct Identity {
    username: String,
    registration: Option<Weak<()>>,
}

impl Identity {
    fn is_current(&self) -> bool {
        self.registration.as_ref().is_none_or(|token| token.strong_count() != 0)
    }
}

#[cfg(test)]
impl From<&str> for Identity {
    fn from(username: &str) -> Self {
        Self { username: username.to_owned(), registration: None }
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

pub struct Ready {
    pub username: String,
    pub target: Target,
    pub udp: bool,
    pub peer: SocketAddr,
    pub conn: Conn,
}

pub struct Conn {
    kind: ConnKind,
}

enum ConnKind {
    Stream(Arc<Sess>),
    Leg(Arc<Leg>),
}

pub struct Assoc {
    sess: Arc<Sess>,
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    peers: Vec<SocketAddr>,
    network: Option<Weak<dyn Network>>,
    account: Account,
    options: ClientOptions,
    links: Mutex<Vec<Arc<Link>>>,
    closed: AtomicBool,
}

/// 服务端底层连接的关闭句柄；丢弃句柄不会自动关闭连接。
pub struct ServerHandle(Weak<Link>);

enum ClientPhase {
    Established,
    Lazy(Vec<u8>),
    AwaitReply,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

enum LinkSocket {
    Tcp(TcpStream),
    Udp(UdpSocket),
    Native(Arc<native::Udp>),
    #[cfg(test)]
    Detached(Transport),
}

struct LinkSetup {
    role: Role,
    mtu: u16,
    accounts: Accounts,
    socket: LinkSocket,
    ready: Option<Sender<Ready>>,
    bound_user: String,
    remote: SocketAddr,
}

type SessionsByKey = HashMap<[u8; 32], HashMap<u32, Weak<Sess>>>;

struct Link {
    started: Instant,
    timer: Arc<udp::Timer>,
    role: Role,
    tcp: bool,
    mtu: u16,
    accounts: Accounts,
    send_dir: Mutex<Option<Direction>>,
    bound_user: Mutex<Identity>,
    remote: SocketAddr,
    sessions: Mutex<HashMap<SocketAddr, SessionsByKey>>,
    write_tcp: Mutex<Option<Arc<TcpStream>>>,
    write_udp: Mutex<Option<UdpSocket>>,
    native: Option<Arc<native::Udp>>,
    ready: Mutex<Option<Sender<Ready>>>,
    alive: AtomicBool,
    last_activity: Mutex<Instant>,
    /// The order of segments on the wire, and the buffer they are sealed into.
    wire: Mutex<Vec<u8>>,
    /// The last large write to a TCP underlay had to wait for the peer.
    slow: AtomicBool,
    low_entropy: AtomicU32,
    reusable: AtomicBool,
    retired: Mutex<HashMap<(SocketAddr, u32), Instant>>,
}

struct Sess {
    link: Arc<Link>,
    id: u32,
    peer: SocketAddr,
    user: Identity,
    key: [u8; 32],
    pipe: Mutex<Pipe>,
    cv: Condvar,
    send_cv: Condvar,
    send_task: Mutex<Option<Waker>>,
    reorder: Mutex<Reorder>,
    send_window: Mutex<SendWindow>,
    retry_at: AtomicU64,
    ack_at: AtomicU64,
    next_send: AtomicU32,
    open_response: AtomicBool,
    closed: AtomicBool,
    close: Mutex<CloseDrain>,
    /// The graceful close drain is running. Read without any lock: paths that
    /// only need to know a session stopped carrying traffic must not queue
    /// behind the close state's mutex.
    draining: AtomicBool,
    truncated: AtomicBool,
    last_tx: Mutex<Instant>,
    last_rx: Mutex<Instant>,
    write_lock: Mutex<()>,
    read_lock: Mutex<()>,
}

/// One session's close progression. The local graceful close no longer sends
/// closeSessionRequest behind in-flight data at once: the request goes out
/// once every prior segment is acknowledged, retransmitting the data until
/// then, and gives up after CLOSE_STALL without progress. A remote close
/// whose sequence runs ahead of the received data holds the session open for
/// a grace period so the gaps can be retransmitted, then records truncation.
#[derive(Default)]
struct CloseDrain {
    /// Set when the local side initiated the graceful close.
    requested: bool,
    /// The sequence number of the local closeSessionRequest, once assigned.
    request_seq: Option<u32>,
    /// The local close request has been sent on the wire.
    request_sent: bool,
    /// Transmissions of the local closeSessionRequest, including the first.
    request_tx: u8,
    /// The last moment the peer made acknowledgement progress, for the stall.
    progress: Option<Instant>,
    /// Set when the peer's closeSessionRequest has arrived.
    remote: bool,
    /// The sequence number the peer's closeSessionRequest carried.
    remote_seq: Option<u32>,
    /// The deadline holding the session open for the peer's missing segments.
    remote_deadline: Option<Instant>,
}

struct SendWindow {
    flights: BTreeMap<u32, Flight>,
    recovery: udp::Recovery,
    cwnd: u32,
    advertised: u32,
    last_empty_ack: Option<u32>,
}

struct Pipe {
    bytes: VecDeque<u8>,
    closed: bool,
    // The first write, incoming reply and close all wake the same reader.
    // Check them under the same lock used to enter the condition wait.
    phase: ClientPhase,
    /// Threads that wait on the session's condvar. Bytes that arrive or leave wake nobody else.
    waiting: u32,
    task: Option<Waker>,
}

struct Reorder {
    next: u32,
    held: BTreeMap<u32, Vec<u8>>,
    held_bytes: usize,
    gap_acks: u8,
}

impl Reorder {
    fn receive_room(&self, queued: usize) -> usize {
        PIPE_LIMIT.saturating_sub(queued.saturating_add(self.held_bytes))
    }

    fn gap_feedback(&mut self) -> u8 {
        let evidence = self.held.len().min(3) as u8;
        let acknowledgements = evidence.saturating_sub(self.gap_acks);
        self.gap_acks += acknowledgements;
        acknowledgements
    }
}

struct Flight {
    kind: u8,
    payload: Vec<u8>,
    sent: Instant,
    timeout: Duration,
    tx: u8,
    fragment: u8,
    duplicate_acks: u8,
}

#[cfg(test)]
fn discard_acknowledged<V>(inflight: &mut BTreeMap<u32, V>, unack: u32) -> usize {
    acknowledge(inflight, unack, |_| {})
}

fn acknowledge<V>(inflight: &mut BTreeMap<u32, V>, unack: u32, mut done: impl FnMut(V)) -> usize {
    // Ignore the still-pending half of serial-number space. The acknowledged
    // one is the half-open interval [unack - 2^31, unack), possibly split at zero.
    const HALF: u32 = 1 << 31;
    let start = unack.wrapping_sub(HALF);
    let mut count = 0;
    if start < unack {
        for (_, value) in inflight.extract_if(start..unack, |_, _| true) {
            done(value);
            count += 1;
        }
    } else {
        for (_, value) in inflight.extract_if(..unack, |_, _| true) {
            done(value);
            count += 1;
        }
        for (_, value) in inflight.extract_if(start.., |_, _| true) {
            done(value);
            count += 1;
        }
    }
    count
}

/// Reports whether a close drain has finished its work and the session can
/// leave the table: the request was retransmitted out.
fn drain_finished(close: &CloseDrain) -> bool {
    close.request_tx >= CLOSE_TX_LIMIT
}

/// What goes around a segment's payload.
struct Envelope {
    plain: [u8; 32],
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    mode: u8,
    mask: u32,
}

struct Leg {
    sess: Arc<Sess>,
    datagrams: Arc<DatagramSession>,
    host: String,
    port: u16,
    queue: Mutex<LegQueue>,
    cv: Condvar,
}

struct LegQueue {
    later: VecDeque<Vec<u8>>,
    closed: bool,
}

pub fn resolve_peer(host: &str, port: u16) -> io::Result<SocketAddr> {
    kerlico_outbound::lookup_system_addresses(host, port)?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "peer"))
}

pub fn connect(peer: SocketAddr, account: &Account, target: &Target) -> io::Result<Conn> {
    open_connect(&dial(peer, account, true)?, target, &[])
}

pub fn connect_udp(peer: SocketAddr, account: &Account, target: &Target) -> io::Result<Conn> {
    open_connect(&dial(peer, account, false)?, target, &[])
}

pub fn associate(peer: SocketAddr, account: &Account, udp_transport: bool) -> io::Result<Assoc> {
    let link = dial(peer, account, !udp_transport)?;
    open_association(&link)
}

fn open_association(link: &Arc<Link>) -> io::Result<Assoc> {
    let sess = open_raw(link)?;
    let request = socks_request(3, "0.0.0.0", 0)?;
    if let Err(error) = sess
        .write_initial(&request)
        .and_then(|_| read_socks_reply(&sess))
    {
        sess.abort(true);
        return Err(error);
    }
    Ok(Assoc { sess })
}

impl Client {
    pub fn new(
        peers: Vec<SocketAddr>,
        account: Account,
        options: ClientOptions,
    ) -> io::Result<Self> {
        Self::with_network(peers, account, options, None)
    }

    pub fn with_network(
        peers: Vec<SocketAddr>,
        account: Account,
        options: ClientOptions,
        network: Option<Weak<dyn Network>>,
    ) -> io::Result<Self> {
        if peers.is_empty()
            || peers.iter().any(|peer| peer.port() < 1025)
            || account.username.is_empty()
            || account.password.is_empty()
            || !(1280..=1400).contains(&options.mtu)
            || options.low_entropy > 4
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "客户端设置无效",
            ));
        }
        Ok(Self {
            inner: Arc::new(ClientInner {
                peers,
                network,
                account,
                options,
                links: Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
            }),
        })
    }

    fn link(&self) -> io::Result<Arc<Link>> {
        {
            let mut links = self.inner.links.lock().expect("links");
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "客户端已关闭"));
            }
            links.retain(|link| link.alive.load(Ordering::Acquire));
            let factor = self.inner.options.multiplexing.factor();
            let reuse = links.len().saturating_mul(factor);
            let pick = random_below(reuse + 1);
            if pick < reuse {
                return Ok(Arc::clone(&links[pick / factor]));
            }
        }
        let peer = self.inner.peers[random_below(self.inner.peers.len())];
        let link = dial_options(peer, &self.inner.account, &self.inner.options, self.inner.network.as_ref())?;
        let mut links = self.inner.links.lock().expect("links");
        if self.inner.closed.load(Ordering::Acquire) {
            drop(links);
            link.close();
            return Err(io::Error::new(io::ErrorKind::NotConnected, "客户端已关闭"));
        }
        links.push(Arc::clone(&link));
        Ok(link)
    }

    pub fn open(&self, target: &Target) -> io::Result<Conn> {
        let request = socks_request(1, &target.host, target.port)?;
        let link = self.link()?;
        if self.inner.options.handshake == HandshakeMode::NoWait {
            let sess = open_raw(&link)?;
            sess.pipe.lock().expect("pipe").phase = ClientPhase::Lazy(request);
            Ok(Conn {
                kind: ConnKind::Stream(sess),
            })
        } else {
            open_connect(&link, target, &[])
        }
    }

    pub fn associate(&self) -> io::Result<Assoc> {
        open_association(&self.link()?)
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        let links = std::mem::take(&mut *self.inner.links.lock().expect("links"));
        for link in links {
            link.close();
        }
    }

    pub fn active_connections(&self) -> usize {
        self.inner
            .links
            .lock()
            .expect("links")
            .iter()
            .filter(|link| link.alive.load(Ordering::Acquire))
            .count()
    }

    pub fn active_sessions(&self) -> usize {
        self.inner
            .links
            .lock()
            .expect("links")
            .iter()
            .map(|link| link.session_count())
            .sum()
    }
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        for link in self.links.get_mut().expect("links").drain(..) {
            link.reusable.store(false, Ordering::Release);
            if link.session_count() == 0 {
                link.close();
            }
        }
    }
}

impl ServerHandle {
    pub fn close(&self) {
        if let Some(link) = self.0.upgrade() {
            link.close();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.0
            .upgrade()
            .map(|link| !link.alive.load(Ordering::Acquire))
            .unwrap_or(true)
    }
}

pub fn accept(tcp: TcpStream, accounts: &[Account]) -> io::Result<(Conn, Target, String)> {
    let peer = tcp
        .peer_addr()
        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
    let (tx, rx) = dispatch::channel(None);
    serve_tcp(tcp, peer, Arc::new(Mutex::new(accounts.to_vec())), 1400, tx)?;
    let ready = rx
        .recv_timeout(Duration::from_secs(20))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "accept"))?;
    Ok((ready.conn, ready.target, ready.username))
}

pub fn serve_tcp(
    tcp: TcpStream,
    peer: SocketAddr,
    accounts: Arc<Mutex<Vec<Account>>>,
    mtu: u16,
    ready: Sender<Ready>,
) -> io::Result<ServerHandle> {
    start_tcp(tcp, peer, Accounts::Shared(accounts), mtu, ready)
}

impl ServerAccounts {
    pub fn serve_tcp(
        &self,
        tcp: TcpStream,
        peer: SocketAddr,
        mtu: u16,
        ready: Sender<Ready>,
    ) -> io::Result<ServerHandle> {
        start_tcp(tcp, peer, Accounts::Registered(self.clone()), mtu, ready)
    }

    pub fn serve_udp(
        &self,
        socket: UdpSocket,
        mtu: u16,
        ready: Sender<Ready>,
    ) -> io::Result<ServerHandle> {
        start_udp(socket, Accounts::Registered(self.clone()), mtu, ready)
    }
}

fn start_tcp(
    tcp: TcpStream,
    peer: SocketAddr,
    accounts: Accounts,
    mtu: u16,
    ready: Sender<Ready>,
) -> io::Result<ServerHandle> {
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_millis(200))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(2)))?;
    let write = tcp.try_clone()?;
    let link = Link::new(LinkSetup {
        role: Role::Server,
        mtu,
        accounts,
        socket: LinkSocket::Tcp(write),
        ready: Some(ready),
        bound_user: String::new(),
        remote: peer,
    });
    let handle = ServerHandle(Arc::downgrade(&link));
    start_timer(&link);
    thread::spawn(move || reader_tcp(tcp, link, peer));
    Ok(handle)
}

pub fn serve_udp(
    socket: UdpSocket,
    accounts: Arc<Mutex<Vec<Account>>>,
    mtu: u16,
    ready: Sender<Ready>,
) -> io::Result<ServerHandle> {
    start_udp(socket, Accounts::Shared(accounts), mtu, ready)
}

fn start_udp(
    socket: UdpSocket,
    accounts: Accounts,
    mtu: u16,
    ready: Sender<Ready>,
) -> io::Result<ServerHandle> {
    #[cfg(target_os = "linux")]
    kerlico_shared::grow_udp_carrier_receive_buffer_to(&socket, 32 * 1024 * 1024);
    let native = native::Udp::new(socket)?;
    let link = Link::new(LinkSetup {
        role: Role::Server,
        mtu,
        accounts,
        socket: LinkSocket::Native(native.clone()),
        ready: Some(ready),
        bound_user: String::new(),
        remote: SocketAddr::from(([0, 0, 0, 0], 0)),
    });
    let handle = ServerHandle(Arc::downgrade(&link));
    native::start(link);
    Ok(handle)
}

fn dial(peer: SocketAddr, account: &Account, tcp: bool) -> io::Result<Arc<Link>> {
    dial_options(
        peer,
        account,
        &ClientOptions {
            transport: if tcp { Transport::Tcp } else { Transport::Udp },
            multiplexing: Multiplexing::Off,
            ..ClientOptions::default()
        },
        None,
    )
}

fn dial_options(
    peer: SocketAddr,
    account: &Account,
    options: &ClientOptions,
    network: Option<&Weak<dyn Network>>,
) -> io::Result<Arc<Link>> {
    let accounts = Accounts::Shared(Arc::new(Mutex::new(vec![account.clone()])));
    let now = meta::unix_now();
    let send = crypto::client_direction(&account.username, &account.password, now);
    let transport = match options.transport {
        Transport::Tcp => kerlico_shared::Transport::Tcp,
        Transport::Udp => kerlico_shared::Transport::Udp,
    };
    let timeout = Duration::from_secs(10);
    let carrier = match network {
        Some(network) => network.upgrade().ok_or(io::ErrorKind::NotConnected)?.connect(&NetworkDial {
            host: peer.ip().to_string(),
            port: peer.port(),
            transport,
            addresses: vec![peer],
            route: NetworkRoute::Direct,
            timeout,
            socket_factory: None,
            race: None,
        })?,
        None => kerlico_outbound::connect_system_peer(peer, transport, timeout)?,
    };
    if options.transport == Transport::Tcp {
        let NetworkConnection::Tcp(tcp) = carrier else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        tcp.set_read_timeout(Some(Duration::from_millis(200))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(2)))?;
        let write = tcp.try_clone()?;
        let link = Link::new(LinkSetup {
            role: Role::Client,
            mtu: options.mtu,
            accounts,
            socket: LinkSocket::Tcp(write),
            ready: None,
            bound_user: account.username.clone(),
            remote: peer,
        });
        link.low_entropy
            .store(u32::from(options.low_entropy), Ordering::Relaxed);
        link.reusable
            .store(options.multiplexing != Multiplexing::Off, Ordering::Relaxed);
        *link.send_dir.lock().expect("send") = Some(send);
        let reader = Arc::clone(&link);
        start_timer(&link);
        thread::spawn(move || reader_tcp(tcp, reader, peer));
        Ok(link)
    } else {
        let NetworkConnection::Udp(socket) = carrier else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        #[cfg(target_os = "linux")]
        kerlico_shared::grow_udp_carrier_receive_buffer_to(&socket, 8 * 1024 * 1024);
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        socket.set_write_timeout(Some(Duration::from_millis(200)))?;
        let write = socket.try_clone()?;
        let link = Link::new(LinkSetup {
            role: Role::Client,
            mtu: options.mtu,
            accounts,
            socket: LinkSocket::Udp(write),
            ready: None,
            bound_user: account.username.clone(),
            remote: peer,
        });
        link.low_entropy
            .store(u32::from(options.low_entropy), Ordering::Relaxed);
        link.reusable
            .store(options.multiplexing != Multiplexing::Off, Ordering::Relaxed);
        *link.send_dir.lock().expect("send") = Some(send);
        let reader = Arc::clone(&link);
        start_timer(&link);
        thread::spawn(move || reader_udp(socket, reader));
        Ok(link)
    }
}

impl Link {
    fn new(setup: LinkSetup) -> Arc<Self> {
        let LinkSetup {
            role,
            mtu,
            accounts,
            socket,
            ready,
            bound_user,
            remote,
        } = setup;
        let (tcp, write_tcp, write_udp, native) = match socket {
            LinkSocket::Tcp(socket) => (true, Some(socket), None, None),
            LinkSocket::Udp(socket) => (false, None, Some(socket), None),
            LinkSocket::Native(socket) => (false, None, None, Some(socket)),
            #[cfg(test)]
            LinkSocket::Detached(transport) => (transport == Transport::Tcp, None, None, None),
        };
        Arc::new(Self {
            role,
            started: Instant::now(),
            timer: Arc::new(udp::Timer::default()),
            tcp,
            mtu,
            accounts,
            send_dir: Mutex::new(None),
            bound_user: Mutex::new(Identity { username: bound_user, registration: None }),
            remote,
            sessions: Mutex::new(HashMap::new()),
            write_tcp: Mutex::new(write_tcp.map(Arc::new)),
            write_udp: Mutex::new(write_udp),
            native,
            ready: Mutex::new(ready),
            alive: AtomicBool::new(true),
            last_activity: Mutex::new(Instant::now()),
            wire: Mutex::new(Vec::new()),
            slow: AtomicBool::new(false),
            low_entropy: AtomicU32::new(0),
            reusable: AtomicBool::new(true),
            retired: Mutex::new(HashMap::new()),
        })
    }

    fn key_bytes(&self) -> io::Result<[u8; 32]> {
        self.send_dir
            .lock()
            .expect("send")
            .as_ref()
            .map(Direction::key_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "key"))
    }

    fn stamp(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.started).as_micros().min(u128::from(u64::MAX - 1)) as u64
    }

    fn schedule(&self, at: u64) {
        if at != u64::MAX {
            self.timer.at(self.started + Duration::from_micros(at));
        }
    }

    fn tick(&self) {
        self.retired
            .lock()
            .expect("retired")
            .retain(|_, at| at.elapsed() < DATA_IDLE);
        let sessions = self.live_sessions();
        for sess in sessions {
            sess.tick();
        }
        if (self.role == Role::Client || self.tcp)
            && self.session_count() == 0
            && self.last_activity.lock().expect("activity").elapsed() > LINK_IDLE
        {
            self.close();
        }
    }

    fn insert(&self, sess: Arc<Sess>) -> bool {
        let mut sessions = self.sessions.lock().expect("sessions");
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let peer = sessions.entry(sess.peer).or_default();
        // Session IDs remain unique per peer, including when a replacement uses
        // a different time salt or account key.
        peer.retain(|key, sessions| {
            if *key != sess.key {
                sessions.remove(&sess.id);
            }
            !sessions.is_empty()
        });
        peer.entry(sess.key).or_default().insert(sess.id, Arc::downgrade(&sess));
        *self.last_activity.lock().expect("activity") = Instant::now();
        true
    }

    fn get(&self, peer: SocketAddr, id: u32) -> Option<Arc<Sess>> {
        self.sessions
            .lock()
            .expect("sessions")
            .get(&peer)?
            .values()
            .find_map(|sessions| sessions.get(&id).and_then(Weak::upgrade))
    }

    fn remove(&self, sess: &Sess) -> bool {
        let mut sessions = self.sessions.lock().expect("sessions");
        let Some(keys) = sessions.get_mut(&sess.peer) else {
            return false;
        };
        let Some(key_sessions) = keys.get_mut(&sess.key) else {
            return false;
        };
        if !key_sessions
            .get(&sess.id)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), sess))
        {
            return false;
        }
        key_sessions.remove(&sess.id);
        if key_sessions.is_empty() {
            keys.remove(&sess.key);
        }
        if keys.is_empty() {
            sessions.remove(&sess.peer);
        }
        true
    }

    fn live_sessions(&self) -> Vec<Arc<Sess>> {
        let mut sessions = self.sessions.lock().expect("sessions");
        sessions.retain(|_, keys| {
            keys.retain(|_, sessions| {
                sessions.retain(|_, sess| sess.strong_count() != 0);
                !sessions.is_empty()
            });
            !keys.is_empty()
        });
        sessions.values().flat_map(HashMap::values).flat_map(HashMap::values)
            .filter_map(Weak::upgrade).collect()
    }

    fn session_count(&self) -> usize {
        self.live_sessions()
            .into_iter()
            // A session draining its close no longer carries application
            // traffic; only its own retransmissions remain.
            .filter(|sess| {
                !sess.closed.load(Ordering::Acquire) && !sess.draining.load(Ordering::Acquire)
            })
            .count()
    }

    fn close(&self) {
        if !self.alive.swap(false, Ordering::AcqRel) {
            return;
        }
        self.timer.close();
        if let Some(native) = &self.native { native.close(); }
        if let Some(tcp) = self.write_tcp.lock().expect("tcp").take() {
            let _ = tcp.shutdown(Shutdown::Both);
        }
        self.write_udp.lock().expect("udp").take();
        for sess in self.live_sessions() {
            sess.shutdown(false);
        }
        self.ready.lock().expect("ready").take();
    }
}

fn start_timer(link: &Arc<Link>) {
    let weak = Arc::downgrade(link);
    let timer = Arc::clone(&link.timer);
    thread::spawn(move || loop {
        if !timer.wait(Instant::now() + Duration::from_millis(100)) {
            break;
        }
        let Some(link) = weak.upgrade() else {
            break;
        };
        if !link.alive.load(Ordering::Acquire) {
            break;
        }
        link.tick();
    });
}

fn copy_deque(buf: &mut [u8], bytes: &mut VecDeque<u8>) -> usize {
    let n = buf.len().min(bytes.len());
    let (front, back) = bytes.as_slices();
    if n <= front.len() {
        buf[..n].copy_from_slice(&front[..n]);
    } else {
        let mid = front.len();
        buf[..mid].copy_from_slice(front);
        buf[mid..n].copy_from_slice(&back[..n - mid]);
    }
    bytes.drain(..n);
    n
}

impl Sess {
    fn new(
        link: Arc<Link>,
        id: u32,
        peer: SocketAddr,
        user: Identity,
        key: [u8; 32],
    ) -> Arc<Self> {
        Arc::new(Self {
            link,
            id,
            peer,
            user,
            key,
            pipe: Mutex::new(Pipe {
                bytes: VecDeque::new(),
                closed: false,
                phase: ClientPhase::Established,
                waiting: 0,
                task: None,
            }),
            cv: Condvar::new(),
            send_cv: Condvar::new(),
            send_task: Mutex::new(None),
            reorder: Mutex::new(Reorder {
                next: 0,
                held: BTreeMap::new(),
                held_bytes: 0,
                gap_acks: 0,
            }),
            send_window: Mutex::new(SendWindow {
                flights: BTreeMap::new(),
                recovery: udp::Recovery::new(u32::from(WINDOW)),
                cwnd: INITIAL_WINDOW,
                advertised: INITIAL_WINDOW,
                last_empty_ack: None,
            }),
            retry_at: AtomicU64::new(u64::MAX),
            ack_at: AtomicU64::new(u64::MAX),
            next_send: AtomicU32::new(0),
            open_response: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            close: Mutex::new(CloseDrain::default()),
            truncated: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            last_tx: Mutex::new(Instant::now()),
            last_rx: Mutex::new(Instant::now()),
            write_lock: Mutex::new(()),
            read_lock: Mutex::new(()),
        })
    }

    fn append(&self, bytes: &[u8]) {
        self.append_with_notification(bytes, true);
    }

    /// Returns whether a reader needs waking. UDP batches may defer that wake until
    /// the already-received packets have been dispatched, without waiting for more.
    fn append_with_notification(&self, bytes: &[u8], notify: bool) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let mut pipe = self.pipe.lock().expect("pipe");
        if self.link.tcp
            && bytes.len() <= PIPE_LIMIT
            && pipe.bytes.len().saturating_add(bytes.len()) > PIPE_LIMIT
        {
            // TCP has no per-session credit exchange. Keep the existing memory
            // bound and let its socket apply backpressure while the consumer
            // drains this session, instead of closing a healthy slow stream.
            let deadline = Instant::now() + DATA_IDLE;
            while !pipe.closed && pipe.bytes.len() + bytes.len() > PIPE_LIMIT {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    drop(pipe);
                    // The consumer stopped draining: the pipe overflowed, and
                    // the close is abortive instead of a graceful drain.
                    self.abort(true);
                    return false;
                }
                pipe.waiting += 1;
                pipe = self.cv.wait_timeout(pipe, left).expect("pipe").0;
                pipe.waiting -= 1;
            }
        }
        if pipe.closed {
            return false;
        }
        if pipe.bytes.len().saturating_add(bytes.len()) > PIPE_LIMIT {
            drop(pipe);
            // A receive overflow ends the flow at once: the session is broken,
            // not finishing, so no drain belongs here.
            self.abort(true);
            return false;
        }
        pipe.bytes.extend(bytes);
        let waiting = pipe.waiting != 0 || pipe.task.is_some();
        if notify {
            let task = pipe.task.take();
            let threads = pipe.waiting != 0;
            drop(pipe);
            if threads { self.cv.notify_all(); }
            if let Some(task) = task { task.wake(); }
        }
        waiting
    }

    fn wake_readers(&self) {
        let mut pipe = self.pipe.lock().expect("pipe");
        let threads = pipe.waiting != 0;
        let task = pipe.task.take();
        drop(pipe);
        if threads { self.cv.notify_all(); }
        if let Some(task) = task { task.wake(); }
    }

    fn wake_sender(&self) {
        if let Some(task) = self.send_task.lock().expect("send task").take() { task.wake(); }
    }

    /// Waits until the pipe holds bytes, for at most `wait` when given, and lets `take` take
    /// some of them.
    fn read_with(
        &self,
        wait: Option<Duration>,
        take: &mut dyn FnMut(&mut VecDeque<u8>) -> usize,
    ) -> io::Result<usize> {
        let mut pipe = self.pipe.lock().expect("pipe");
        let start = Instant::now();
        loop {
            if !pipe.bytes.is_empty() {
                let before = pipe.bytes.len();
                let n = take(&mut pipe.bytes);
                let after = pipe.bytes.len();
                if pipe.waiting != 0 {
                    self.cv.notify_all();
                }
                drop(pipe);
                self.read_space(before, after);
                return Ok(n);
            }
            if pipe.closed {
                // A close that arrived short of its announced sequence left the
                // flow truncated. Report that instead of a clean end, so no
                // reader mistakes a cut transfer for a complete one.
                if self.truncated.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, "truncated"));
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
            }
            let Some(wait) = wait else {
                pipe.waiting += 1;
                pipe = self.cv.wait(pipe).expect("cv");
                pipe.waiting -= 1;
                continue;
            };
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "idle"));
            }
            pipe.waiting += 1;
            let (next, status) = self.cv.wait_timeout(pipe, left).expect("cv");
            pipe = next;
            pipe.waiting -= 1;
            if status.timed_out() && pipe.bytes.is_empty() && !pipe.closed {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "idle"));
            }
        }
    }

    fn queued(&self) -> usize {
        self.pipe.lock().expect("pipe").bytes.len()
    }

    fn read_space(&self, before: usize, after: usize) {
        if !self.link.tcp && after < before {
            let fragment = fragment_size(false, self.link.mtu, 0);
            let reorder = self.reorder.lock().expect("reorder");
            if reorder.receive_room(before) < fragment && reorder.receive_room(after) >= fragment {
                drop(reorder);
                self.request_ack();
            }
        }
    }

    fn receive_window(&self) -> (u32, u16) {
        let reorder = self.reorder.lock().expect("reorder");
        let queued = self.queued();
        let room = if self.link.tcp {
            PIPE_LIMIT.saturating_sub(queued)
        } else {
            reorder.receive_room(queued)
        };
        let fragment = fragment_size(self.link.tcp, self.link.mtu, 0);
        (reorder.next, (room / fragment).min(WINDOW as usize) as u16)
    }

    fn unack(&self) -> u32 {
        self.reorder.lock().expect("reorder").next
    }

    fn push_in<'a>(&self, seq: u32, payload: Cow<'a, [u8]>) -> (Cow<'a, [u8]>, u8) {
        let mut reorder = self.reorder.lock().expect("reorder");
        let no_delivery = Cow::Borrowed(&[][..]);
        if seq.wrapping_sub(reorder.next) > WINDOW as u32 {
            return (no_delivery, 0);
        }
        if (self.link.tcp || seq != reorder.next)
            && reorder.held_bytes.saturating_add(payload.len()) > PIPE_LIMIT
        {
            return (no_delivery, 0);
        }
        if seq != reorder.next {
            if reorder.held.len() >= WINDOW as usize {
                return (no_delivery, 0);
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = reorder.held.entry(seq) {
                let len = payload.len();
                entry.insert(payload.into_owned());
                reorder.held_bytes += len;
                if !self.link.tcp {
                    return (no_delivery, reorder.gap_feedback());
                }
            }
            return (no_delivery, 0);
        }
        // Only the link's reader produces data for this session. Consumers
        // can therefore only increase this snapshot of free delivery space.
        let room = if self.link.tcp { PIPE_LIMIT } else { PIPE_LIMIT - self.queued() };
        if payload.len() > room {
            return (no_delivery, 0);
        }
        let mut out = payload;
        reorder.gap_acks = 0;
        reorder.next = reorder.next.wrapping_add(1);
        loop {
            let next = reorder.next;
            let Some(payload) = reorder.held.remove(&next) else {
                break;
            };
            reorder.held_bytes -= payload.len();
            if payload.len() > room - out.len() {
                // Leave this sequence unacknowledged. Its retransmission can
                // resume delivery when the application has drained the pipe.
                return (out, 0);
            }
            out.to_mut().extend(payload);
            reorder.next = next.wrapping_add(1);
        }
        // Packets already beyond a newly exposed gap can trigger recovery even
        // when the peer is waiting for acknowledgements before sending again.
        let gap_acks = if self.link.tcp { 0 } else { reorder.gap_feedback() };
        (out, gap_acks)
    }

    fn on_ack(&self, unack: u32, window: u16) {
        let mut state = self.send_window.lock().expect("UDP send window");
        let window = u32::from(window);
        let old_window = std::mem::replace(&mut state.advertised, window);
        // A peer may acknowledge the packet before it has sent OPEN_RESPONSE.
        // Keep retransmission of the request armed until the session is open.
        if self.waiting_for_open_response() {
            return;
        }
        if state.last_empty_ack == Some(unack) {
            // New tracked output invalidates this cache. A repeated empty
            // acknowledgement can still advertise newly available credit.
            drop(state);
            if old_window != window {
                self.send_cv.notify_all();
                self.wake_sender();
            }
            return;
        }
        let now = Instant::now();
        let SendWindow { flights: inflight, recovery, cwnd: congestion, .. } = &mut *state;
        let removed = acknowledge(inflight, unack, |flight| {
            if flight.tx == 1 {
                recovery.sample(now.saturating_duration_since(flight.sent));
            }
        });
        let cwnd = recovery.acknowledged(unack, removed as u32,
            *congestion, u32::from(WINDOW));
        *congestion = cwnd.max(INITIAL_WINDOW);
        // Only the first unacknowledged segment can be the gap indicated by
        // cumulative ACKs. Never walk or retransmit the entire pending window.
        let fast = inflight.get_mut(&unack).and_then(|flight| {
            flight.duplicate_acks = flight.duplicate_acks.saturating_add(1);
            if flight.tx != 1 || flight.duplicate_acks < 3 {
                return None;
            }
            flight.tx += 1;
            flight.duplicate_acks = 0;
            flight.sent = now;
            flight.timeout = recovery.timeout(flight.tx);
            let deadline = self.link.stamp(now + flight.timeout);
            self.retry_at.fetch_min(deadline, Ordering::Relaxed);
            *congestion = recovery.lost(self.next_send.load(Ordering::Relaxed),
                cwnd, INITIAL_WINDOW, false);
            Some((flight.kind, flight.payload.clone(), flight.fragment, deadline))
        });
        state.last_empty_ack = inflight.is_empty().then_some(unack);
        drop(state);
        if let Some((kind, payload, fragment, deadline)) = fast {
            self.link.schedule(deadline);
            let _ = self.emit_fragment(kind, unack, &payload, false, fragment);
        }
        if removed > 0 {
            // Acknowledgement progress keeps a closing session's stall clock
            // running: the close request still waits behind real progress.
            self.close.lock().expect("close").progress.replace(now);
            // Draining data advancing here may release the close request.
            let deadline = self
                .close
                .lock()
                .expect("close")
                .progress
                .map(|at| self.link.stamp(at + CLOSE_STALL));
            if let Some(deadline) = deadline {
                self.link.schedule(deadline);
            }
        }
        if removed > 0 || old_window != window {
            self.send_cv.notify_all();
            self.wake_sender();
        }
    }

    fn wait_slot(&self) -> io::Result<()> {
        if self.link.tcp {
            return Ok(());
        }
        let start = Instant::now();
        let mut state = self.send_window.lock().expect("UDP send window");
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let limit = state.cwnd.min(state.advertised);
            if limit > 0 && state.flights.len() < limit as usize {
                return Ok(());
            }
            if start.elapsed() > Duration::from_secs(60) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "window"));
            }
            let (next, _) = self
                .send_cv
                .wait_timeout(state, Duration::from_millis(200))
                .expect("cv");
            state = next;
        }
    }

    fn write_open(&self, payload: &[u8]) -> io::Result<()> {
        self.wait_slot()?;
        let seq = self.next_send.fetch_add(1, Ordering::Relaxed);
        self.emit(open_kind(self.link.role), seq, payload, true)?;
        Ok(())
    }

    fn write_app(&self, buf: &[u8], mut queue_wait: Option<Duration>) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.wait_open_response()?;
        let mode = self.link.low_entropy.load(Ordering::Relaxed) as u8;
        let max = fragment_size(self.link.tcp, self.link.mtu, mode);
        let kind = if mode == 0 {
            data_kind(self.link.role)
        } else if self.link.role == Role::Client {
            DATA_C2S_LOW
        } else {
            DATA_S2C_LOW
        };
        if self.link.tcp {
            return self.write_app_tcp(buf, kind, max);
        }
        for pdu in buf.chunks(meta::MAX_PDU) {
            let count = pdu.len().div_ceil(max);
            for (index, chunk) in pdu.chunks(max).enumerate() {
                if self.closed.load(Ordering::SeqCst) {
                    return Err(closed());
                }
                self.wait_slot()?;
                let fragment = (count - index - 1) as u8;
                if let Some(native) = &self.link.native {
                    native.submit_segment(self, kind, chunk, fragment, queue_wait)?;
                    queue_wait = Some(Duration::from_secs(60));
                } else {
                    let seq = self.next_send.fetch_add(1, Ordering::Relaxed);
                    self.emit_fragment(kind, seq, chunk, true, fragment)?;
                }
            }
        }
        Ok(())
    }

    /// Seals the segments of one write into the underlay's buffer and sends them together, up to
    /// `TCP_BATCH` at a time, or one by one while the underlay is slow. The wire is let go
    /// between sends, so sessions that share the underlay take turns. A segment that was sealed
    /// is always sent: its nonce is spent, and the next segment would not open without it.
    fn write_app_tcp(&self, buf: &[u8], kind: u8, max: usize) -> io::Result<()> {
        let mut wire = self.link.wire.lock().expect("wire order");
        wire.clear();
        let mut result = Ok(());
        'segments: for pdu in buf.chunks(meta::MAX_PDU) {
            let count = pdu.len().div_ceil(max);
            for (index, chunk) in pdu.chunks(max).enumerate() {
                if self.closed.load(Ordering::SeqCst) {
                    result = Err(closed());
                    break 'segments;
                }
                if !self.link.alive.load(Ordering::Acquire) {
                    result = Err(closed());
                    break 'segments;
                }
                let seq = self.next_send.fetch_add(1, Ordering::Relaxed);
                let sealed = self
                    .envelope(kind, seq, chunk.len(), (count - index - 1) as u8)
                    .and_then(|envelope| self.seal_tcp(&mut wire, &envelope, chunk));
                if let Err(error) = sealed {
                    result = Err(error);
                    break 'segments;
                }
                let limit = if self.link.slow.load(Ordering::Relaxed) {
                    0
                } else {
                    TCP_BATCH
                };
                if wire.len() >= limit {
                    let sent = self.send_wire(&wire);
                    wire.clear();
                    sent?;
                    drop(wire);
                    wire = self.link.wire.lock().expect("wire order");
                    wire.clear();
                }
            }
        }
        if !wire.is_empty() {
            let sent = self.send_wire(&wire);
            wire.clear();
            sent?;
        }
        result
    }

    fn waiting_for_open_response(&self) -> bool {
        !self.link.tcp
            && self.link.role == Role::Client
            && !self.open_response.load(Ordering::Acquire)
    }

    fn wait_open_response(&self) -> io::Result<()> {
        if !self.waiting_for_open_response() {
            return Ok(());
        }
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut pipe = self.pipe.lock().expect("pipe");
        loop {
            if pipe.closed {
                return Err(closed());
            }
            if self.open_response.load(Ordering::Acquire) {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            pipe.waiting += 1;
            pipe = self.cv.wait_timeout(pipe, left).expect("cv").0;
            pipe.waiting -= 1;
        }
    }

    fn emit(&self, kind: u8, seq: u32, payload: &[u8], remember: bool) -> io::Result<()> {
        self.emit_fragment(kind, seq, payload, remember, 0)
    }

    fn emit_fragment(
        &self,
        kind: u8,
        seq: u32,
        payload: &[u8],
        remember: bool,
        fragment: u8,
    ) -> io::Result<()> {
        let envelope = self.envelope(kind, seq, payload.len(), fragment)?;
        if remember && !self.link.tcp {
            self.remember(kind, seq, payload, fragment);
        }
        let result = self.write_wire(kind, &envelope, payload);
        if result.is_err() && remember {
            self.send_window.lock().expect("UDP send window").flights.remove(&seq);
        }
        result
    }

    fn remember(&self, kind: u8, seq: u32, payload: &[u8], fragment: u8) {
        let mut state = self.send_window.lock().expect("UDP send window");
        let sent = Instant::now();
        let timeout = state.recovery.timeout(1);
        state.last_empty_ack = None;
        state.flights.insert(
            seq,
            Flight {
                kind,
                payload: payload.to_vec(),
                sent,
                timeout,
                tx: 1,
                fragment,
                duplicate_acks: 0,
            },
        );
        let deadline = self.link.stamp(sent + timeout);
        let earlier = deadline < self.retry_at.fetch_min(deadline, Ordering::Relaxed);
        drop(state);
        if earlier {
            self.link.schedule(deadline);
        }
    }

    /// What goes around a payload of `payload_len` bytes: the metadata and the padding.
    fn envelope(
        &self,
        kind: u8,
        seq: u32,
        payload_len: usize,
        fragment: u8,
    ) -> io::Result<Envelope> {
        let mode = if meta::is_low(kind) {
            self.link.low_entropy.load(Ordering::Relaxed) as u8
        } else {
            0
        };
        let encoded_len = if mode == 0 {
            payload_len as u16
        } else {
            crate::entropy::encoded_len(payload_len, mode)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "低熵载荷长度无效"))?
        };
        let mask = low_mask(mode);
        let (prefix, suffix) = choose_padding(
            self.link.tcp,
            self.link.mtu,
            usize::from(encoded_len),
            meta::is_session(kind),
        );
        let plain = if meta::is_session(kind) {
            meta::session(kind, self.id, seq, payload_len as u16, suffix.len() as u8)
        } else {
            let (unack, window) = self.receive_window();
            meta::data(&Meta {
                kind,
                session: self.id,
                seq,
                unack,
                window,
                fragment,
                prefix: prefix.len() as u8,
                payload_len: encoded_len,
                suffix: suffix.len() as u8,
                low_mode: mode,
                low_mask: mask,
                extracted: if mode == 0 { 0 } else { payload_len as u16 },
                rotation: 0,
            })
        };
        Ok(Envelope {
            plain,
            prefix,
            suffix,
            mode,
            mask,
        })
    }

    fn send_ack(&self) -> io::Result<()> {
        if self.link.tcp || self.closed.load(Ordering::SeqCst) || self.waiting_for_open_response() {
            return Ok(());
        }
        let seq = self.next_send.load(Ordering::Relaxed).saturating_sub(1);
        self.emit(ack_kind(self.link.role), seq, &[], false)
    }

    fn request_ack(&self) {
        if self.link.tcp || self.closed.load(Ordering::Acquire)
            || self.ack_at.load(Ordering::Acquire) != u64::MAX
        {
            return;
        }
        let deadline = self.link.stamp(Instant::now() + udp::ACK_DELAY);
        if self.ack_at.compare_exchange(u64::MAX, deadline, Ordering::Release, Ordering::Relaxed).is_ok() {
            self.link.schedule(deadline);
        }
    }

    /// Handles the peer's closeSessionRequest. A close whose sequence runs
    /// ahead of the data that arrived means the peer sent it behind segments
    /// that are still missing here: hold the session open for a grace period
    /// and acknowledge the current sequence, which asks the peer to fill the
    /// gap. Segments beyond a gap also count: the close sequence must reach
    /// every hole before it. A close that matches the received data answers
    /// at once and closes cleanly.
    /// A segment the reorder buffer just delivered counts as close progress:
    /// during a remote close's grace period it either completes the peer's
    /// sequence — answering and closing at once — or extends the deadline for
    /// the holes still ahead.
    fn on_close_progress(&self, received: Instant) {
        let mut close = self.close.lock().expect("close");
        if !close.remote || close.remote_deadline.is_none() {
            return;
        }
        let complete = {
            let reorder = self.reorder.lock().expect("reorder");
            close.remote_seq.is_some_and(|seq| reorder.next == seq)
                && reorder.held.is_empty()
        };
        if complete {
            close.remote = false;
            close.remote_deadline = None;
            drop(close);
            let _ = self.send_close(true);
            let mut pipe = self.pipe.lock().expect("pipe");
            pipe.closed = true;
            drop(pipe);
            self.wake_readers();
            if !self.close.lock().expect("close").requested {
                self.finalize_close();
            }
            return;
        }
        let grace = close
            .remote_deadline
            .map(|at| at.saturating_duration_since(received))
            .filter(|grace| *grace > Duration::ZERO)
            .unwrap_or(Duration::from_millis(1));
        close.remote_deadline = Some(received + grace);
    }

    fn on_remote_close(&self, seq: u32, received: Instant) {
        if self.closed.load(Ordering::SeqCst) {
            // A session that already closed answers through its retired entry.
            return;
        }
        let missing = {
            let reorder = self.reorder.lock().expect("reorder");
            // Segments held beyond the close sequence mean a hole sits between
            // the received data and the close; the close sequence only covers
            // what precedes it.
            let beyond_gap = reorder
                .held
                .keys()
                .next_back()
                .is_some_and(|held| seq.wrapping_sub(*held) < (1 << 31));
            seq != reorder.next || beyond_gap
        };
        if !missing {
            // The peer's data is complete: answer and close. A local drain in
            // progress finishes on its own; the reader keeps what arrived.
            let _ = self.send_close(true);
            let close = self.close.lock().expect("close");
            let mut pipe = self.pipe.lock().expect("pipe");
            pipe.closed = true;
            drop(pipe);
            drop(close);
            self.wake_readers();
            return;
        }
        let mut close = self.close.lock().expect("close");
        close.remote = true;
        match close.remote_seq {
            None => close.remote_seq = Some(seq),
            Some(expected) if seq.wrapping_sub(expected) < (1 << 31) => {
                close.remote_seq = Some(seq);
            }
            _ => {}
        }
        // The peer's recovery timers pace the wait: about twice its
        // retransmission timeout once a round trip is measured, clamped to
        // the CLOSE_GRACE bounds.
        let grace = {
            let state = self.send_window.lock().expect("UDP send window");
            match state.recovery.mean {
                None => CLOSE_GRACE_DEFAULT,
                Some(mean) => mean
                    .saturating_add(state.recovery.deviation.saturating_mul(4))
                    .saturating_mul(2)
                    .clamp(CLOSE_GRACE_MIN, CLOSE_GRACE_MAX),
            }
        };
        close.remote_deadline = Some(received + grace);
        drop(close);
        // Tell the peer which sequence this side still misses, so the gap
        // retransmission starts instead of waiting for the close deadline.
        let _ = self.send_ack();
        self.link.schedule(self.link.stamp(received + grace));
    }

    fn send_close(&self, response: bool) {
        if self.link.alive.load(Ordering::SeqCst) {
            let seq = self.next_send.fetch_add(1, Ordering::Relaxed);
            let kind = if response {
                CLOSE_RESPONSE
            } else {
                CLOSE_REQUEST
            };
            let _ = self.emit(kind, seq, &[], false);
        }
    }

    /// Sends the local closeSessionRequest, assigning it the sequence number
    /// this close already reserved. A retransmission of the request reuses the
    /// same sequence, exactly as the data segments before it do.
    /// Sends the local closeSessionRequest, assigning it the sequence number
    /// this close reserved. The request is registered in the send window like
    /// a data segment, so the tick retransmits it on the same timers, but it
    /// is never acknowledged away by a cumulative ACK: only the peer's
    /// closeSessionResponse or the retransmission limit finishes it.
    fn send_close_request(&self, close: &mut CloseDrain) {
        let seq = close.request_seq.get_or_insert_with(|| {
            self.next_send.fetch_add(1, Ordering::Relaxed)
        });
        close.request_sent = true;
        close.request_tx = close.request_tx.saturating_add(1);
        let sent = Instant::now();
        let mut state = self.send_window.lock().expect("UDP send window");
        let timeout = if close.request_tx == 1 {
            state.recovery.timeout(1)
        } else {
            state
                .flights
                .get(seq)
                .map_or(state.recovery.timeout(close.request_tx), |flight| {
                    flight.timeout.saturating_mul(2)
                })
        };
        state.last_empty_ack = None;
        state.flights.insert(
            *seq,
            Flight {
                kind: CLOSE_REQUEST,
                payload: Vec::new(),
                sent,
                timeout,
                tx: 1,
                fragment: 0,
                duplicate_acks: 0,
            },
        );
        drop(state);
        let _ = self.emit(CLOSE_REQUEST, *seq, &[], false);
        // A refused send — a full native queue — leaves the flight in place:
        // its timeout arms the next drain pass, which re-emits the request
        // instead of losing it behind a swallowed error.
        let deadline = self.link.stamp(sent + timeout);
        let earlier = deadline < self.retry_at.fetch_min(deadline, Ordering::Relaxed);
        if earlier {
            self.link.schedule(deadline);
        }
    }

    /// The close drain drives the graceful close of a UDP session after the
    /// application stopped writing. Data segments keep retransmitting until the
    /// peer acknowledges them; the close request only follows the last of them,
    /// so a lost segment can no longer vanish behind the close. A close that
    /// stops making acknowledgement progress for CLOSE_STALL sends its request
    /// without waiting for the remaining data, instead of hanging on a dead
    /// path. Returns true when the close has finished and the session retires.
    fn drain_close(&self, close: &mut CloseDrain) -> bool {
        let now = Instant::now();
        if !close.request_sent {
            let stalled = close
                .progress
                .is_some_and(|at| now.saturating_duration_since(at) >= CLOSE_STALL);
            let pending = {
                let state = self.send_window.lock().expect("UDP send window");
                // The close request itself has not been sent; everything in
                // the window is data that must be acknowledged first.
                !state.flights.is_empty()
            };
            if pending && !stalled {
                // Data is still unacknowledged. The tick's retransmission loop
                // keeps working on it; the close request stays behind.
                return false;
            }
            self.send_close_request(close);
            return false;
        }
        if close.request_tx >= CLOSE_TX_LIMIT {
            return true;
        }
        let (elapsed, timeout) = {
            let state = self.send_window.lock().expect("UDP send window");
            let seq = close.request_seq.expect("the request has been sent");
            match state.flights.get(&seq) {
                None => return true,
                Some(flight) => (now.saturating_duration_since(flight.sent), flight.timeout),
            }
        };
        if elapsed < timeout {
            return false;
        }
        self.send_close_request(close);
        false
    }

    /// Ends the session at once, best-effort informing the peer. An abort is
    /// for broken flows — a receive overflow, a failed handshake, an underlay
    /// that went away: retransmitting unacknowledged data behind a close would
    /// serve nothing, so nothing is drained.
    fn abort(&self, request: bool) {
        let first = {
            let mut pipe = self.pipe.lock().expect("pipe");
            let first = !self.closed.load(Ordering::SeqCst);
            pipe.closed = true;
            if matches!(pipe.phase, ClientPhase::Lazy(_)) {
                pipe.phase = ClientPhase::Failed;
            }
            first
        };
        self.wake_readers();
        self.send_cv.notify_all();
        self.wake_sender();
        if first && request && self.link.alive.load(Ordering::SeqCst) {
            self.send_close(false);
        }
        self.finalize_close();
    }

    fn shutdown(&self, request: bool) {
        let (first, was_started) = {
            let mut pipe = self.pipe.lock().expect("pipe");
            let first = !self.closed.load(Ordering::SeqCst);
            pipe.closed = true;
            let started = !matches!(pipe.phase, ClientPhase::Lazy(_));
            if !started {
                pipe.phase = ClientPhase::Failed;
            }
            (first, started)
        };
        // Closing the pipe stops both directions of the application flow: the
        // writer can no longer add segments, and the reader still drains what
        // already arrived before it observes the end.
        self.wake_readers();
        self.send_cv.notify_all();
        self.wake_sender();
        let mut draining = false;
        if first && request && was_started {
            let mut close = self.close.lock().expect("close");
            if !close.requested {
                close.requested = true;
                close.progress.get_or_insert(Instant::now());
            }
            if self.link.tcp {
                // A stream underlay is ordered and reliable: writing the close
                // behind the data is enough, and the wire write blocks until
                // the underlay takes it. There is nothing left to drain.
                drop(close);
                self.send_close(false);
            } else if self.link.alive.load(Ordering::SeqCst) {
                self.drain_close(&mut close);
                draining = !drain_finished(&close);
                self.draining
                    .store(draining, Ordering::Release);
            }
        }
        if first && !draining {
            self.finalize_close();
        } else if first {
            // A UDP session still draining its close keeps its place in the
            // session table and its retransmission state. The tick drives the
            // drain to completion and then finalizes.
            let at = self
                .close
                .lock()
                .expect("close")
                .progress
                .expect("the drain just started")
                + CLOSE_STALL;
            self.link.schedule(self.link.stamp(at));
        }
    }

    /// The session ends: no more retransmission, no more dispatch, and the
    /// retired table answers retransmitted requests from the peer. Buffered
    /// bytes stay readable; the reader learns of the end from the pipe.
    fn finalize_close(&self) {
        let first = !self.closed.swap(true, Ordering::SeqCst);
        self.draining.store(false, Ordering::Release);
        if !first {
            return;
        }
        self.wake_readers();
        self.send_cv.notify_all();
        self.wake_sender();
        let removed = self.link.remove(self);
        if removed && !self.link.tcp {
            let mut retired = self.link.retired.lock().expect("retired");
            if retired.len() >= WINDOW as usize {
                if let Some(key) = retired
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(key, _)| *key)
                {
                    retired.remove(&key);
                }
            }
            retired.insert((self.peer, self.id), Instant::now());
        }
        self.send_window.lock().expect("UDP send window").flights.clear();
        if self.link.role == Role::Client
            && !self.link.reusable.load(Ordering::Acquire)
            && self.link.session_count() == 0
        {
            self.link.close();
        }
    }


    fn write_initial(&self, payload: &[u8]) -> io::Result<()> {
        if payload.len() <= meta::MAX_SESSION_PAYLOAD
            && self.link.low_entropy.load(Ordering::Relaxed) == 0
        {
            self.write_open(payload)
        } else {
            self.write_open(&[])?;
            self.write_app(payload, None)
        }
    }

    fn write_client(&self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let _write = self.write_lock.lock().expect("write");
        let lazy = {
            let mut pipe = self.pipe.lock().expect("pipe");
            if self.closed.load(Ordering::Acquire) || pipe.closed {
                return Err(closed());
            }
            if matches!(pipe.phase, ClientPhase::Lazy(_)) {
                self.cv.notify_all();
                match std::mem::replace(&mut pipe.phase, ClientPhase::AwaitReply) {
                    ClientPhase::Lazy(request) => Some(request),
                    _ => unreachable!(),
                }
            } else {
                None
            }
        };
        let result = if let Some(mut request) = lazy {
            request.extend_from_slice(payload);
            self.write_initial(&request)
        } else {
            self.write_app(payload, None)
        };
        // Native UDP rejects a whole write before allocating its first sequence
        // when the shared send queue is full. Other errors can be partial.
        result.map_err(|error| {
            if self.link.native.is_some() && error.kind() == io::ErrorKind::WouldBlock {
                return error;
            }
            self.abort(true);
            if kerlico_shared::udp_send_refused(&error) {
                // A window or queue timeout after the first fragment is fatal.
                // Never let a relay treat a closed stream as a refused datagram.
                io::Error::new(io::ErrorKind::BrokenPipe, error)
            } else {
                error
            }
        })
    }

    fn read_client(&self, buf: &mut [u8], wait: Option<Duration>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.read_client_with(wait, &mut |bytes| copy_deque(buf, bytes))
    }

    /// Like `read_client`, but `take` takes the bytes from the pipe.
    fn read_client_with(
        &self,
        wait: Option<Duration>,
        take: &mut dyn FnMut(&mut VecDeque<u8>) -> usize,
    ) -> io::Result<usize> {
        let _read = self.read_lock.lock().expect("read");
        let deadline = wait.map(|duration| Instant::now() + duration);
        loop {
            let mut pipe = self.pipe.lock().expect("pipe");
            match &pipe.phase {
                ClientPhase::Established => break,
                ClientPhase::Failed => return Err(closed()),
                ClientPhase::AwaitReply => {
                    drop(pipe);
                    let result = read_socks_reply_for(
                        self,
                        Some(remaining(deadline)?.unwrap_or(HANDSHAKE_TIMEOUT)),
                    );
                    match result {
                        Ok(()) => self.pipe.lock().expect("pipe").phase = ClientPhase::Established,
                        Err(error) => {
                            if error.kind() != io::ErrorKind::TimedOut {
                                self.pipe.lock().expect("pipe").phase = ClientPhase::Failed;
                                self.abort(true);
                            }
                            return Err(error);
                        }
                    }
                }
                ClientPhase::Lazy(_) => {
                    if pipe.closed {
                        return Err(closed());
                    }
                    let left = remaining(deadline)?;
                    pipe.waiting += 1;
                    pipe = match left {
                        Some(wait) => self.cv.wait_timeout(pipe, wait).expect("cv").0,
                        None => self.cv.wait(pipe).expect("cv"),
                    };
                    pipe.waiting -= 1;
                }
            }
        }
        self.read_with(remaining(deadline)?, take)
    }

    #[cfg(test)]
    fn write_low_entropy(&self, payload: &[u8]) -> io::Result<()> {
        self.link.low_entropy.store(1, Ordering::Relaxed);
        self.write_client(payload)
    }

    fn send_wire(&self, wire: &[u8]) -> io::Result<()> {
        if self.link.tcp {
            let tcp = self
                .link
                .write_tcp
                .lock()
                .expect("tcp")
                .clone()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "tcp"))?;
            let started = Instant::now();
            if let Err(error) = write_all_timeout(tcp.as_ref(), wire) {
                // All multiplexed sessions share one ordered nonce sequence.
                // A failed batch may already have left a partial record on TCP.
                // Retire the link before another writer acquires the wire lock.
                self.link.close();
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, error));
            }
            if wire.len() >= 16 * 1024 {
                // A write that waited for the peer marks the underlay as slow. Its next segments
                // go out one by one, so sessions that share it wait for a segment, not a batch.
                let waited = started.elapsed() > Duration::from_millis(5);
                self.link.slow.store(waited, Ordering::Relaxed);
            }
        } else {
            let udp = self.link.write_udp.lock().expect("udp");
            let udp = udp
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "udp"))?;
            if udp.send(wire)? != wire.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        *self.last_tx.lock().expect("tx") = Instant::now();
        *self.link.last_activity.lock().expect("activity") = Instant::now();
        Ok(())
    }

    fn write_wire(&self, kind: u8, envelope: &Envelope, payload: &[u8]) -> io::Result<()> {
        // Check under the carrier's send lock. Cancellation may have won the
        // race with a lazy OPEN or a retransmission waiting behind another flow.
        let check = || {
            if !self.link.alive.load(Ordering::Acquire)
                || (self.closed.load(Ordering::Acquire) && !matches!(kind, CLOSE_REQUEST | CLOSE_RESPONSE))
            {
                return Err(closed());
            }
            Ok(())
        };
        if let Some(native) = &self.link.native {
            native.submit(self.peer, None, |wire| {
                check()?;
                self.seal_udp(wire, envelope, payload)
            })?;
            self.sent_now();
            return Ok(());
        }
        let mut wire = self.link.wire.lock().expect("wire order");
        check()?;
        wire.clear();
        if self.link.tcp {
            self.seal_tcp(&mut wire, envelope, payload)?;
        } else {
            self.seal_udp(&mut wire, envelope, payload)?;
        }
        let sent = self.send_wire(&wire);
        wire.clear();
        sent
    }

    fn sent_now(&self) {
        let now = Instant::now();
        *self.last_tx.lock().expect("tx") = now;
        *self.link.last_activity.lock().expect("activity") = now;
    }

    fn seal_udp(&self, wire: &mut Vec<u8>, envelope: &Envelope, payload: &[u8]) -> io::Result<()> {
        let nonce = crypto::nonce_with_hint(&self.user.username);
        let mut dir = Direction::from_key(self.key);
        wire.extend_from_slice(&nonce);
        dir.seal_at_into(&nonce, &envelope.plain, wire);
        wire.extend_from_slice(&envelope.prefix);
        if !payload.is_empty() {
            if envelope.mode == 0 {
                dir.seal_at_into(&nonce, payload, wire);
            } else {
                wire.extend(low_body(dir.seal_at(&nonce, payload), envelope.mode, envelope.mask)?);
            }
        }
        wire.extend_from_slice(&envelope.suffix);
        Ok(())
    }

    /// Seals one TCP segment after what `wire` already holds. The caller holds the wire, so the
    /// order of the nonces is the order on the underlay.
    fn seal_tcp(&self, wire: &mut Vec<u8>, envelope: &Envelope, payload: &[u8]) -> io::Result<()> {
        let mut guard = self.link.send_dir.lock().expect("send");
        let dir = guard
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "发送密钥未就绪"))?;
        dir.seal_into(&self.user.username, &envelope.plain, wire);
        wire.extend_from_slice(&envelope.prefix);
        if !payload.is_empty() {
            if envelope.mode == 0 {
                dir.seal_into(&self.user.username, payload, wire);
            } else {
                wire.extend(low_body(
                    dir.seal(&self.user.username, payload),
                    envelope.mode,
                    envelope.mask,
                )?);
            }
        }
        wire.extend_from_slice(&envelope.suffix);
        Ok(())
    }

    fn tick(&self) {
        if self.link.tcp {
            return;
        }
        let mut close = self.close.lock().expect("close");
        if close.remote && close.remote_deadline.is_some_and(|at| at <= Instant::now()) {
            // The peer's close ran ahead of its data and the grace period let
            // the retransmitted gaps arrive. Whatever is still missing is lost:
            // record the truncation before the reader drains the prefix.
            close.remote_deadline = None;
            let truncated = {
                let reorder = self.reorder.lock().expect("reorder");
                close.remote_seq.is_some_and(|seq| reorder.next != seq)
            };
            if truncated {
                self.truncated.store(true, Ordering::Release);
            }
            let local_drain = close.requested;
            close.remote = false;
            drop(close);
            let _ = self.send_close(true);
            self.wake_readers();
            if !local_drain {
                // The local side never asked to close: this retirement is the
                // answer to the peer's request, not the start of a local drain.
                self.pipe.lock().expect("pipe").closed = true;
                self.finalize_close();
            }
            return;
        }
        let retire = close.requested && self.drain_close(&mut close);
        drop(close);
        if retire {
            // The close request is retransmitted out: the session can retire.
            self.finalize_close();
            return;
        }
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        if self.last_rx.lock().expect("rx").elapsed() > DATA_IDLE {
            self.shutdown(true);
            return;
        }
        let now = Instant::now();
        let stamp = self.link.stamp(now);
        let ack = self.ack_at.load(Ordering::Acquire);
        if ack <= stamp && self.ack_at.compare_exchange(ack, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            // Clear before reading the receive sequence. Concurrent data is
            // either covered by this ACK or schedules another one.
            if self.send_ack().is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                )
            }) {
                self.request_ack();
            }
        }
        self.link.schedule(self.ack_at.load(Ordering::Acquire));
        let due = if self.retry_at.load(Ordering::Relaxed) <= stamp {
            let mut state = self.send_window.lock().expect("UDP send window");
            let SendWindow { flights: inflight, recovery, cwnd, .. } = &mut *state;
            let mut due = Vec::new();
            for (seq, flight) in inflight.iter_mut() {
                if now.saturating_duration_since(flight.sent) < flight.timeout {
                    continue;
                }
                if flight.kind == CLOSE_REQUEST {
                    // The close request's retransmission budget belongs to the
                    // close drain, which also counts its transmissions.
                    continue;
                }
                if flight.tx >= 20 {
                    drop(state);
                    self.shutdown(false);
                    return;
                }
                flight.tx = flight.tx.saturating_add(1);
                flight.sent = now;
                flight.timeout = recovery.timeout(flight.tx);
                flight.duplicate_acks = 0;
                due.push((*seq, flight.kind, flight.payload.clone(), flight.fragment));
            }
            if !due.is_empty() {
                *cwnd = recovery.lost(self.next_send.load(Ordering::Relaxed), *cwnd, INITIAL_WINDOW, true);
            }
            let next = inflight.values().map(|flight| self.link.stamp(flight.sent + flight.timeout))
                .min().unwrap_or(u64::MAX);
            // Senders also update this field under the inflight lock.
            self.retry_at.store(next, Ordering::Relaxed);
            due
        } else {
            Vec::new()
        };
        self.link.schedule(self.retry_at.load(Ordering::Relaxed));
        for (seq, kind, payload, fragment) in due {
            let _ = self.emit_fragment(kind, seq, &payload, false, fragment);
        }
        if self.last_tx.lock().expect("tx").elapsed() > Duration::from_secs(5) {
            let _ = self.send_ack();
        }
        // Keep the timer armed while a close is draining or a remote close is
        // holding the session open for its missing segments.
        let close = self.close.lock().expect("close");
        let drain_wait = if close.requested && !close.request_sent {
            close.progress.map(|at| at + CLOSE_STALL)
        } else {
            None
        };
        let remote_wait = close.remote_deadline;
        if let Some(at) = drain_wait.map(|at| self.link.stamp(at)).min(remote_wait.map(|at| self.link.stamp(at))) {
            self.link.schedule(at);
        }
    }
}

impl Conn {
    /// Check only at handoff. Previously accepted streams remain usable.
    pub fn account_is_current(&self) -> bool {
        match &self.kind {
            ConnKind::Stream(sess) => sess.user.is_current(),
            ConnKind::Leg(leg) => leg.sess.user.is_current(),
        }
    }

    pub fn supports_async(&self) -> bool {
        matches!(&self.kind, ConnKind::Stream(sess) if sess.link.native.is_some())
    }

    pub fn into_async(self) -> kerlico_shared::AsyncTcp {
        native::stream(self)
    }
    #[cfg(test)]
    fn write_low_entropy(&self, payload: &[u8]) -> io::Result<()> {
        let ConnKind::Stream(sess) = &self.kind else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "leg"));
        };
        sess.write_low_entropy(payload)
    }

    pub fn read_user(&self, buf: &mut [u8]) -> io::Result<usize> {
        match &self.kind {
            ConnKind::Stream(sess) => sess.read_client(buf, None),
            ConnKind::Leg(leg) => leg.read(buf),
        }
    }

    pub fn read_for(&self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        match &self.kind {
            ConnKind::Stream(sess) => sess.read_client(buf, Some(wait)),
            ConnKind::Leg(leg) => leg.read_for(buf, wait),
        }
    }

    /// Waits like `read_for` and hands over everything a stream session has queued by swapping
    /// the queue with `spare`, which comes back holding the bytes. The caller clears it before
    /// the next call; the two queues keep their capacity. `None` for a UDP leg, whose reads keep
    /// datagram boundaries.
    pub fn read_queued_for(
        &self,
        spare: &mut VecDeque<u8>,
        wait: Duration,
    ) -> Option<io::Result<usize>> {
        let ConnKind::Stream(sess) = &self.kind else {
            return None;
        };
        spare.clear();
        Some(sess.read_client_with(Some(wait), &mut |bytes| {
            std::mem::swap(spare, bytes);
            spare.len()
        }))
    }

    pub fn write_user(&self, buf: &[u8]) -> io::Result<()> {
        match &self.kind {
            ConnKind::Stream(sess) => sess.write_client(buf),
            ConnKind::Leg(leg) => leg.write(&leg.host, leg.port, buf),
        }
    }

    pub fn datagram_session(&self) -> Option<&Arc<DatagramSession>> {
        match &self.kind {
            ConnKind::Stream(_) => None,
            ConnKind::Leg(leg) => Some(&leg.datagrams),
        }
    }

    /// A live UDP association can keep a previously accepted destination
    /// after the login retires. Closing the association invalidates it.
    pub fn datagram_is_open(&self) -> bool {
        matches!(&self.kind, ConnKind::Leg(leg) if !leg.is_closed())
    }

    pub fn write_datagram(&self, source: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let ConnKind::Leg(leg) = &self.kind else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP association required"));
        };
        leg.write(&source.ip().to_string(), source.port(), payload)
    }
}

impl Conn {
    pub fn close(&self) {
        match &self.kind {
            ConnKind::Stream(sess) => sess.shutdown(true),
            ConnKind::Leg(leg) => leg.close(),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.close();
    }
}

impl Assoc {
    pub fn send_to(&self, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        let packet = udp_datagram(host, port, payload)?;
        write_frame(&self.sess, &packet)
    }

    pub fn recv_from(&self) -> io::Result<(String, u16, Vec<u8>)> {
        self.recv_for(DATA_IDLE)
    }

    pub fn recv_for(&self, wait: Duration) -> io::Result<(String, u16, Vec<u8>)> {
        let _read = self.sess.read_lock.lock().expect("read");
        let packet = read_frame_for(&self.sess, wait)?;
        parse_datagram(&packet)
    }

    pub fn close(&self) {
        self.sess.shutdown(true);
    }
}

impl Drop for Assoc {
    fn drop(&mut self) {
        self.close();
    }
}

impl Leg {
    fn push(&self, payload: Vec<u8>) {
        let mut queue = self.queue.lock().expect("leg");
        if queue.closed || self.session_closed() || queue.later.len() >= 64 {
            return;
        }
        queue.later.push_back(payload);
        self.cv.notify_all();
    }

    fn close(&self) {
        let mut queue = self.queue.lock().expect("leg");
        queue.closed = true;
        queue.later.clear();
        self.cv.notify_all();
    }

    fn session_closed(&self) -> bool {
        self.sess.closed.load(Ordering::Acquire) || !self.sess.link.alive.load(Ordering::Acquire)
    }

    fn is_closed(&self) -> bool {
        self.queue.lock().expect("leg").closed || self.session_closed()
    }

    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_for(buf, DATA_IDLE)
    }

    fn read_for(&self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        let deadline = Instant::now() + wait;
        let mut queue = self.queue.lock().expect("leg");
        loop {
            if queue.closed || self.session_closed() {
                return Err(closed());
            }
            if let Some(packet) = queue.later.front() {
                if packet.len() > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "缓冲区不足以容纳完整数据报",
                    ));
                }
                let packet = queue.later.pop_front().expect("packet");
                buf[..packet.len()].copy_from_slice(&packet);
                return Ok(packet.len());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            let (next, _) = self.cv.wait_timeout(queue, left).expect("leg");
            queue = next;
        }
    }

    fn write(&self, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        if self.is_closed() {
            return Err(closed());
        }
        let packet = udp_datagram(host, port, payload)?;
        write_frame(&self.sess, &packet)
    }
}

fn reader_tcp(tcp: TcpStream, link: Arc<Link>, peer: SocketAddr) {
    let mut input = TcpInput::new(tcp);
    let mut recv: Option<Direction> = None;
    loop {
        if !link.alive.load(Ordering::SeqCst) {
            break;
        }
        match read_tcp_segment(&mut input, &mut recv, &link, peer) {
            Ok(true) => {}
            Ok(false) => link.tick(),
            Err(_) => {
                link.close();
                break;
            }
        }
    }
}

/// Bytes read from a TCP underlay and not consumed yet. A segment is opened where it lies, so
/// its payload is copied once, into the session it belongs to.
struct TcpInput {
    tcp: TcpStream,
    buf: Vec<u8>,
    head: usize,
    tail: usize,
}

impl TcpInput {
    fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            buf: Vec::new(),
            head: 0,
            tail: 0,
        }
    }

    /// Waits until the next `n` bytes are there. With `allow_idle`, a read that times out before
    /// the first of them reports `WouldBlock`; once some arrived the rest may take 20 seconds.
    fn fill(&mut self, n: usize, allow_idle: bool) -> io::Result<()> {
        if self.tail - self.head >= n {
            return Ok(());
        }
        if self.buf.is_empty() {
            self.buf.resize(TCP_INPUT, 0);
        }
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
        } else if self.buf.len() - self.head < n {
            self.buf.copy_within(self.head..self.tail, 0);
            self.tail -= self.head;
            self.head = 0;
        }
        let start = Instant::now();
        while self.tail - self.head < n {
            match self.tcp.read(&mut self.buf[self.tail..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tcp")),
                Ok(read) => self.tail += read,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    if allow_idle && self.tail == self.head {
                        return Err(io::Error::new(io::ErrorKind::WouldBlock, "idle"));
                    }
                    if start.elapsed() > Duration::from_secs(20) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "接收完整段超时"));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The next `n` bytes, which `fill` made sure are there.
    fn take(&mut self, n: usize) -> &mut [u8] {
        let start = self.head;
        self.head += n;
        &mut self.buf[start..start + n]
    }

    fn skip(&mut self, n: u8) -> io::Result<()> {
        let n = usize::from(n);
        self.fill(n, false)?;
        self.take(n);
        Ok(())
    }
}

fn reader_udp(socket: UdpSocket, link: Arc<Link>) {
    let mut input = receive::Packets::new();
    let mut wakes = Vec::new();
    while link.alive.load(Ordering::SeqCst) {
        let result = input.read(&socket, |peer, bytes| {
            if let Some(incoming) = parse_udp_packet(bytes, peer, &link) {
                dispatch_with_wakes(&link, incoming, Some(&mut wakes));
            }
        });
        // No socket wait takes place between receiving a batch and releasing its
        // readers. Each session is notified at most once, including short batches.
        for sess in wakes.drain(..) {
            sess.wake_readers();
        }
        match result {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                link.tick();
            }
            Err(_) => break,
        }
    }
    link.close();
}

enum PacketSource {
    Session(Arc<Sess>),
    Account { key: [u8; 32], user: Identity },
}

struct Incoming<'a> {
    peer: SocketAddr,
    meta: Meta,
    payload: Cow<'a, [u8]>,
    source: PacketSource,
}

fn dispatch_with_wakes(
    link: &Arc<Link>,
    incoming: Incoming<'_>,
    wakes: Option<&mut Vec<Arc<Sess>>>,
) {
    if !from_peer(link.role, incoming.meta.kind) {
        return;
    }
    let received = Instant::now();
    if link.tcp || link.role == Role::Client {
        *link.last_activity.lock().expect("activity") = received;
    }
    let looked_up;
    let existing = match &incoming.source {
        PacketSource::Session(sess) => Some(sess),
        PacketSource::Account { key, .. } => {
            looked_up = link.get(incoming.peer, incoming.meta.session);
            if looked_up.as_ref().is_some_and(|sess| sess.key != *key) {
                return;
            }
            looked_up.as_ref()
        }
    };
    if let Some(sess) = existing {
        *sess.last_rx.lock().expect("rx") = received;
    }
    if meta::is_ack(incoming.meta.kind) {
        if let Some(sess) = existing {
            sess.on_ack(incoming.meta.unack, incoming.meta.window);
        }
        return;
    }
    if incoming.meta.kind == CLOSE_REQUEST || incoming.meta.kind == CLOSE_RESPONSE {
        if let Some(sess) = existing {
            if sess.link.tcp {
                // A stream underlay delivers in order: a close behind the
                // data is complete by construction. Answer and close at once.
                if incoming.meta.kind == CLOSE_REQUEST {
                    sess.send_close(true);
                }
                sess.shutdown(false);
            } else if incoming.meta.kind == CLOSE_REQUEST {
                sess.on_remote_close(incoming.meta.seq, received);
            } else {
                // Only a close request this side really sent accepts the
                // response; a stray response for a never-sent request must
                // not retire a live session.
                let close = sess.close.lock().expect("close");
                if close.request_sent {
                    drop(close);
                    sess.shutdown(false);
                }
            }
        }
        return;
    }
    if incoming.meta.kind == OPEN_REQUEST && link.role == Role::Server {
        if incoming.meta.session == 0 {
            return;
        }
        if link
            .retired
            .lock()
            .expect("retired")
            .contains_key(&(incoming.peer, incoming.meta.session))
        {
            return;
        }
        if let Some(sess) = existing {
            let _ = sess.send_ack();
            return;
        }
        if matches!(&incoming.source, PacketSource::Account { user, .. } if !user.is_current())
            || link.session_count() >= WINDOW as usize
        {
            close_unknown(link, incoming);
            return;
        }
        let PacketSource::Account { key, user } = incoming.source else { return };
        let sess = Sess::new(Arc::clone(link), incoming.meta.session, incoming.peer, user, key);
        let (delivered, _) = sess.push_in(incoming.meta.seq, incoming.payload);
        sess.append(&delivered);
        if !link.insert(Arc::clone(&sess)) {
            sess.shutdown(false);
            return;
        }
        if !link.tcp {
            let _ = sess.send_ack();
        }
        if link.native.is_none() && sess.write_open(&[]).is_err() {
            sess.shutdown(false);
            return;
        }
        let link = Arc::clone(link);
        thread::spawn(move || handshake(sess, link));
        return;
    }
    if incoming.meta.kind == OPEN_RESPONSE && link.role == Role::Client {
        if let Some(sess) = existing {
            let (delivered, _) = sess.push_in(incoming.meta.seq, incoming.payload);
            sess.append(&delivered);
            if incoming.meta.seq == 0 && sess.unack() != 0 && !sess.open_response.load(Ordering::Acquire) {
                if !link.tcp {
                    let mut state = sess.send_window.lock().expect("UDP send window");
                    if let Some(request) = state.flights.remove(&0) {
                        if request.tx == 1 {
                            state.recovery.sample(received.saturating_duration_since(request.sent));
                        }
                    }
                }
                let _pipe = sess.pipe.lock().expect("pipe");
                sess.open_response.store(true, Ordering::Release);
                sess.cv.notify_all();
            }
            if !link.tcp {
                let _ = sess.send_ack();
            }
        }
        return;
    }
    if meta::is_data(incoming.meta.kind) {
        let Some(sess) = existing else {
            close_unknown(link, incoming);
            return;
        };
        if !link.tcp {
            sess.on_ack(incoming.meta.unack, incoming.meta.window);
        }
        let (delivered, gap_acks) = sess.push_in(incoming.meta.seq, incoming.payload);
        if let Some(wakes) = wakes {
            if sess.append_with_notification(&delivered, false)
                && !wakes.iter().any(|waiting| Arc::ptr_eq(waiting, sess))
            {
                wakes.push(Arc::clone(sess));
            }
        } else {
            sess.append(&delivered);
        }
        if !link.tcp {
            for _ in 0..gap_acks {
                let _ = sess.send_ack();
            }
            sess.request_ack();
        }
        if !delivered.is_empty() {
            sess.on_close_progress(received);
        }
    }
}

fn close_unknown(link: &Arc<Link>, incoming: Incoming<'_>) {
    let PacketSource::Account { key, user } = incoming.source else { return };
    let sess = Sess::new(
        Arc::clone(link),
        incoming.meta.session,
        incoming.peer,
        user,
        key,
    );
    sess.send_close(false);
    sess.shutdown(false);
}

fn handshake(sess: Arc<Sess>, link: Arc<Link>) {
    let ready = link.ready.lock().expect("ready").clone();
    let Some(ready) = ready else {
        sess.shutdown(false);
        return;
    };
    // A full UDP queue must not retire a session just after its OPEN was
    // acknowledged. Only this worker can wait for space, never the reactor.
    if let Some(native) = &link.native {
        if native.submit_segment(&sess, OPEN_RESPONSE, &[], 0, Some(HANDSHAKE_TIMEOUT)).is_err() {
            sess.shutdown(false);
            return;
        }
    }
    let request = match read_socks(&sess) {
        Ok(request) => request,
        Err(_) => {
            sess.abort(true);
            return;
        }
    };
    if !sess.user.is_current() {
        sess.abort(true);
        return;
    }
    if sess.write_app(&socks_reply(), Some(HANDSHAKE_TIMEOUT)).is_err() {
        sess.shutdown(false);
        return;
    }
    if request.command == 1 {
        let _ = ready.send(Ready {
            username: sess.user.username.clone(),
            target: request.target,
            udp: false,
            peer: sess.peer,
            conn: Conn {
                kind: ConnKind::Stream(sess),
            },
        });
        return;
    }
    if request.command == 3 {
        fanout(sess, ready);
        return;
    }
    sess.shutdown(true);
}

fn fanout(sess: Arc<Sess>, ready: Sender<Ready>) {
    let datagrams = Arc::new(DatagramSession::new(true));
    let mut legs: HashMap<(String, u16), Weak<Leg>> = HashMap::new();
    while let Ok(packet) = read_frame(&sess) {
        if sess.closed.load(Ordering::Acquire) || !sess.link.alive.load(Ordering::Acquire) {
            break;
        }
        let (host, port, payload) = match parse_datagram(&packet) {
            Ok(parsed) => parsed,
            Err(_) => break,
        };
        let key = (host.to_ascii_lowercase(), port);
        if let Some(leg) = legs.get(&key).and_then(Weak::upgrade) {
            if !leg.is_closed() {
                leg.push(payload);
                continue;
            }
        }
        // Existing UDP destinations can drain normally, but a retired
        // association cannot open another one, even under the same username.
        if !sess.user.is_current() {
            continue;
        }
        legs.retain(|_, leg| leg.strong_count() != 0);
        let leg = Arc::new(Leg {
            sess: Arc::clone(&sess),
            datagrams: Arc::clone(&datagrams),
            host: host.clone(),
            port,
            queue: Mutex::new(LegQueue {
                later: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
        });
        leg.push(payload);
        legs.insert(key, Arc::downgrade(&leg));
        if ready
            .send(Ready {
                username: sess.user.username.clone(),
                target: Target { host, port },
                udp: true,
                peer: sess.peer,
                conn: Conn {
                    kind: ConnKind::Leg(leg),
                },
            })
            .is_err()
        {
            break;
        }
    }
    for leg in legs.values().filter_map(Weak::upgrade) {
        leg.close();
    }
    sess.shutdown(true);
}

fn open_connect(link: &Arc<Link>, target: &Target, early: &[u8]) -> io::Result<Conn> {
    let mut payload = socks_request(1, &target.host, target.port)?;
    payload.extend_from_slice(early);
    let sess = open_raw(link)?;
    if let Err(error) = sess
        .write_initial(&payload)
        .and_then(|_| read_socks_reply(&sess))
    {
        sess.abort(true);
        return Err(error);
    }
    Ok(Conn {
        kind: ConnKind::Stream(sess),
    })
}

fn open_raw(link: &Arc<Link>) -> io::Result<Arc<Sess>> {
    if !link.alive.load(Ordering::Acquire) {
        return Err(closed());
    }
    let id = loop {
        let candidate = random_u32().max(1);
        if link.get(link.remote, candidate).is_none()
            && !link
                .retired
                .lock()
                .expect("retired")
                .contains_key(&(link.remote, candidate))
        {
            break candidate;
        }
    };
    let user = link.bound_user.lock().expect("user").clone();
    let key = link.key_bytes()?;
    let sess = Sess::new(Arc::clone(link), id, link.remote, user, key);
    if !link.insert(Arc::clone(&sess)) {
        return Err(closed());
    }
    Ok(sess)
}

/// Reads one segment from a TCP underlay and hands it to its session. `Ok(false)` means the
/// underlay was idle.
fn read_tcp_segment(
    input: &mut TcpInput,
    recv: &mut Option<Direction>,
    link: &Arc<Link>,
    peer: SocketAddr,
) -> io::Result<bool> {
    let first = recv.is_none();
    let header_len = if first { 24 + 32 + 16 } else { 32 + 16 };
    match input.fill(header_len, true) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
        Err(error) => return Err(error),
    }
    let header = input.take(header_len);
    if first && crate::replay::reject(&header[..16], None) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "replay"));
    }
    let meta = if let Some(direction) = recv.as_mut() {
        let len = direction
            .open_next_in_place(header)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "decrypt"))?;
        meta::parse(&header[..len])?
    } else {
        let (opened, registration) = link.accounts.open(header)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "user"))?;
        if link.role == Role::Server {
            *link.send_dir.lock().expect("send") = Some(opened.direction.fork_send());
        }
        *link.bound_user.lock().expect("user") = Identity { username: opened.username, registration };
        *recv = Some(opened.direction);
        meta::parse(&opened.plain)?
    };
    let direction = recv.as_mut().expect("receive key");
    input.skip(meta.prefix)?;
    let len = meta.payload_len as usize;
    let low;
    let payload: &[u8] = if len == 0 {
        &[]
    } else {
        input.fill(len + 16, false)?;
        let wire = input.take(len + 16);
        if meta::is_low(meta.kind) {
            let mut body = crate::entropy::decode(
                &wire[..len],
                meta.extracted as usize,
                meta.low_mode,
                meta.low_mask,
                meta.rotation,
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "low entropy"))?;
            body.extend_from_slice(&wire[len..]);
            low = direction
                .open_next(body)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload"))?;
            &low
        } else {
            let plain = direction
                .open_next_in_place(wire)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload"))?;
            &wire[..plain]
        }
    };
    let suffix = meta.suffix;
    deliver_tcp(link, peer, meta, payload, direction.key_bytes());
    input.skip(suffix)?;
    Ok(true)
}

/// Hands a TCP segment to its session. Data in order goes from the read buffer straight into the
/// session; every other segment takes the common path.
fn deliver_tcp(link: &Arc<Link>, peer: SocketAddr, meta: Meta, payload: &[u8], key: [u8; 32]) {
    let source = match link.get(peer, meta.session) {
        Some(sess) => PacketSource::Session(sess),
        None => PacketSource::Account {
            key,
            user: link.bound_user.lock().expect("user").clone(),
        },
    };
    dispatch_with_wakes(link, Incoming { peer, meta, payload: Cow::Borrowed(payload), source }, None);
}

fn parse_udp_packet<'a>(packet: &'a mut [u8], peer: SocketAddr, link: &Link) -> Option<Incoming<'a>> {
    if packet.len() < 72 || crate::replay::reject(&packet[..16], Some(peer)) {
        return None;
    }
    let (header, body) = packet.split_at_mut(72);
    let nonce = header[..24].try_into().ok()?;
    let (meta, source, mut direction) = if let Some((meta, sess, direction)) =
        decrypt_known_header(link, peer, header, &nonce)
    {
        (meta, PacketSource::Session(sess), direction)
    } else {
        let (opened, registration) = link.accounts.open(header)?;
        let meta = meta::parse(&opened.plain).ok()?;
        if link.role == Role::Server && (meta.kind != OPEN_REQUEST || meta.session == 0) {
            return None;
        }
        let source = PacketSource::Account {
            key: opened.direction.key_bytes(),
            user: Identity { username: opened.username, registration },
        };
        (meta, source, opened.direction)
    };
    let payload = udp_body(&meta, &nonce, body, &mut direction)?;
    Some(Incoming { peer, meta, payload, source })
}

fn decrypt_known_header(
    link: &Link,
    peer: SocketAddr,
    header: &[u8],
    nonce: &[u8; 24],
) -> Option<(Meta, Arc<Sess>, Direction)> {
    let sessions = link.sessions.lock().expect("sessions");
    let keys = sessions.get(&peer)?;
    let sealed: &[u8; 48] = header[24..72].try_into().ok()?;
    // Authenticate each distinct key for this peer once. Only then is the
    // decoded session ID used, and only within the matching key's group.
    keys.iter().find_map(|(key, sessions)| {
        let mut header = *sealed;
        let mut direction = Direction::from_key(*key);
        let len = direction.open_at_slice(nonce, &mut header)?;
        let meta = meta::parse(&header[..len]).ok()?;
        let sess = sessions.get(&meta.session)?.upgrade()?;
        Some((meta, sess, direction))
    })
}

fn udp_body<'a>(
    meta: &Meta,
    nonce: &[u8; 24],
    rest: &'a mut [u8],
    direction: &mut Direction,
) -> Option<Cow<'a, [u8]>> {
    let rest = rest.get_mut(usize::from(meta.prefix)..)?;
    if meta.payload_len == 0 {
        return (rest.len() == usize::from(meta.suffix)).then_some(Cow::Borrowed(&[]));
    }
    let len = usize::from(meta.payload_len);
    let wire = len + 16;
    if rest.len() != wire + usize::from(meta.suffix) {
        return None;
    }
    let sealed = &mut rest[..wire];
    if meta::is_low(meta.kind) {
        let mut decoded = crate::entropy::decode(
            &sealed[..len], usize::from(meta.extracted), meta.low_mode, meta.low_mask, meta.rotation,
        )?;
        decoded.extend_from_slice(&sealed[len..]);
        direction.open_at_in_place(nonce, &mut decoded)?;
        return Some(Cow::Owned(decoded));
    }
    let plain = direction.open_at_slice(nonce, sealed)?;
    Some(Cow::Borrowed(&sealed[..plain]))
}

fn write_all_timeout(mut tcp: &TcpStream, bytes: &[u8]) -> io::Result<()> {
    let mut rest = bytes;
    let start = Instant::now();
    while !rest.is_empty() {
        match tcp.write(rest) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "tcp")),
            Ok(n) => rest = &rest[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                if start.elapsed() > Duration::from_secs(20) {
                    return Err(error);
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct SocksRequest {
    command: u8,
    target: Target,
}

fn read_socks(sess: &Sess) -> io::Result<SocksRequest> {
    // 加密底层已完成认证，mieru 会话直接承载 SOCKS 请求。
    let mut request = read_record(sess, Some(HANDSHAKE_TIMEOUT), |bytes| {
        if bytes.len() < 4 {
            return Ok(None);
        }
        if bytes[0] != 5 || !matches!(bytes[1], 1 | 3) || bytes[2] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS 请求无效"));
        }
        socks_record_len(bytes)
    })?;
    let command = request[1];
    request[..3].fill(0);
    let (host, port, _) = parse_datagram(&request)?;
    Ok(SocksRequest {
        command,
        target: Target { host, port },
    })
}

fn socks_record_len(bytes: &VecDeque<u8>) -> io::Result<Option<usize>> {
    let length = match bytes[3] {
        1 => 10,
        4 => 22,
        3 => {
            if bytes.len() < 5 {
                return Ok(None);
            }
            7 + usize::from(bytes[4])
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS 地址类型无效",
            ))
        }
    };
    Ok(Some(length))
}

fn read_socks_reply(sess: &Sess) -> io::Result<()> {
    read_socks_reply_for(sess, Some(HANDSHAKE_TIMEOUT))
}

fn read_socks_reply_for(sess: &Sess, wait: Option<Duration>) -> io::Result<()> {
    read_record(sess, wait, |bytes| {
        if bytes.len() < 4 {
            return Ok(None);
        }
        if bytes[0] != 5 || bytes[1] != 0 || bytes[2] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "SOCKS 应答失败",
            ));
        }
        socks_record_len(bytes)
    })
    .map(|_| ())
}

fn read_record(
    sess: &Sess,
    wait: Option<Duration>,
    length: impl Fn(&VecDeque<u8>) -> io::Result<Option<usize>>,
) -> io::Result<Vec<u8>> {
    let deadline = wait.map(|duration| Instant::now() + duration);
    let mut pipe = sess.pipe.lock().expect("pipe");
    loop {
        if let Some(n) = length(&pipe.bytes)? {
            if pipe.bytes.len() >= n {
                let before = pipe.bytes.len();
                let out = pipe.bytes.drain(..n).collect();
                let after = pipe.bytes.len();
                if pipe.waiting != 0 {
                    sess.cv.notify_all();
                }
                drop(pipe);
                sess.read_space(before, after);
                return Ok(out);
            }
        }
        if pipe.closed {
            return Err(closed());
        }
        let left = remaining(deadline)?.unwrap_or(DATA_IDLE);
        pipe.waiting += 1;
        let (next, _) = sess.cv.wait_timeout(pipe, left).expect("pipe");
        pipe = next;
        pipe.waiting -= 1;
    }
}

fn socks_request(command: u8, host: &str, port: u16) -> io::Result<Vec<u8>> {
    if command == 1 && (host.is_empty() || port == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "目标地址或端口无效",
        ));
    }
    let mut out = vec![5, command, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend(ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(4);
        out.extend(ip.octets());
    } else {
        if host.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "host"));
        }
        out.push(3);
        out.push(host.len() as u8);
        out.extend(host.as_bytes());
    }
    out.extend(port.to_be_bytes());
    Ok(out)
}

fn socks_reply() -> Vec<u8> {
    vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn write_frame(sess: &Sess, packet: &[u8]) -> io::Result<()> {
    // A closing session rejects new frames the same way a finalized one
    // does, before any length or queue rule can answer instead.
    if sess.closed.load(Ordering::Acquire) || sess.pipe.lock().expect("pipe").closed {
        return Err(closed());
    }
    // The SOCKS header and payload share the u16 length. Refuse the entire
    // datagram before taking a sequence number, just like a full send queue.
    let len = u16::try_from(packet.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::WouldBlock, "mieru UDP frame too large")
    })?;
    let mut frame = Vec::with_capacity(4 + packet.len());
    frame.push(0);
    frame.extend(len.to_be_bytes());
    frame.extend_from_slice(packet);
    frame.push(0xff);
    sess.write_client(&frame)
}

fn read_frame(sess: &Sess) -> io::Result<Vec<u8>> {
    read_frame_for(sess, DATA_IDLE)
}

fn read_frame_for(sess: &Sess, wait: Duration) -> io::Result<Vec<u8>> {
    let record = read_record(sess, Some(wait), |bytes| {
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes[0] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP 封装帧无效"));
        }
        if bytes.len() < 3 {
            return Ok(None);
        }
        let length = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        Ok(Some(4 + length))
    })?;
    if record.last() != Some(&0xff) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP 封装帧无效"));
    }
    Ok(record[3..record.len() - 1].to_vec())
}

fn udp_datagram(host: &str, port: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
    if host.is_empty() || port == 0 || host.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid UDP destination"));
    }
    let mut out = vec![0, 0, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend(ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(4);
        out.extend(ip.octets());
    } else {
        if host.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "host"));
        }
        out.push(3);
        out.push(host.len() as u8);
        out.extend(host.as_bytes());
    }
    out.extend(port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn parse_datagram(packet: &[u8]) -> io::Result<(String, u16, Vec<u8>)> {
    if packet.len() < 6 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "udp"));
    }
    let atyp = packet[3];
    let (host, used) = match atyp {
        1 => {
            if packet.len() < 10 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "udp"));
            }
            (
                format!("{}.{}.{}.{}", packet[4], packet[5], packet[6], packet[7]),
                8,
            )
        }
        4 => {
            if packet.len() < 22 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "udp"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            (std::net::Ipv6Addr::from(octets).to_string(), 20)
        }
        3 => {
            let len = packet.get(4).copied().unwrap_or(0) as usize;
            if packet.len() < 5 + len + 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "udp"));
            }
            let host = String::from_utf8(packet[5..5 + len].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "host"))?;
            (host, 5 + len)
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "atyp")),
    };
    let port = u16::from_be_bytes([packet[used], packet[used + 1]]);
    Ok((host, port, packet[used + 2..].to_vec()))
}

fn from_peer(role: Role, kind: u8) -> bool {
    match role {
        Role::Server => matches!(
            kind,
            OPEN_REQUEST | CLOSE_REQUEST | CLOSE_RESPONSE | DATA_C2S | DATA_C2S_LOW | ACK_C2S
        ),
        Role::Client => matches!(
            kind,
            OPEN_RESPONSE | CLOSE_REQUEST | CLOSE_RESPONSE | DATA_S2C | DATA_S2C_LOW | ACK_S2C
        ),
    }
}

fn open_kind(role: Role) -> u8 {
    match role {
        Role::Client => OPEN_REQUEST,
        Role::Server => OPEN_RESPONSE,
    }
}

fn data_kind(role: Role) -> u8 {
    match role {
        Role::Client => DATA_C2S,
        Role::Server => DATA_S2C,
    }
}

fn ack_kind(role: Role) -> u8 {
    match role {
        Role::Client => ACK_C2S,
        Role::Server => ACK_S2C,
    }
}

fn choose_padding(tcp: bool, mtu: u16, payload: usize, session: bool) -> (Vec<u8>, Vec<u8>) {
    let room = if tcp {
        32
    } else {
        let base = 24 + 32 + 16 + if payload == 0 { 0 } else { payload + 16 };
        (mtu as usize).saturating_sub(48 + base)
    };
    if session {
        return (Vec::new(), padding(room.min(32)));
    }
    let prefix = padding(room.min(16));
    let suffix = padding(room.saturating_sub(prefix.len()).min(16));
    (prefix, suffix)
}

fn padding(max: usize) -> Vec<u8> {
    if max == 0 {
        return Vec::new();
    }
    struct PaddingRandom {
        bytes: [u8; 1024],
        cursor: usize,
    }
    thread_local! {
        static RANDOM: RefCell<PaddingRandom> = const {
            RefCell::new(PaddingRandom { bytes: [0; 1024], cursor: 1024 })
        };
    }
    RANDOM.with(|random| {
        let mut random = random.borrow_mut();
        let max = max.min(32);
        if random.cursor + max + 1 > random.bytes.len() {
            getrandom::getrandom(&mut random.bytes).expect("random padding");
            random.cursor = 0;
        }
        let start = random.cursor;
        let len = 1 + usize::from(random.bytes[start]) % max;
        random.cursor += len + 1;
        random.bytes[start + 1..start + 1 + len].to_vec()
    })
}

fn udp_budget(mtu: u16) -> usize {
    // 预留 IPv6 和 UDP 头、nonce、元数据、两个认证标签及最多 32 字节填充。
    mtu as usize - (48 + 24 + 32 + 16 + 16 + 32)
}

fn fragment_size(tcp: bool, mtu: u16, mode: u8) -> usize {
    let budget = if tcp { meta::MAX_PDU } else { udp_budget(mtu) };
    if mode == 0 {
        return budget;
    }
    let width = usize::from(mode) + 3;
    if tcp {
        budget.min((u16::MAX as usize / 8) * width)
    } else {
        (budget / 8) * width
    }
}

/// The low-entropy form of a sealed payload: the ciphertext encoded, the tag as it is.
fn low_body(mut sealed: Vec<u8>, mode: u8, mask: u32) -> io::Result<Vec<u8>> {
    let tag = sealed.split_off(sealed.len() - 16);
    let mut encoded = crate::entropy::encode(&sealed, mode, mask, 0, 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "低熵编码参数无效"))?;
    encoded.extend(tag);
    Ok(encoded)
}

fn low_mask(mode: u8) -> u32 {
    if mode == 0 {
        0
    } else {
        (1u32 << (12 + 4 * u32::from(mode))) - 1
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "会话已关闭")
}
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "等待数据超时")
}

fn remaining(deadline: Option<Instant>) -> io::Result<Option<Duration>> {
    match deadline {
        None => Ok(None),
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                Err(timed_out())
            } else {
                Ok(Some(left))
            }
        }
    }
}

fn random_below(upper: usize) -> usize {
    let upper = upper as u64;
    let ceiling = u64::MAX - u64::MAX % upper;
    loop {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes).expect("random");
        let value = u64::from_ne_bytes(bytes);
        if value < ceiling {
            return (value % upper) as usize;
        }
    }
}

fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).expect("random");
    u32::from_ne_bytes(bytes)
}

#[cfg(test)]
#[path = "completion_tests.rs"]
mod completion_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn cumulative_ack_releases_the_wrapped_range_only() {
        let mut flights = BTreeMap::from([
            (u32::MAX - 2, ()),
            (u32::MAX, ()),
            (0, ()),
            (1, ()),
            (4, ()),
            (12, ()),
        ]);
        assert_eq!(discard_acknowledged(&mut flights, 1), 3);
        assert_eq!(flights.keys().copied().collect::<Vec<_>>(), [1, 4, 12]);
        assert_eq!(discard_acknowledged(&mut flights, u32::MAX), 0);
        assert_eq!(discard_acknowledged(&mut flights, 4), 1);
        assert_eq!(flights.keys().copied().collect::<Vec<_>>(), [4, 12]);

        let high = (1_u32 << 31) + 3;
        let mut flights = BTreeMap::from([(2, ()), (3, ()), (high - 1, ()), (high, ())]);
        assert_eq!(discard_acknowledged(&mut flights, high), 2);
        assert_eq!(flights.into_keys().collect::<Vec<_>>(), [2, high]);
    }

    fn detached_session() -> Arc<Sess> {
        detached_session_for(Transport::Udp)
    }

    fn detached_session_for(transport: Transport) -> Arc<Sess> {
        let link = Link::new(LinkSetup {
            role: Role::Server,
            mtu: 1400,
            accounts: Accounts::Registered(ServerAccounts::default()),
            socket: LinkSocket::Detached(transport),
            ready: None,
            bound_user: String::new(),
            remote: "127.0.0.1:1".parse().unwrap(),
        });
        Sess::new(
            link,
            1,
            "127.0.0.1:2".parse().unwrap(),
            "alice".into(),
            [0; 32],
        )
    }

    fn wait_for_pipe_writer(sess: &Sess) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while sess.pipe.lock().unwrap().waiting == 0 {
            assert!(Instant::now() < deadline, "writer did not wait for pipe capacity");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn tcp_carrier() -> io::Result<(Arc<Link>, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let remote = listener.local_addr()?;
        let socket = TcpStream::connect(remote)?;
        let (peer, _) = listener.accept()?;
        let link = Link::new(LinkSetup {
            role: Role::Client,
            mtu: 1400,
            accounts: Accounts::Registered(ServerAccounts::default()),
            socket: LinkSocket::Tcp(socket),
            ready: None,
            bound_user: "alice".into(),
            remote,
        });
        *link.send_dir.lock().unwrap() = Some(Direction::from_key([7; 32]));
        Ok((link, peer))
    }

    #[test]
    fn failed_sealed_batch_retires_tcp_carrier_and_preserves_received_data() -> io::Result<()> {
        let (link, _peer) = tcp_carrier()?;
        let first = open_raw(&link)?;
        let second = open_raw(&link)?;
        second.append(b"final");
        link.write_tcp.lock().unwrap().as_ref().unwrap().shutdown(Shutdown::Write)?;
        assert_eq!(first.write_client(b"request").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(!link.alive.load(Ordering::Acquire));
        assert!(open_raw(&link).is_err());
        assert!(second.closed.load(Ordering::Acquire));
        let mut bytes = [0; 5];
        let wait = Some(Duration::from_secs(1));
        assert_eq!(second.read_client(&mut bytes, wait)?, 5);
        assert_eq!(&bytes, b"final");
        assert_eq!(second.read_client(&mut bytes, wait).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }

    #[test]
    fn cancelled_lazy_open_cannot_send_on_a_reusable_carrier() -> io::Result<()> {
        let (link, mut peer) = tcp_carrier()?;
        let sess = open_raw(&link)?;
        sess.pipe.lock().unwrap().phase = ClientPhase::Lazy(socks_request(1, "test.invalid", 443)?);
        thread::scope(|scope| {
            let wire = link.wire.lock().unwrap();
            let send = scope.spawn(|| sess.write_client(b"first"));
            let deadline = Instant::now() + Duration::from_secs(2);
            while !matches!(sess.pipe.lock().unwrap().phase, ClientPhase::AwaitReply) {
                assert!(Instant::now() < deadline, "first write did not start");
                thread::yield_now();
            }
            sess.shutdown(false);
            drop(wire);
            assert_eq!(send.join().unwrap().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        });
        peer.set_nonblocking(true)?;
        assert_eq!(peer.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(link.alive.load(Ordering::Acquire));
        assert!(open_raw(&link).is_ok());
        Ok(())
    }

    fn packet_session() -> (Arc<Sess>, UdpSocket) {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let addr = peer.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(addr).unwrap();
        let link = Link::new(LinkSetup {
            role: Role::Server,
            mtu: 1280,
            accounts: Accounts::Registered(ServerAccounts::default()),
            socket: LinkSocket::Udp(socket),
            ready: None,
            bound_user: "alice".into(),
            remote: addr,
        });
        let sess = Sess::new(link, 31, addr, "alice".into(), [7; 32]);
        assert!(sess.link.insert(sess.clone()));
        (sess, peer)
    }

    #[test]
    fn ordinary_udp_ack_keeps_the_open_request_until_the_response() {
        let link = Link::new(LinkSetup {
            role: Role::Client,
            mtu: 1400,
            accounts: Accounts::Registered(ServerAccounts::default()),
            socket: LinkSocket::Detached(Transport::Udp),
            ready: None,
            bound_user: "alice".into(),
            remote: "127.0.0.1:1234".parse().unwrap(),
        });
        let sess = Sess::new(link.clone(), 17, link.remote, "alice".into(), [7; 32]);
        sess.next_send.store(1, Ordering::Relaxed);
        sess.remember(OPEN_REQUEST, 0, b"request", 0);
        sess.on_ack(1, 23);
        {
            let window = sess.send_window.lock().unwrap();
            assert_eq!(window.advertised, 23);
            assert_eq!(window.flights[&0].kind, OPEN_REQUEST);
        }
        assert!(sess.waiting_for_open_response());
        dispatch_with_wakes(&link, Incoming {
            peer: sess.peer,
            meta: meta::parse(&meta::session(OPEN_RESPONSE, sess.id, 0, 0, 0)).unwrap(),
            payload: Cow::Borrowed(&[]),
            source: PacketSource::Session(sess.clone()),
        }, None);
        assert!(!sess.waiting_for_open_response());
        assert!(sess.send_window.lock().unwrap().flights.is_empty());
    }

    #[test]
    fn three_gap_acks_retransmit_once_without_spending_a_sequence() {
        let (sess, peer) = packet_session();
        sess.next_send.store(3, Ordering::Relaxed);
        let mut packet = [0; 2048];
        for seq in 0..3 {
            sess.emit(DATA_S2C, seq, b"checked payload", true).unwrap();
            peer.recv(&mut packet).unwrap();
        }
        sess.on_ack(1, 16);
        sess.on_ack(1, 16);
        assert_eq!(sess.send_window.lock().unwrap().flights[&1].tx, 1);
        sess.on_ack(1, 16);
        let n = peer.recv(&mut packet).unwrap();
        assert!(n > b"checked payload".len());
        assert_eq!(sess.next_send.load(Ordering::Relaxed), 3);
        {
            let state = sess.send_window.lock().unwrap();
            let flights = &state.flights;
            assert!(!flights.contains_key(&0));
            assert_eq!(flights[&1].tx, 2);
            assert_eq!(flights[&1].payload, b"checked payload");
            assert_eq!(flights[&2].tx, 1);
        }
        for _ in 0..10 { sess.on_ack(1, 16); }
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.recv(&mut packet).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        sess.on_ack(3, 16);
        assert!(sess.send_window.lock().unwrap().flights.is_empty());
        sess.shutdown(false);
    }

    #[test]
    fn repeated_empty_ack_updates_credit_and_does_not_hide_new_flights() {
        let (sess, _peer) = packet_session();
        sess.on_ack(1, 0);
        sess.on_ack(1, 12);
        assert_eq!(sess.send_window.lock().unwrap().advertised, 12);
        sess.remember(DATA_S2C, 0, b"pending", 0);
        sess.on_ack(1, 12);
        assert!(sess.send_window.lock().unwrap().flights.is_empty());
    }

    #[test]
    fn udp_batch_wakes_waiting_sessions_and_preserves_reordering() {
        let (first, _peer) = packet_session();
        let second = Sess::new(first.link.clone(), 32, first.peer, "alice".into(), first.key);
        assert!(first.link.insert(second.clone()));
        let (done, results) = std::sync::mpsc::channel();
        let readers: Vec<_> = [&first, &second].into_iter().map(|sess| {
            let sess = Arc::clone(sess);
            let done = done.clone();
            thread::spawn(move || {
                let mut received = Vec::new();
                while received.len() < 4 {
                    sess.read_with(Some(Duration::from_secs(3)), &mut |pipe| {
                        let n = pipe.len();
                        received.extend(pipe.drain(..));
                        n
                    }).unwrap();
                }
                done.send(received).unwrap();
            })
        }).collect();
        wait_for_pipe_writer(&first);
        wait_for_pipe_writer(&second);
        let mut wakes = Vec::new();
        for (seq, payload) in [(1, b'b'), (0, b'a'), (3, b'd'), (2, b'c')] {
            for sess in [&first, &second] {
                dispatch_with_wakes(&first.link, Incoming {
                    peer: sess.peer,
                    meta: Meta { kind: DATA_C2S, session: sess.id, seq, unack: 0, window: WINDOW,
                        fragment: 0, prefix: 0, payload_len: 1, suffix: 0,
                        low_mode: 0, low_mask: 0, extracted: 0, rotation: 0 },
                    payload: Cow::Borrowed(&[payload]), source: PacketSource::Session(Arc::clone(sess)),
                }, Some(&mut wakes));
            }
        }
        assert!(wakes.len() <= 2);
        for sess in wakes { sess.cv.notify_all(); }
        for _ in 0..2 { assert_eq!(results.recv_timeout(Duration::from_secs(3)).unwrap(), b"abcd"); }
        for reader in readers { reader.join().unwrap(); }
        first.link.close();
    }

    #[test]
    fn ack_requests_coalesce_and_reading_reopens_a_zero_window() {
        let (sess, peer) = packet_session();
        let mut packet = [0; 2048];
        sess.request_ack();
        let deadline = sess.ack_at.load(Ordering::Acquire);
        for _ in 0..100 { sess.request_ack(); }
        assert_eq!(sess.ack_at.load(Ordering::Acquire), deadline);
        sess.ack_at.store(sess.link.stamp(Instant::now()), Ordering::Release);
        sess.tick();
        peer.recv(&mut packet).unwrap();
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.recv(&mut packet).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        sess.append(&vec![7; PIPE_LIMIT]);
        assert_eq!(sess.receive_window().1, 0);
        sess.read_with(None, &mut |q| { q.drain(..4096); 4096 }).unwrap();
        assert!(sess.receive_window().1 > 0);
        assert_ne!(sess.ack_at.load(Ordering::Acquire), u64::MAX);
        sess.ack_at.store(sess.link.stamp(Instant::now()), Ordering::Release);
        sess.tick();
        peer.set_nonblocking(false).unwrap();
        peer.recv(&mut packet).unwrap();
        sess.request_ack();
        sess.shutdown(false);
        sess.ack_at.store(0, Ordering::Release);
        sess.tick();
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.recv(&mut packet).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn udp_credit_accounts_for_reordered_segments_and_reopens_after_reading() {
        let sess = detached_session();
        let fragment = fragment_size(false, sess.link.mtu, 0);
        sess.append(&vec![0; PIPE_LIMIT - 2 * fragment]);
        assert_eq!(sess.receive_window().1, 2);
        for seq in [1, 2] {
            let segment = vec![seq as u8; fragment];
            assert!(sess.push_in(seq, Cow::Owned(segment)).0.is_empty());
        }
        assert_eq!(sess.receive_window().1, 0);
        assert_eq!(sess.ack_at.load(Ordering::Acquire), u64::MAX);
        sess.read_with(None, &mut |queue| {
            queue.drain(..fragment);
            fragment
        })
        .unwrap();
        assert_eq!(sess.receive_window().1, 1);
        assert_ne!(sess.ack_at.load(Ordering::Acquire), u64::MAX);
    }

    #[test]
    fn retry_timer_uses_the_measured_deadline_without_incoming_packets() {
        let (sess, peer) = packet_session();
        sess.send_window.lock().unwrap().recovery.sample(Duration::from_millis(2));
        sess.next_send.store(1, Ordering::Relaxed);
        sess.emit(DATA_S2C, 0, b"recover me", true).unwrap();
        let mut packet = [0; 2048];
        peer.recv(&mut packet).unwrap();
        start_timer(&sess.link);
        peer.recv(&mut packet).unwrap();
        let state = sess.send_window.lock().unwrap();
        let flights = &state.flights;
        assert_eq!(flights[&0].payload, b"recover me");
        assert!(flights[&0].tx >= 2);
        assert_eq!(sess.next_send.load(Ordering::Relaxed), 1);
        drop(state);
        sess.link.close();
    }

    #[test]
    fn tcp_pipe_full_waits_for_capacity_and_preserves_bytes() {
        let sess = detached_session_for(Transport::Tcp);
        sess.append(&vec![7; PIPE_LIMIT]);
        let writer = Arc::clone(&sess);
        let join = thread::spawn(move || writer.append(b"next"));
        wait_for_pipe_writer(&sess);
        assert!(!sess.closed.load(Ordering::Acquire));
        assert_eq!(sess.queued(), PIPE_LIMIT);
        let mut prefix = Vec::new();
        sess.read_with(None, &mut |q| {
            prefix.extend(q.drain(..64));
            64
        }).unwrap();
        assert_eq!(prefix, vec![7; 64]);
        join.join().unwrap();
        let mut rest = Vec::new();
        sess.read_with(None, &mut |q| {
            let n = q.len();
            rest.extend(q.drain(..));
            n
        }).unwrap();
        assert_eq!(&rest[..PIPE_LIMIT - 64], vec![7; PIPE_LIMIT - 64]);
        assert_eq!(&rest[PIPE_LIMIT - 64..], b"next");
        assert!(!sess.closed.load(Ordering::Acquire));
    }

    #[test]
    fn closing_tcp_pipe_wakes_capacity_waiter_and_udp_never_blocks() {
        let sess = detached_session_for(Transport::Tcp);
        sess.append(&vec![7; PIPE_LIMIT]);
        let writer = Arc::clone(&sess);
        let (tx, rx) = std::sync::mpsc::channel();
        let join = thread::spawn(move || {
            writer.append(b"next");
            tx.send(()).unwrap();
        });
        wait_for_pipe_writer(&sess);
        sess.shutdown(false);
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        join.join().unwrap();
        assert_eq!(sess.queued(), PIPE_LIMIT);
        assert_eq!(sess.pipe.lock().unwrap().waiting, 0);

        let udp = detached_session();
        udp.append(&vec![7; PIPE_LIMIT]);
        udp.append(b"next");
        assert!(udp.closed.load(Ordering::Acquire));
        assert_eq!(udp.queued(), PIPE_LIMIT);
    }

    #[test]
    fn udp_key_lookup_matches_the_authenticated_peer_and_session() {
        let first = detached_session();
        let link = &first.link;
        let peer = first.peer;
        let mut different_peer = peer;
        different_peer.set_port(peer.port() + 1);
        let key = first.key;
        let second = Sess::new(Arc::clone(link), 2, peer, "alice".into(), key);
        let isolated = Sess::new(Arc::clone(link), 3, peer, "bob".into(), [1; 32]);
        for sess in [&first, &second, &isolated] {
            assert!(link.insert(Arc::clone(sess)));
        }

        let nonce = [9u8; 24];
        let payload = b"one UDP fragment";
        let packet = |id, key| {
            let mut dir = Direction::from_key(key);
            let mut packet = nonce.to_vec();
            dir.seal_at_into(&nonce, &meta::data(&Meta {
                kind: DATA_C2S, session: id, seq: 0, unack: 0, window: 16,
                fragment: 0, prefix: 0, payload_len: payload.len() as u16, suffix: 0,
                low_mode: 0, low_mask: 0, extracted: 0, rotation: 0,
            }), &mut packet);
            dir.seal_at_into(&nonce, payload, &mut packet);
            packet
        };
        let old = packet(second.id, key);
        let mut received = old.clone();
        let incoming = parse_udp_packet(&mut received, peer, link).unwrap();
        assert_eq!(incoming.meta.session, second.id);
        assert!(matches!(&incoming.payload, Cow::Borrowed(bytes) if *bytes == payload));
        assert!(decrypt_known_header(link, different_peer, &old[..72], &nonce).is_none());
        assert!(parse_udp_packet(&mut packet(isolated.id, key), peer, link).is_none());
        let mut corrupted = old.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(parse_udp_packet(&mut corrupted, peer, link).is_none());

        let replacement = Sess::new(Arc::clone(link), second.id, peer, "bob".into(), isolated.key);
        assert!(link.insert(replacement.clone()));
        assert!(!link.remove(&second));
        // An intervening registration must not redirect the authenticated payload.
        dispatch_with_wakes(link, incoming, None);
        assert_eq!(replacement.queued(), 0);
        assert_eq!(second.queued(), payload.len());
        assert!(parse_udp_packet(&mut old.clone(), peer, link).is_none());
        let mut new_packet = packet(second.id, isolated.key);
        let new = parse_udp_packet(&mut new_packet, peer, link).unwrap();
        assert!(matches!(new.source, PacketSource::Session(ref sess) if Arc::ptr_eq(sess, &replacement)));
        drop(new);
        drop(replacement);
        link.live_sessions();
        assert!(link.get(peer, second.id).is_none());
        assert!(link.get(peer, isolated.id).is_some());
    }

    #[test]
    fn ordered_delivery_waits_for_the_hole() {
        let sess = detached_session();
        assert!(sess.push_in(1, Cow::Borrowed(b"b")).0.is_empty());
        assert!(sess.push_in(1, Cow::Borrowed(b"duplicate")).0.is_empty());
        assert_eq!(sess.push_in(0, Cow::Borrowed(b"a")).0.as_ref(), b"ab");
        assert!(sess.push_in(0, Cow::Borrowed(b"a")).0.is_empty());
    }

    #[test]
    fn ordered_delivery_crosses_the_sequence_wrap() {
        let sess = detached_session();
        sess.reorder.lock().unwrap().next = u32::MAX - 1;
        assert!(sess.push_in(0, Cow::Borrowed(b"c")).0.is_empty());
        assert!(sess.push_in(u32::MAX, Cow::Borrowed(b"b")).0.is_empty());
        assert_eq!(sess.push_in(u32::MAX - 1, Cow::Borrowed(b"a")).0.as_ref(), b"abc");
        assert!(sess.push_in(u32::MAX, Cow::Borrowed(b"old")).0.is_empty());
        assert_eq!(sess.push_in(1, Cow::Borrowed(b"d")).0.as_ref(), b"d");
    }

    #[test]
    fn udp_backpressure_does_not_ack_or_close_on_a_full_pipe() {
        let sess = detached_session();
        sess.append(&vec![3; PIPE_LIMIT - 1]);
        assert!(sess.push_in(1, Cow::Borrowed(b"b")).0.is_empty());
        sess.append(&sess.push_in(0, Cow::Borrowed(b"a")).0);
        assert_eq!(sess.unack(), 1);
        assert!(sess.push_in(1, Cow::Borrowed(b"b")).0.is_empty());
        assert!(!sess.closed.load(Ordering::Acquire));
        sess.read_with(None, &mut |q| { let n = q.len(); q.clear(); n }).unwrap();
        assert_eq!(sess.push_in(1, Cow::Borrowed(b"b")).0.as_ref(), b"b");
        assert_eq!(sess.unack(), 2);
    }

    #[test]
    fn new_out_of_order_segments_signal_each_gap_at_most_three_times() {
        let (sess, peer) = packet_session();
        let deliver = |seq| {
            dispatch_with_wakes(
                &sess.link,
                Incoming {
                    peer: sess.peer,
                    meta: Meta {
                        kind: DATA_C2S,
                        session: sess.id,
                        seq,
                        unack: 0,
                        window: WINDOW,
                        fragment: 0,
                        prefix: 0,
                        payload_len: 1,
                        suffix: 0,
                        low_mode: 0,
                        low_mask: 0,
                        extracted: 0,
                        rotation: 0,
                    },
                    payload: Cow::Borrowed(b"x"),
                    source: PacketSource::Session(Arc::clone(&sess)),
                },
                None,
            );
        };
        let read_ack = || -> io::Result<u32> {
            let mut wire = [0; 2048];
            assert!(peer.recv(&mut wire)? >= 72);
            let nonce = wire[..24].try_into().unwrap();
            let n = Direction::from_key(sess.key)
                .open_at_slice(&nonce, &mut wire[24..72])
                .unwrap();
            let ack = meta::parse(&wire[24..24 + n]).unwrap();
            assert_eq!(ack.kind, ACK_S2C);
            Ok(ack.unack)
        };
        for seq in [2, 2, 3, 4, 5] {
            deliver(seq);
        }
        for _ in 0..3 {
            assert_eq!(read_ack().unwrap(), 0);
        }
        peer.set_nonblocking(true).unwrap();
        assert_eq!(read_ack().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        // The second hole already has enough distinct later segments waiting.
        deliver(0);
        for _ in 0..3 {
            assert_eq!(read_ack().unwrap(), 1);
        }
        deliver(6);
        assert_eq!(read_ack().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        deliver(1);
        assert_eq!((sess.unack(), sess.queued()), (7, 7));
        sess.shutdown(false);
    }

    #[test]
    fn filling_a_gap_releases_the_reorder_byte_budget() {
        let sess = detached_session();
        let count = (PIPE_LIMIT / meta::MAX_PDU) as u32;
        for seq in 1..=count {
            assert!(sess.push_in(seq, Cow::Owned(vec![7; meta::MAX_PDU])).0.is_empty());
        }
        assert_eq!(sess.push_in(0, Cow::Owned(Vec::new())).0, vec![7; PIPE_LIMIT]);
        assert!(sess.push_in(count + 2, Cow::Owned(vec![8; meta::MAX_PDU])).0.is_empty());
        assert_eq!(sess.push_in(count + 1, Cow::Owned(Vec::new())).0, vec![8; meta::MAX_PDU]);
    }

    #[test]
    fn localhost_carries_bytes_after_socks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let account = Account {
                username: "alice".into(),
                password: "secret".into(),
            };
            let (conn, target, user) = accept(tcp, &[account]).unwrap();
            assert_eq!(user, "alice");
            assert_eq!(target.host, "example.com");
            assert_eq!(target.port, 443);
            let mut buf = [0u8; 4];
            let n = conn.read_user(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ping");
            conn.write_user(b"pong").unwrap();
        });
        let conn = connect(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &Account {
                username: "alice".into(),
                password: "secret".into(),
            },
            &Target {
                host: "example.com".into(),
                port: 443,
            },
        )
        .unwrap();
        conn.write_user(b"ping").unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(conn.read_user(&mut buf).unwrap(), 4);
        assert_eq!(&buf, b"pong");
        server.join().unwrap();
    }

    fn account() -> Account {
        Account {
            username: "alice".into(),
            password: "secret".into(),
        }
    }

    fn read_exact_user(conn: &Conn, buf: &mut [u8]) {
        let mut filled = 0;
        while filled < buf.len() {
            let n = conn.read_user(&mut buf[filled..]).unwrap();
            assert!(n > 0);
            filled += n;
        }
    }

    #[test]
    fn retired_tcp_login_cannot_open_another_session() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let peer = listener.local_addr()?;
        let users = ServerAccounts::default();
        users.replace(vec![account()]);
        let accounts = users.clone();
        let (tx, rx) = dispatch::channel(None);
        let server = thread::spawn(move || {
            let (tcp, peer) = listener.accept()?;
            accounts.serve_tcp(tcp, peer, 1400, tx)
        });
        let link = dial(peer, &account(), true)?;
        let handle = server.join().unwrap()?;
        let target = Target { host: "first.example".into(), port: 80 };
        let first = open_connect(&link, &target, &[])?;
        let accepted = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let other = Account { username: "bob".into(), password: "other".into() };
        users.replace(vec![account(), other.clone()]);
        assert!(accepted.conn.account_is_current());
        let second = open_connect(&link, &target, &[])?;
        let queued = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        users.replace(vec![other.clone()]);
        users.replace(vec![account(), other]);
        assert!(!queued.conn.account_is_current());
        assert!(open_connect(&link, &target, &[]).is_err());
        assert!(rx.try_recv().is_err());
        first.write_user(b"ok")?;
        let mut buf = [0; 2];
        read_exact_user(&accepted.conn, &mut buf);
        assert_eq!(&buf, b"ok");
        drop(second);
        handle.close();
        Ok(())
    }

    #[test]
    fn retired_udp_association_keeps_only_existing_destinations() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let peer = socket.local_addr()?;
        let users = ServerAccounts::default();
        users.replace(vec![account()]);
        let (tx, rx) = dispatch::channel(None);
        let handle = users.serve_udp(socket, 1400, tx)?;
        let assoc = associate(peer, &account(), true)?;
        assoc.send_to("192.0.2.1", 53, b"old")?;
        let wait = Duration::from_secs(5);
        let first = rx.recv_timeout(wait).unwrap();
        let mut buf = [0; 3];
        assert_eq!(first.conn.read_for(&mut buf, wait)?, 3);
        assert_eq!(&buf, b"old");
        let mut changed = account();
        changed.password.push('2');
        users.replace(vec![changed]);
        users.replace(vec![account()]);
        assert!(!first.conn.account_is_current());
        assoc.send_to("192.0.2.2", 53, b"blocked")?;
        assoc.send_to("192.0.2.1", 53, b"new")?;
        // Frames arrive in order. The existing leg proves the fanout worker
        // has already processed the preceding request for another destination.
        assert_eq!(first.conn.read_for(&mut buf, wait)?, 3);
        assert_eq!(&buf, b"new");
        assert!(rx.try_recv().is_err());
        handle.close();
        Ok(())
    }

    #[test]
    fn one_tcp_underlay_carries_two_sessions_and_early_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = dispatch::channel(None);
        thread::spawn(move || {
            let (tcp, peer) = listener.accept().unwrap();
            serve_tcp(tcp, peer, Arc::new(Mutex::new(vec![account()])), 1400, tx).unwrap();
        });
        let link = dial(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &account(),
            true,
        )
        .unwrap();
        let early = open_connect(
            &link,
            &Target {
                host: "one.example".into(),
                port: 1,
            },
            b"early",
        )
        .unwrap();
        let second = open_connect(
            &link,
            &Target {
                host: "two.example".into(),
                port: 2,
            },
            b"",
        )
        .unwrap();
        let mut ready = [
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        ];
        ready.sort_by(|left, right| left.target.host.cmp(&right.target.host));
        assert_eq!(ready[0].target.host, "one.example");
        assert!(!ready[0].udp);
        let mut early_buf = [0u8; 5];
        read_exact_user(&ready[0].conn, &mut early_buf);
        assert_eq!(&early_buf, b"early");
        let echo = thread::spawn(move || {
            let mut buf = [0u8; 4];
            read_exact_user(&ready[1].conn, &mut buf);
            assert_eq!(&buf, b"ping");
            ready[1].conn.write_user(b"pong").unwrap();
        });
        second.write_user(b"ping").unwrap();
        let mut buf = [0u8; 4];
        read_exact_user(&second, &mut buf);
        assert_eq!(&buf, b"pong");
        echo.join().unwrap();
        drop(early);
    }

    #[test]
    fn udp_underlay_carries_a_connect() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let (tx, rx) = dispatch::channel(None);
        serve_udp(socket, Arc::new(Mutex::new(vec![account()])), 1280, tx).unwrap();
        let server = thread::spawn(move || {
            let ready = rx.recv_timeout(Duration::from_secs(8)).unwrap();
            assert!(!ready.udp);
            assert_eq!(ready.target.host, "example.com");
            assert_eq!(ready.target.port, 9);
            let mut buf = [0u8; 4];
            read_exact_user(&ready.conn, &mut buf);
            assert_eq!(&buf, b"ping");
            ready.conn.write_user(b"pong").unwrap();
        });
        let conn = connect_udp(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &account(),
            &Target {
                host: "example.com".into(),
                port: 9,
            },
        )
        .unwrap();
        conn.write_user(b"ping").unwrap();
        let mut buf = [0u8; 4];
        read_exact_user(&conn, &mut buf);
        assert_eq!(&buf, b"pong");
        server.join().unwrap();
    }

    #[test]
    fn udp_window_releases_after_the_initial_sixteen() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let (tx, rx) = dispatch::channel(None);
        serve_udp(socket, Arc::new(Mutex::new(vec![account()])), 1400, tx).unwrap();
        let server = thread::spawn(move || {
            let ready = rx.recv_timeout(Duration::from_secs(8)).unwrap();
            let mut buf = [0u8; 20];
            read_exact_user(&ready.conn, &mut buf);
            assert_eq!(buf, *b"abcdefghijklmnopqrst");
            ready.conn.write_user(&buf).unwrap();
        });
        let conn = connect_udp(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &account(),
            &Target {
                host: "example.com".into(),
                port: 9,
            },
        )
        .unwrap();
        for byte in b"abcdefghijklmnopqrst" {
            conn.write_user(&[*byte]).unwrap();
        }
        let mut buf = [0u8; 20];
        read_exact_user(&conn, &mut buf);
        assert_eq!(&buf, b"abcdefghijklmnopqrst");
        server.join().unwrap();
    }

    #[test]
    fn udp_associate_frames_each_destination() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = dispatch::channel(None);
        thread::spawn(move || {
            let (tcp, peer) = listener.accept().unwrap();
            serve_tcp(tcp, peer, Arc::new(Mutex::new(vec![account()])), 1400, tx).unwrap();
        });
        let client = thread::spawn(move || {
            let assoc = associate(
                format!("127.0.0.1:{port}").parse().unwrap(),
                &account(),
                false,
            )
            .unwrap();
            assoc.send_to("1.2.3.4", 53, b"dns").unwrap();
            assoc.send_to("example.com", 443, b"hi").unwrap();
            let (host, port, payload) = assoc.recv_from().unwrap();
            assert_eq!(
                (host.as_str(), port, payload.as_slice()),
                ("1.2.3.4", 53, b"ok".as_slice())
            );
        });
        let mut first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut second = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        if first.target.port != 53 {
            std::mem::swap(&mut first, &mut second);
        }
        assert!(first.udp && second.udp);
        assert_eq!(first.target.host, "1.2.3.4");
        assert_eq!(second.target.host, "example.com");
        assert_eq!(second.target.port, 443);
        let mut buf = [0u8; 4];
        assert_eq!(first.conn.read_user(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"dns");
        let mut buf = [0u8; 2];
        assert_eq!(second.conn.read_user(&mut buf).unwrap(), 2);
        assert_eq!(&buf, b"hi");
        first.conn.write_user(b"ok").unwrap();
        client.join().unwrap();
    }

    #[test]
    fn low_entropy_segment_reaches_the_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let (conn, target, user) = accept(tcp, &[account()]).unwrap();
            let mut buf = [0u8; 4];
            read_exact_user(&conn, &mut buf);
            assert_eq!(&buf, b"low!");
            (target, user)
        });
        let conn = connect(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &account(),
            &Target {
                host: "example.com".into(),
                port: 443,
            },
        )
        .unwrap();
        conn.write_low_entropy(b"low!").unwrap();
        let (target, user) = server.join().unwrap();
        assert_eq!(user, "alice");
        assert_eq!(target.port, 443);
    }

    /// The regression for the official bug #332, receiver half: a close whose
    /// sequence runs ahead of a missing data segment holds the session for a
    /// grace period, then reports the truncation to the reader instead of a
    /// clean end. A close matching the received data stays clean.
    #[test]
    fn close_ahead_of_missing_data_reports_truncation_after_grace() {
        let sess = detached_session();
        let link = Arc::clone(&sess.link);
        // The peer sent two data segments; the first is still missing here.
        // Deliver the second, then the close behind both.
        fn data_incoming<'a>(sess: &Arc<Sess>, kind: u8, seq: u32, payload: &'a [u8]) -> Incoming<'a> {
            Incoming {
                peer: sess.peer,
                meta: meta::parse(&meta::data(&Meta {
                    kind,
                    session: sess.id,
                    seq,
                    unack: 0,
                    window: 16,
                    fragment: 0,
                    prefix: 0,
                    payload_len: payload.len() as u16,
                    suffix: 0,
                    low_mode: 0,
                    low_mask: 0,
                    extracted: 0,
                    rotation: 0,
                }))
                .unwrap(),
                payload: Cow::Borrowed(payload),
                source: PacketSource::Session(sess.clone()),
            }
        }
        dispatch_with_wakes(&link, data_incoming(&sess, DATA_C2S, 1, b"second"), None);
        dispatch_with_wakes(
            &link,
            Incoming {
                peer: sess.peer,
                meta: meta::parse(&meta::session(CLOSE_REQUEST, sess.id, 2, 0, 0)).unwrap(),
                payload: Cow::Borrowed(&[]),
                source: PacketSource::Session(sess.clone()),
            },
            None,
        );
        // The close arrived short: the grace period holds the session open.
        assert!(!sess.closed.load(Ordering::Acquire));
        let close = sess.close.lock().unwrap();
        assert!(close.remote);
        assert!(close.remote_deadline.is_some());
        drop(close);
        // Filling the gap before the deadline completes the close cleanly.
        dispatch_with_wakes(&link, data_incoming(&sess, DATA_C2S, 0, b"first"), None);
        let mut buf = [0; 64];
        let n = sess.read_client(&mut buf, None).unwrap();
        assert_eq!(&buf[..n], b"firstsecond");
        assert_eq!(
            sess.read_client(&mut buf, None).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(!sess.truncated.load(Ordering::Acquire));
    }

    #[test]
    fn close_ahead_of_missing_data_truncates_when_the_gap_never_fills() {
        let sess = detached_session();
        let link = Arc::clone(&sess.link);
        dispatch_with_wakes(
            &link,
            Incoming {
                peer: sess.peer,
                meta: meta::parse(&meta::session(CLOSE_REQUEST, sess.id, 1, 0, 0)).unwrap(),
                payload: Cow::Borrowed(&[]),
                source: PacketSource::Session(sess.clone()),
            },
            None,
        );
        let close = sess.close.lock().unwrap();
        assert!(close.remote, "the close should hold for its grace period");
        let _deadline = close.remote_deadline.expect("grace deadline");
        drop(close);
        // Expire the grace period without filling the gap.
        sess.close.lock().unwrap().remote_deadline = Some(Instant::now() - Duration::from_millis(1));
        sess.tick();
        assert!(sess.truncated.load(Ordering::Acquire), "the close truncated");
        assert!(sess.closed.load(Ordering::Acquire), "the session retired");
        let mut buf = [0; 64];
        assert_eq!(
            sess.read_client(&mut buf, None).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn local_close_waits_for_data_acknowledgement_before_the_request() {
        let (sess, peer) = packet_session();
        sess.next_send.store(1, Ordering::Relaxed);
        sess.open_response.store(true, Ordering::Release);
        sess.emit(DATA_S2C, 0, b"unacknowledged", true).unwrap();
        let mut packet = [0; 2048];
        peer.recv(&mut packet).unwrap();
        sess.shutdown(true);
        // The data is unacknowledged: the close request must stay behind it.
        let close = sess.close.lock().unwrap();
        assert!(close.requested);
        assert!(!close.request_sent, "the close left behind unacknowledged data");
        assert!(!drain_finished(&close), "the drain is still running");
        drop(close);
        assert!(!sess.closed.load(Ordering::Acquire), "the session keeps draining");
        // Peer acknowledges the data: the next drain pass sends the request.
        sess.on_ack(1, 16);
        sess.tick();
        let close = sess.close.lock().unwrap();
        assert!(close.request_sent, "the close followed the acknowledged data");
        drop(close);
        // The request itself retransmits out and the session retires.
        let _ = peer.recv(&mut packet);
        for attempt in 2..=CLOSE_TX_LIMIT {
            let mut close = sess.close.lock().unwrap();
            close.request_tx = attempt;
            if let Some(seq) = close.request_seq {
                if let Some(flight) = sess.send_window.lock().unwrap().flights.get_mut(&seq) {
                    flight.sent = Instant::now() - flight.timeout;
                }
            }
            drop(close);
        }
        sess.tick();
        assert!(sess.closed.load(Ordering::Acquire), "the close finished by retransmission limit");
    }
}
