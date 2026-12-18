//! VLESS behind the client leaf's local SOCKS5 and HTTP entry, as Xray runs a socks or http
//! inbound in front of a vless outbound. TCP flows open as `land` does. A SOCKS UDP association
//! picks each datagram's carrier the way Xray's VLESS outbound picks the request command.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use kerlico_shared::{
    Association, Destination, InboundStream, OpenError, PeerAddr, PlaneFault, Settings, Stream,
    Transport, Upstream,
};
use kerlico_vless::{parse_id, xudp_global_id, Command};

use super::{mux, open, udp_session, xhttp_h2, Flow, Opened, UdpSession};

/// Plain UDP links one association keeps, one per destination. Xray's UDP dispatcher retires an
/// idle link after the same minute.
const PLAIN_LINKS: usize = 64;
const PLAIN_IDLE: Duration = Duration::from_secs(60);
const REPLY_QUEUE: usize = 256;

type Reply = (String, u16, Vec<u8>);

/// Settings that only fail when a carrier is dialed still fail on the first flow.
pub(crate) fn upstream(peer: &PeerAddr, settings: &Settings) -> Result<Arc<dyn Upstream>, OpenError> {
    let flow = Flow::parse(settings)?;
    let policy = mux::Policy::parse(settings)?;
    parse_id(settings.text("id")?).map_err(|_| OpenError::Settings)?;
    settings.text("encryption")?;
    Ok(Arc::new(Endpoint {
        host: peer.host().to_string(),
        port: peer.port(),
        settings: settings.clone(),
        flow,
        policy,
        closed: Arc::new(AtomicBool::new(false)),
        xhttp: Mutex::new(Vec::new()),
    }))
}

struct Endpoint {
    host: String,
    port: u16,
    settings: Settings,
    flow: Flow,
    policy: Option<mux::Policy>,
    /// Set by `close`. Every stream and association this endpoint opened checks it.
    closed: Arc<AtomicBool>,
    xhttp: Mutex<Vec<Weak<xhttp_h2::Control>>>,
}

fn refused(error: OpenError) -> io::Error {
    match error {
        OpenError::Settings => io::Error::new(io::ErrorKind::InvalidInput, "VLESS 设置不允许这个目标"),
        OpenError::Transport | OpenError::Again => io::Error::new(io::ErrorKind::ConnectionRefused, "VLESS 连接失败"),
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "VLESS 上游已关闭")
}

impl Upstream for Endpoint {
    fn open_stream(&self, host: &str, port: u16) -> io::Result<Box<dyn Stream>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed());
        }
        let destination = Destination::new(host, port, Transport::Tcp)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "目标地址无效"))?;
        let opened = open(&self.host, self.port, &self.settings, &destination, None).map_err(refused)?;
        let xhttp = match &opened {
            Opened::Relay(relay) => relay.xhttp.clone(),
            // Mux can share its HTTP/2 stream with unrelated logical sessions.
            _ => None,
        };
        if let Some(control) = &xhttp {
            let mut live = self.xhttp.lock().expect("XHTTP sessions");
            if self.closed.load(Ordering::Acquire) { return Err(closed()); }
            live.retain(|weak| weak.strong_count() != 0);
            live.push(Arc::downgrade(control));
        }
        Ok(Box::new(TcpFlow {
            half_close: opened.supports_half_close(),
            stream: opened.into_stream(),
            xhttp,
            upstream: self.closed.clone(),
            done: AtomicBool::new(false),
        }))
    }

    fn associate(&self) -> io::Result<Box<dyn Association>> {
        self.udp_association(true)
    }

    fn associate_landing(&self) -> io::Result<Box<dyn Association>> {
        self.udp_association(false)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let live = std::mem::take(&mut *self.xhttp.lock().expect("XHTTP sessions"));
        for control in live.into_iter().filter_map(|weak| weak.upgrade()) {
            control.close();
        }
    }
}

impl Endpoint {
    fn udp_association(&self, local_source: bool) -> io::Result<Box<dyn Association>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed());
        }
        let (replies, inbox) = sync_channel(REPLY_QUEUE);
        Ok(Box::new(UdpAssociation {
            shared: Arc::new(Lanes {
                host: self.host.clone(),
                port: self.port,
                settings: self.settings.clone(),
                upstream: self.closed.clone(),
                done: AtomicBool::new(false),
                open: Mutex::new(HashMap::new()),
                replies,
            }),
            flow: self.flow,
            policy: self.policy,
            global_id: local_source.then(OnceLock::new),
            opening: Mutex::new(()),
            inbox: Mutex::new(inbox),
        }))
    }
}

/// `InboundStream` returns `Again` after its own 200 ms wait, so `read_for` waits by calling it
/// again rather than by sleeping.
struct TcpFlow {
    stream: Box<dyn InboundStream>,
    half_close: bool,
    xhttp: Option<Arc<xhttp_h2::Control>>,
    upstream: Arc<AtomicBool>,
    done: AtomicBool,
}

impl TcpFlow {
    fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire) || self.upstream.load(Ordering::Acquire)
    }
}

impl Stream for TcpFlow {
    fn read_for(&self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        let deadline = Instant::now() + wait;
        if let Some(control) = &self.xhttp { control.set_deadline(deadline); }
        loop {
            if self.finished() {
                return Err(closed());
            }
            let result = self.stream.read_from_user(buf);
            if self.finished() { return Err(closed()); }
            match result {
                Ok(n) => return Ok(n),
                Err(PlaneFault::Again) if Instant::now() < deadline => continue,
                Err(PlaneFault::Again) => return Err(io::ErrorKind::TimedOut.into()),
                Err(PlaneFault::Closed) => return Ok(0),
                Err(PlaneFault::Transport) => return Err(io::Error::other("VLESS 读取失败")),
            }
        }
    }

    /// After `Again` the stream keeps the unsent tail and expects the same bytes again.
    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut rest = buf;
        while !rest.is_empty() {
            if self.finished() {
                return Err(closed());
            }
            match self.stream.write_to_user(rest) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => rest = &rest[n..],
                Err(PlaneFault::Again) => std::thread::sleep(Duration::from_millis(5)),
                Err(PlaneFault::Closed) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(PlaneFault::Transport) => return Err(io::Error::other("VLESS 写入失败")),
            }
        }
        Ok(())
    }

    fn supports_half_close(&self) -> bool {
        self.half_close
    }

    fn finish_write(&self) -> io::Result<()> {
        self.stream.finish_to_user().map(|_| ()).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "VLESS 写半关闭失败")
        })
    }

    fn close(&self) {
        self.done.store(true, Ordering::Release);
        if let Some(control) = &self.xhttp { control.close(); }
    }
}

#[test]
fn xhttp_h2_timeout_and_close_are_local_to_one_session() {
    use crate::{H2Conn, Link, Relay};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let client = H2Conn::connect_with_keepalive(socket.try_clone().unwrap(), Link::Tcp(socket), -1).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let limit = Duration::from_secs(3);
    peer.set_read_timeout(Some(limit)).unwrap();
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, kerlico_vless::HTTP2_PREFACE);
    let server = H2Conn::serve(peer.try_clone().unwrap(), peer).unwrap();
    let open = |method| client.open(method, "/xh", "example.com", "https", &[], false).unwrap();
    let control = Arc::new(xhttp_h2::Control::default());
    let download = control.track(open("POST")).unwrap();
    let mut response = server.accept().unwrap();
    response.reply().unwrap();
    response.write_all(&[0]).unwrap();
    let read = Link::Response(Box::new(kerlico_vless::ResponseReader::new(Link::H2(download.clone()))));
    let relay = Relay::new(read, Link::H2(download), false);
    let flow = Arc::new(TcpFlow {
        xhttp: relay.xhttp.clone(),
        stream: Box::new(relay),
        half_close: false,
        upstream: Arc::new(AtomicBool::new(false)),
        done: AtomicBool::new(false),
    });

    // Stop in the middle of the VLESS response header. A timeout must not
    // consume the next byte as a new header or reset the download.
    let (done, result) = sync_channel(1);
    let reader = flow.clone();
    std::thread::spawn(move || {
        done.send(reader.read_for(&mut [0], Duration::from_millis(20))).unwrap();
    });
    assert_eq!(result.recv_timeout(limit).unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
    response.write_all(&[0, b'x']).unwrap();
    let mut byte = [0];
    assert_eq!(flow.read_for(&mut byte, limit).unwrap(), 1);
    assert_eq!(&byte, b"x");

    // A second request belonging to the same session has no response yet.
    // Keep an unrelated stream open across cancellation on this connection.
    let pending = control.track(open("GET")).unwrap();
    let _unanswered = server.accept().unwrap();
    let other = open("POST");
    let mut sibling = server.accept().unwrap();
    sibling.reply().unwrap();
    let (done, result) = sync_channel(1);
    std::thread::spawn(move || {
        done.send(pending.stream.wait_response()).unwrap();
    });
    flow.close();
    assert_eq!(result.recv_timeout(limit).unwrap().unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert_eq!(flow.read_for(&mut byte, limit).unwrap_err().kind(), ErrorKind::ConnectionAborted);
    sibling.write_all(b"y").unwrap();
    assert_eq!(other.read_for(&mut byte, limit).unwrap(), 1);
    assert_eq!(&byte, b"y");
}

/// The carrier one datagram takes. Xray keeps one link per association and picks its command
/// from the first destination. Here each datagram picks by its own destination, so a datagram
/// to port 53 or 443 never rides a plain link that was opened for another target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum LaneKey {
    /// One session per configured addressed carrier; each datagram names its destination.
    Xudp,
    Pooled(mux::PoolKind, u16),
    /// A plain UDP command link, which reaches only this destination.
    Plain(String, u16),
}

struct Lane {
    session: UdpSession,
    alive: AtomicBool,
    last: Mutex<Instant>,
}

impl Lane {
    fn touch(&self) {
        *self.last.lock().expect("udp lane") = Instant::now();
    }

    fn idle(&self) -> Duration {
        self.last.lock().expect("udp lane").elapsed()
    }
}

/// What the association shares with the reader thread of each lane.
struct Lanes {
    host: String,
    port: u16,
    settings: Settings,
    upstream: Arc<AtomicBool>,
    done: AtomicBool,
    open: Mutex<HashMap<LaneKey, Arc<Lane>>>,
    replies: SyncSender<Reply>,
}

impl Lanes {
    fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire) || self.upstream.load(Ordering::Acquire)
    }

    /// Ends a lane. A newer lane that already took the key stays.
    fn retire(&self, key: &LaneKey, lane: &Arc<Lane>) {
        lane.alive.store(false, Ordering::Release);
        let mut open = self.open.lock().expect("udp lanes");
        if open.get(key).is_some_and(|current| Arc::ptr_eq(current, lane)) {
            open.remove(key);
        }
    }

    fn read(self: Arc<Self>, key: LaneKey, lane: Arc<Lane>) {
        let mut buf = vec![0; 65535];
        while !self.finished() && lane.alive.load(Ordering::Acquire) {
            match lane.session.recv_from(&mut buf) {
                Ok((n, source)) => {
                    lane.touch();
                    let _ = self.replies.try_send((source.host().to_string(), source.port(), buf[..n].to_vec()));
                }
                Err(PlaneFault::Again) if matches!(key, LaneKey::Plain(..)) && lane.idle() >= PLAIN_IDLE => break,
                Err(PlaneFault::Again) => {}
                Err(_) => break,
            }
        }
        self.retire(&key, &lane);
    }
}

struct UdpAssociation {
    shared: Arc<Lanes>,
    flow: Flow,
    policy: Option<mux::Policy>,
    /// A local application's socket can resume a session. A landing peer address can carry
    /// more than one authenticated session and must not identify them as the same session.
    global_id: Option<OnceLock<Option<NonZeroU64>>>,
    opening: Mutex<()>,
    inbox: Mutex<Receiver<Reply>>,
}

impl UdpAssociation {
    fn lane(&self, key: &LaneKey, destination: &Destination, global_id: Option<NonZeroU64>) -> Option<Arc<Lane>> {
        let shared = &self.shared;
        if let Some(lane) = shared.open.lock().expect("udp lanes").get(key)
            .filter(|lane| lane.alive.load(Ordering::Acquire)) {
            return Some(lane.clone());
        }
        let _opening = self.opening.lock().expect("udp opening");
        if shared.finished() { return None; }
        {
            let mut open = shared.open.lock().expect("udp lanes");
            if let Some(lane) = open.get(key).filter(|lane| lane.alive.load(Ordering::Acquire)) {
                return Some(lane.clone());
            }
            if matches!(key, LaneKey::Plain(..)) {
                open.retain(|key, lane| !matches!(key, LaneKey::Plain(..)) || lane.idle() < PLAIN_IDLE);
                if open.keys().filter(|key| matches!(key, LaneKey::Plain(..))).count() >= PLAIN_LINKS {
                    return None;
                }
            }
        }
        let session = udp_session(&shared.host, shared.port, &shared.settings, destination, global_id).ok()?;
        let lane = Arc::new(Lane { session, alive: AtomicBool::new(true), last: Mutex::new(Instant::now()) });
        {
            let mut open = shared.open.lock().expect("udp lanes");
            if shared.finished() { return None; }
            open.insert(key.clone(), lane.clone());
        }
        let (reader, key, opened) = (shared.clone(), key.clone(), lane.clone());
        std::thread::spawn(move || reader.read(key, opened));
        Some(lane)
    }
}

impl Association for UdpAssociation {
    /// Xray's SOCKS inbound drops empty datagrams, and its dispatcher drops a datagram whose
    /// link fails to open; the next datagram opens again.
    fn send_to(&self, source: SocketAddr, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        kerlico_shared::ignore_udp_refusal(self.try_send_to(source, host, port, payload))
    }

    fn try_send_to(&self, source: SocketAddr, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        if self.shared.finished() {
            return Err(closed());
        }
        let dropped = || Err(io::ErrorKind::WouldBlock.into());
        // A rejected domain or packet must not retire a shared XUDP/Mux lane.
        if payload.is_empty() || payload.len() > usize::from(u16::MAX) || host.len() > usize::from(u8::MAX) {
            return dropped();
        }
        let Ok(destination) = Destination::new(host, port, Transport::Udp) else { return dropped() };
        let global_id = self.global_id.as_ref().and_then(|id| *id.get_or_init(|| xudp_global_id(source)));
        let key = match mux::route(self.flow, self.policy, &destination) {
            Ok(mux::Route::Direct(Command::Udp)) => LaneKey::Plain(host.to_string(), port),
            Ok(mux::Route::Pooled(kind, concurrency)) if self.global_id.is_none() => LaneKey::Pooled(kind, concurrency),
            // A SOCKS source advertises one GlobalID, so it can have only one addressed lane.
            Ok(mux::Route::Xudp | mux::Route::Pooled(..)) => LaneKey::Xudp,
            _ => return dropped(),
        };
        let Some(lane) = self.lane(&key, &destination, global_id) else { return dropped() };
        match lane.session.try_send_to(&destination, payload) {
            Ok(_) => {
                lane.touch();
                Ok(())
            }
            Err(PlaneFault::Again) => dropped(),
            Err(_) => {
                self.shared.retire(&key, &lane);
                dropped()
            }
        }
    }

    fn recv_for(&self, wait: Duration) -> io::Result<Reply> {
        if self.shared.finished() {
            return Err(closed());
        }
        match self.inbox.lock().expect("udp replies").recv_timeout(wait) {
            Ok(reply) => Ok(reply),
            Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
            Err(RecvTimeoutError::Disconnected) => Err(closed()),
        }
    }

    fn close(&self) {
        self.shared.done.store(true, Ordering::Release);
        self.shared.open.lock().expect("udp lanes").clear();
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.close();
    }
}
