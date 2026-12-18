mod entry;
mod mux;
mod xhttp_h2;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::num::NonZeroU64;
use kerlico_shared::runtime::NetworkConnection;
use kerlico_vless::runtime::CarrierNetwork;
use kerlico_vless::socket::{AddressFamily, ResolutionSource, SocketKind, SocketOptions, SocketRole, TransportResolver};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use kerlico_shared::{
    ClientEntry, Destination, InboundStream, OpenError, PlaneFault, Settings, Transport,
};
use kerlico_vless::{
    decode_reality_key, decode_short_id, decode_udp, encode_request, reality_reader, reality_writer,
    AppReader, AppWriter, parse_id, Addr, Command, Request,
    H2Conn, H2Request, MuxFrame, DATA, KEEP, NEW,
    XhttpBodyWriter, XhttpConfig, XhttpMode, XhttpRequest, XhttpRequestKind,
};

/// The client leaf runs its local SOCKS5 and HTTP entry in front of VLESS.
pub const CLIENT: ClientEntry = ClientEntry::ProxyWithDatagramLanding(entry::upstream);

pub fn land(
    host: &str,
    port: u16,
    settings: &Settings,
    destination: &Destination,
) -> Result<Box<dyn InboundStream>, OpenError> {
    Ok(open(host, port, settings, destination, None)?.into_stream())
}

/// Opens a UDP flow whose datagrams may each go to a different destination, as Xray carries
/// a SOCKS or TUN UDP association.
pub fn land_udp(host: &str, port: u16, settings: &Settings, first: &Destination) -> Result<UdpSession, OpenError> {
    udp_session(host, port, settings, first, None)
}

/// `global_id` is the XUDP GlobalID of a cone inbound's local UDP source. A server that still
/// holds the session for it moves that session onto this carrier.
fn udp_session(host: &str, port: u16, settings: &Settings, first: &Destination, global_id: Option<NonZeroU64>) -> Result<UdpSession, OpenError> {
    if first.transport() != Transport::Udp {
        return Err(OpenError::Settings);
    }
    let carrier = match open(host, port, settings, first, global_id)? {
        Opened::Relay(relay) => UdpCarrier::Plain(relay),
        Opened::Mux(session) => UdpCarrier::Mux(session),
        Opened::Reverse(_) => return Err(OpenError::Settings),
    };
    Ok(UdpSession { first: first.clone(), carrier })
}

/// Datagrams to many destinations on one landing UDP flow. An XUDP or Mux session names the
/// destination of every datagram. The plain UDP command, which Xray keeps for ports 53 and
/// 443 without Vision or Mux, reaches only the first destination.
pub struct UdpSession {
    first: Destination,
    carrier: UdpCarrier,
}

enum UdpCarrier {
    Plain(Box<Relay>),
    Mux(mux::Session),
}

// Xray's public UDP writer consumes a refused datagram. The relay needs
// to distinguish this from an actual send for traffic and idle accounting.
fn skip_refused(result: Result<usize, PlaneFault>, len: usize) -> Result<usize, PlaneFault> {
    match result {
        Err(PlaneFault::Again) => Ok(len),
        result => result,
    }
}

impl UdpSession {
    pub fn send_to(&self, destination: &Destination, datagram: &[u8]) -> Result<usize, PlaneFault> {
        skip_refused(self.try_send_to(destination, datagram), datagram.len())
    }

    fn try_send_to(&self, destination: &Destination, datagram: &[u8]) -> Result<usize, PlaneFault> {
        match &self.carrier {
            UdpCarrier::Mux(session) => {
                let target = mux::target(destination).map_err(|_| PlaneFault::Transport)?;
                session.try_send_datagram(datagram, Some(&target))
            }
            UdpCarrier::Plain(relay) if destination.host() == self.first.host() && destination.port() == self.first.port() => {
                relay.forward_datagram(datagram, None)
            }
            UdpCarrier::Plain(_) => Err(PlaneFault::Transport),
        }
    }

    /// The source is the first destination when the server names none.
    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), PlaneFault> {
        match &self.carrier {
            UdpCarrier::Mux(session) => {
                let (n, source) = session.recv_datagram(buf)?;
                let source = source.and_then(|(address, port)| reverse_destination(Some(&address), port, 2).ok());
                Ok((n, source.unwrap_or_else(|| self.first.clone())))
            }
            UdpCarrier::Plain(relay) => Ok((relay.read_from_user(buf)?, self.first.clone())),
        }
    }
}

/// Accepts reverse requests on the same VLESS carriers used by `land`.
pub fn reverse_bridge(host: &str, port: u16, settings: &Settings) -> Result<ReverseBridge, OpenError> {
    let destination = Destination::new("v1.rvs.cool", 1, Transport::Tcp).map_err(|_| OpenError::Settings)?;
    let (read, write) = dial(host, port, settings, Flow::parse(settings)?, Command::Reverse, &destination)?;
    Ok(ReverseBridge::new(read, write, Vec::new(), settings.dispatch_wake()))
}

enum Opened {
    Relay(Box<Relay>),
    Mux(mux::Session),
    Reverse(ReverseBridge),
}

impl Opened {
    fn into_stream(self) -> Box<dyn InboundStream> {
        match self {
            Self::Relay(relay) => relay,
            Self::Mux(session) => Box::new(session),
            Self::Reverse(bridge) => Box::new(Bridge::from_reverse(bridge)),
        }
    }

    fn supports_half_close(&self) -> bool {
        let Self::Relay(relay) = self else { return false };
        !relay.udp && matches!(
            relay.write.lock().expect("write").as_ref(),
            Some(Link::MaskedWrite(writer)) if writer.is_plain_tcp()
        )
    }
}

fn open(host: &str, port: u16, settings: &Settings, destination: &Destination, global_id: Option<NonZeroU64>) -> Result<Opened, OpenError> {
    let flow = Flow::parse(settings)?;
    let connect = |command| dial(host, port, settings, flow, command, destination);
    if settings.text("reverse").is_ok_and(|text| !text.is_empty() && text != "false") {
        let (read, write) = connect(Command::Reverse)?;
        return Ok(Opened::Reverse(ReverseBridge::new(read, write, Vec::new(), None)));
    }
    let policy = mux::Policy::parse(settings)?;
    Ok(match mux::route(flow, policy, destination)? {
        mux::Route::Direct(command) => {
            let (read, write) = connect(command)?;
            Opened::Relay(Box::new(Relay::new(read, write, command == Command::Udp)))
        }
        mux::Route::Xudp => Opened::Mux(mux::Session::xudp(connect(Command::Mux)?, destination, global_id)?),
        mux::Route::Pooled(kind, concurrency) => Opened::Mux(
            mux::pool(host, port, settings)?.session(kind, concurrency, destination, global_id, || connect(Command::Mux))?,
        ),
    })
}

/// The landing's VLESS flow. The `-udp443` suffix stays local: it only lets Vision send UDP/443.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Plain,
    Vision { udp443: bool },
}

impl Flow {
    fn parse(settings: &Settings) -> Result<Self, OpenError> {
        match settings.text("flow") {
            Err(_) | Ok("") => Ok(Self::Plain),
            Ok("xtls-rprx-vision") => Ok(Self::Vision { udp443: false }),
            Ok("xtls-rprx-vision-udp443") => Ok(Self::Vision { udp443: true }),
            Ok(_) => Err(OpenError::Settings),
        }
    }

    fn vision(self) -> bool {
        matches!(self, Self::Vision { .. })
    }
}

fn reality_key(settings: &Settings) -> Result<([u8; 32], [u8; 8]), OpenError> {
    let public = decode_reality_key(settings.text("publicKey")?)
        .ok_or(OpenError::Settings)?;
    let short_id = decode_short_id(settings.text("shortId").unwrap_or(""))
        .ok_or(OpenError::Settings)?;
    Ok((public, short_id))
}

/// Dials one VLESS carrier and sends its request. Only TCP+Vision+REALITY and
/// XHTTP+REALITY are supported.
fn dial(host: &str, port: u16, settings: &Settings, flow: Flow, command: Command, destination: &Destination) -> Result<(Link, Link), OpenError> {
    if settings.text("encryption")? != "none" {
        return Err(OpenError::Settings);
    }
    let xhttp = match settings.text("network") {
        Err(_) | Ok("tcp") | Ok("raw") => false,
        Ok("xhttp") | Ok("splithttp") => true,
        _ => return Err(OpenError::Settings),
    };
    if settings.text("security") != Ok("reality") {
        return Err(OpenError::Settings);
    }
    let vision = flow.vision();
    if vision == xhttp {
        return Err(OpenError::Settings);
    }
    let (public, short_id) = reality_key(settings)?;
    let id = parse_id(settings.text("id")?).map_err(|_| OpenError::Settings)?;
    let address = parse_addr(destination.host())?;
    // Mux and Reverse requests end at the command, so the target below only reaches the wire for TCP and UDP.
    let request = encode_request(&Request {
        id,
        flow: if vision { "xtls-rprx-vision".to_string() } else { String::new() },
        seed: Vec::new(),
        command,
        port: destination.port(),
        address,
    })
    .map_err(|_| OpenError::Settings)?;
    let (mut read, mut write) = if xhttp {
        open_xhttp(host, port, settings, (public, short_id))?
    } else {
        let options = SocketOptions::parse(settings.text("sockopt").ok()).map_err(|_| OpenError::Settings)?;
        let carrier = carrier_network(settings, options.clone());
        let tcp = dial_carrier(host, port, carrier.as_deref(), &options).map_err(|_| OpenError::Transport)?;
        let peer = carrier_peer(&tcp, host, port).map_err(|_| OpenError::Transport)?;
        let masks = final_masks(settings)?;
        let (read, write) = carrier_pair(tcp, &masks, peer).map_err(|_| OpenError::Transport)?;
        let name = settings.text("serverName").unwrap_or(host);
        let names = reality_alpn(settings);
        let proof = reality_proof(settings)?;
        let offer = kerlico_vless::reality_offer_fingerprint(&public, &short_id, name, &names, settings.text("fingerprint").unwrap_or("chrome")).map_err(|_| OpenError::Settings)?;
        let spider = kerlico_vless::RealitySpiderConfig::parse(settings.text("spiderX").unwrap_or("")).map_err(|_| OpenError::Settings)?;
        let (read, write, _selected) = authenticate_reality(read, write, &offer, name, &public, proof.as_ref(), &spider).map_err(|_| OpenError::Transport)?;
        (read, write)
    };
    if vision && !read.supports_vision() { return Err(OpenError::Settings); }
    write.write_all(&request).map_err(|_| OpenError::Transport)?;
    read = Link::Response(Box::new(kerlico_vless::ResponseReader::new(read)));
    if vision {
        let (reader, writer) = kerlico_vless::vision_pair(read, write, id, &[]).map_err(|_| OpenError::Transport)?;
        read = Link::Vision(Box::new(reader));
        write = Link::Vision(Box::new(writer));
    }
    Ok((read, write))
}

fn authenticate_reality(mut read: Link, mut write: Link, offer: &kerlico_vless::RealityOffer, name: &str, public: &[u8; 32], proof: Option<&kerlico_vless::RealityMldsa65Verifier>, spider: &kerlico_vless::RealitySpiderConfig) -> std::io::Result<(Link, Link, Option<Vec<u8>>)> {
    static ROOTS: OnceLock<Result<kerlico_vless::RealityDecoyVerifier, String>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| kerlico_vless::RealityDecoyVerifier::system_roots().map_err(|error| error.to_string())).as_ref().map_err(|error| std::io::Error::other(error.clone()))?;
    write.write_all(&offer.record)?;
    let (flight, decoy) = match kerlico_vless::read_server_flight_or_decoy(&mut read, offer, public, proof, roots, name)? {
        kerlico_vless::RealityClientResult::Verified(flight) => (flight, false),
        kerlico_vless::RealityClientResult::Decoy(flight) => (flight, true),
    };
    write.write_all(&flight.finished)?;
    let read = Link::RealityRead(reality_reader(Box::new(read), flight.read));
    let write = Link::RealityWrite(reality_writer(Box::new(write), flight.write));
    if decoy {
        let delay = spider.return_delay()?;
        if flight.alpn.as_deref() == Some(b"h2") {
            let name = name.to_owned();
            let spider = spider.clone();
            std::thread::spawn(move || { let _ = kerlico_vless::run_reality_spider(read, write, &name, &spider); });
        }
        std::thread::sleep(delay);
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "REALITY authentication failed"));
    }
    Ok((read, write, flight.alpn))
}

fn final_masks(settings: &Settings) -> Result<kerlico_vless::finalmask::FinalMask, OpenError> {
    kerlico_vless::runtime::parse_finalmask(settings.text("finalmask").unwrap_or("{}"), settings.runtime()).map_err(|_| OpenError::Settings)
}

fn carrier_network(settings: &Settings, options: SocketOptions) -> Option<Arc<CarrierNetwork>> {
    settings.runtime().map(|context| Arc::new(CarrierNetwork::new(context.network.clone(), options)))
}

struct SystemResolver;
impl TransportResolver for SystemResolver {
    fn lookup_ip(&self, host: &str, port: u16, family: Option<AddressFamily>, source: ResolutionSource) -> std::io::Result<Vec<std::net::SocketAddr>> {
        use std::net::ToSocketAddrs;
        if source == ResolutionSource::Configured { return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "configured DNS requires the server runtime")); }
        Ok((host, port).to_socket_addrs()?.filter(|addr| family.is_none_or(|family| addr.is_ipv4() == (family == AddressFamily::V4))).collect())
    }
}

fn dial_carrier(host: &str, port: u16, network: Option<&CarrierNetwork>, options: &SocketOptions) -> std::io::Result<NetworkConnection> {
    if let Some(network) = network { return network.tcp(host, port); }
    let plan = options.plan(host, port, SocketKind::Tcp, None, &SystemResolver)?.direct()?;
    let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "carrier resolved no address");
    for &peer in plan.addresses() {
        let socket = options.open(SocketKind::Tcp, SocketRole::Dialer, peer)?;
        match socket.connect_timeout(&peer.into(), Duration::from_secs(10)) {
            Ok(()) => return Ok(NetworkConnection::Tcp(socket.into())),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn carrier_peer(connection: &NetworkConnection, host: &str, port: u16) -> std::io::Result<std::net::SocketAddr> {
    match connection {
        NetworkConnection::Tcp(socket) => socket.peer_addr(),
        NetworkConnection::Udp(_) => Err(std::io::ErrorKind::InvalidInput.into()),
        NetworkConnection::Stream(_) => Ok(std::net::SocketAddr::new(host.parse().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()), port)),
    }
}

fn carrier_pair(mut connection: NetworkConnection, masks: &kerlico_vless::finalmask::FinalMask, peer: std::net::SocketAddr) -> std::io::Result<(Link, Link)> {
    connection.set_timeout(Duration::from_secs(10))?;
    let (read, write) = kerlico_vless::mask_network(connection, masks, peer)?;
    Ok((Link::MaskedRead(read), Link::MaskedWrite(write)))
}

fn parse_addr(host: &str) -> Result<Addr, OpenError> {
    if let Ok(ip) = host.parse() {
        return Ok(Addr::V4(ip));
    }
    if let Ok(ip) = host.parse() {
        return Ok(Addr::V6(ip));
    }
    if host.is_empty() || host.len() > 255 {
        return Err(OpenError::Settings);
    }
    Ok(Addr::Domain(host.to_string()))
}

enum Link {
    Leased { link: Box<Link>, _leases: Arc<Vec<XhttpLease>> },
    MaskedRead(kerlico_vless::MaskedRead),
    MaskedWrite(kerlico_vless::MaskedWrite),
    #[cfg(test)]
    Tcp(std::net::TcpStream),
    Xhttp(Arc<XhttpClient>),
    RealityRead(AppReader<Box<Link>>),
    RealityWrite(AppWriter<Box<Link>>),
    Response(Box<kerlico_vless::ResponseReader<Link>>),
    Vision(Box<kerlico_vless::VisionIo<Link>>),
    H2(Arc<xhttp_h2::Tracked>),
}

struct HttpDial {
    network: Option<Arc<CarrierNetwork>>,
    socket_options: SocketOptions,
    masks: kerlico_vless::finalmask::FinalMask,
    host: String,
    port: u16,
    name: String,
    fingerprint: String,
    reality: ([u8; 32], [u8; 8]),
    proof: Option<kerlico_vless::RealityMldsa65Verifier>,
    spider: kerlico_vless::RealitySpiderConfig,
}

impl HttpDial {
    fn connect(&self) -> std::io::Result<(Link, Link)> {
        let socket = dial_carrier(&self.host, self.port, self.network.as_deref(), &self.socket_options)?;
        let peer = carrier_peer(&socket, &self.host, self.port)?;
        let (read, write) = carrier_pair(socket, &self.masks, peer)?;
        let (public, short_id) = &self.reality;
        let offer = kerlico_vless::reality_offer_fingerprint(public, short_id, &self.name, &["h2".into()], &self.fingerprint)?;
        let (read, write, selected) = authenticate_reality(read, write, &offer, &self.name, public, self.proof.as_ref(), &self.spider)?;
        // Xray uses an HTTP/2 preface over REALITY even when the authenticated
        // server flight carries no ALPN extension.
        if selected
            .as_deref()
            .is_some_and(|protocol| protocol != b"h2")
        {
            return Err(std::io::Error::other("XHTTP REALITY requires h2"));
        }
        Ok((read, write))
    }
}

enum XhttpCarrier {
    // Go's HTTP/2 transport dials another connection when the peer's stream limit is reached.
    H2(Mutex<Vec<Arc<H2Conn<Link>>>>),
}

impl kerlico_vless::xmux::XmuxConnection for XhttpCarrier {
    fn is_closed(&self) -> bool {
        match self {
            Self::H2(conns) => !conns.lock().expect("XHTTP H2 connections").iter().any(|conn| conn.is_open()),
        }
    }
}

const XHTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

type XhttpLease = Arc<kerlico_vless::xmux::XmuxLease<XhttpCarrier>>;

struct XhttpEndpoint {
    dial: HttpDial,
    config: XhttpConfig,
    authority: String,
    scheme: &'static str,
    pool: kerlico_vless::xmux::XmuxPool<XhttpCarrier>,
}

/// State that `land` calls with the same peer, settings and runtime owner share.
struct Shared<T> {
    host: String,
    port: u16,
    settings: Settings,
    owner: Option<std::sync::Weak<kerlico_shared::runtime::RuntimeContext>>,
    value: Arc<T>,
}

/// Entries die with their runtime owner, and the least recently used beyond 32 are dropped.
fn shared<T>(
    cache: &OnceLock<Mutex<VecDeque<Shared<T>>>>,
    host: &str,
    port: u16,
    settings: &Settings,
    make: impl FnOnce() -> Result<T, OpenError>,
) -> Result<Arc<T>, OpenError> {
    let detached = settings.without_runtime();
    let owner = settings.runtime().map(Arc::downgrade);
    let mut entries = cache.get_or_init(Mutex::default).lock().expect("landing cache");
    entries.retain(|entry| entry.owner.as_ref().is_none_or(|owner| owner.strong_count() != 0));
    if let Some(index) = entries.iter().position(|entry| entry.host == host && entry.port == port && entry.settings == detached
        && match (&entry.owner, &owner) { (None, None) => true, (Some(a), Some(b)) => a.ptr_eq(b), _ => false }) {
        let entry = entries.remove(index).expect("landing cache");
        let value = entry.value.clone();
        entries.push_back(entry);
        return Ok(value);
    }
    let value = Arc::new(make()?);
    entries.push_back(Shared { host: host.into(), port, settings: detached, owner, value: value.clone() });
    if entries.len() > 32 { entries.pop_front(); }
    Ok(value)
}

fn xhttp_endpoint(host: &str, port: u16, settings: &Settings, reality: ([u8; 32], [u8; 8])) -> Result<Arc<XhttpEndpoint>, OpenError> {
    static ENDPOINTS: OnceLock<Mutex<VecDeque<Shared<XhttpEndpoint>>>> = OnceLock::new();
    shared(&ENDPOINTS, host, port, settings, || XhttpEndpoint::new(host, port, settings, reality))
}

impl XhttpEndpoint {
    fn new(
        host: &str,
        port: u16,
        settings: &Settings,
        reality: ([u8; 32], [u8; 8]),
    ) -> Result<Self, OpenError> {
        let config = XhttpConfig::from_settings(|key| settings.text(key).ok())
            .map_err(|_| OpenError::Settings)?;
        let name = settings
            .text("serverName")
            .ok()
            .filter(|name| !name.is_empty())
            .unwrap_or(host);
        let authority = if config.host().is_empty() {
            name
        } else {
            config.host()
        };
        let authority = if authority.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{authority}]")
        } else {
            authority.to_owned()
        };
        let socket_options = SocketOptions::parse(settings.text("sockopt").ok()).map_err(|_| OpenError::Settings)?;
        let dial = HttpDial {
            network: carrier_network(settings, socket_options.clone()),
            socket_options,
            masks: final_masks(settings)?,
            host: host.to_owned(),
            port,
            name: name.to_owned(),
            fingerprint: settings.text("fingerprint").unwrap_or("chrome").to_owned(),
            reality,
            proof: reality_proof(settings)?,
            spider: kerlico_vless::RealitySpiderConfig::parse(settings.text("spiderX").unwrap_or("")).map_err(|_| OpenError::Settings)?,
        };
        Ok(Self {
            dial,
            pool: kerlico_vless::xmux::XmuxPool::new(config.xmux().clone()),
            config,
            authority,
            scheme: "https",
        })
    }

    fn acquire(&self) -> std::io::Result<XhttpLease> {
        self.pool.acquire(|| self.connect()).map(Arc::new)
    }

    /// A packet-up POST that finds the budget spent opens on another connection that the switch does not charge.
    fn count_packet(&self, lease: &mut XhttpLease) -> std::io::Result<()> {
        if lease.charge_spent() {
            *lease = self.acquire()?;
        }
        Ok(())
    }

    fn connect(&self) -> std::io::Result<XhttpCarrier> {
        let (read, write) = self.dial.connect()?;
        self.h2(read, write).map(|conn| XhttpCarrier::H2(Mutex::new(vec![Arc::new(conn)])))
    }

    fn h2(&self, mut read: Link, write: Link) -> std::io::Result<H2Conn<Link>> {
        read.set_timeout(Duration::from_millis(200));
        H2Conn::connect_with_keepalive(read, write, self.config.xmux().keepalive_seconds)
    }

    fn h2_stream(
        &self,
        conns: &Mutex<Vec<Arc<H2Conn<Link>>>>,
        request: &XhttpRequest<'_>,
        end: bool,
        control: &Arc<xhttp_h2::Control>,
    ) -> std::io::Result<Arc<xhttp_h2::Tracked>> {
        let headers = request.header_pairs();
        let open = |conn: &H2Conn<Link>| {
            let target = H2Request {
                method: &request.method,
                path: &request.target,
                authority: &self.authority,
                scheme: self.scheme,
                extra: &headers,
            };
            control.check_open()?;
            conn.try_request_for(&target, end, XHTTP_REQUEST_TIMEOUT)
        };
        // The connection itself arbitrates stream slots. Never hold the XMUX
        // list mutex across a dial, a flush or a wait for peer SETTINGS.
        let candidates = {
            let mut conns = conns.lock().expect("XHTTP H2 connections");
            conns.retain(|conn| conn.is_open());
            conns.clone()
        };
        for conn in candidates {
            if let Some(stream) = open(&conn)? {
                return control.track(stream);
            }
        }
        control.check_open()?;
        let (read, write) = self.dial.connect()?;
        let conn = self.h2(read, write)?;
        let stream = open(&conn)?.ok_or_else(|| std::io::Error::other("XHTTP peer allows no concurrent streams"))?;
        conns.lock().expect("XHTTP H2 connections").push(Arc::new(conn));
        control.track(stream)
    }

    fn request<'a>(
        &self,
        kind: XhttpRequestKind<&str>,
        payload: &'a [u8],
    ) -> std::io::Result<XhttpRequest<'a>> {
        self.config
            .request(kind, &self.authority, self.scheme, payload)
    }

    fn start_stream(
        &self,
        connection: &XhttpCarrier,
        request: &XhttpRequest<'_>,
        control: &Arc<xhttp_h2::Control>,
    ) -> std::io::Result<Link> {
        let XhttpCarrier::H2(conns) = connection;
        self.h2_stream(conns, request, false, control).map(Link::H2)
    }

    fn download(&self, connection: &XhttpCarrier, session: &str, control: &Arc<xhttp_h2::Control>) -> std::io::Result<Xdown> {
        let request = self.request(XhttpRequestKind::Download { session }, &[])?;
        let XhttpCarrier::H2(conns) = connection;
        let stream = self.h2_stream(conns, &request, request.method == "GET", control)?;
        stream.stream.wait_response_for(XHTTP_REQUEST_TIMEOUT)?;
        Ok(Xdown::H2(stream))
    }
}

fn open_xhttp(
    host: &str,
    port: u16,
    settings: &Settings,
    reality: ([u8; 32], [u8; 8]),
) -> Result<(Link, Link), OpenError> {
    let upload = xhttp_endpoint(host, port, settings, reality)?;
    let download = upload
        .config
        .download_endpoint()
        .map_err(|_| OpenError::Settings)?;
    let mode = upload.config.mode(true, download.is_some());
    let runtime = settings.runtime().cloned();
    let inherited_socket = SocketOptions::parse(settings.text("sockopt").ok()).map_err(|_| OpenError::Settings)?.penetrate.then(|| settings.text("sockopt").unwrap_or("{}").to_owned());
    let download = download
        .map(|download| {
            let mut settings = Settings::default();
            for (key, value) in download.settings {
                settings.insert_text(key, value);
            }
            if let Some(runtime) = runtime { settings.set_runtime(runtime); }
            if let Some(sockopt) = inherited_socket { settings.insert_text("sockopt", sockopt); }
            if settings.text("security") != Ok("reality") {
                return Err(OpenError::Settings);
            }
            let reality = reality_key(&settings)?;
            xhttp_endpoint(&download.address, download.port, &settings, reality)
        })
        .transpose()?;
    let open = || -> std::io::Result<(Link, Link)> {
        let upload_connection = upload.acquire()?;
        let control = Arc::new(xhttp_h2::Control::default());
        if mode == XhttpMode::StreamOne {
            let request = upload.request(XhttpRequestKind::StreamOne, &[])?;
            upload_connection.charge();
            let stream = upload.start_stream(upload_connection.connection(), &request, &control)?;
            let (read, write) = match stream {
                Link::H2(stream) => (Link::H2(stream.clone()), Link::H2(stream)),
                _ => unreachable!("XHTTP streaming transport"),
            };
            let leases = Arc::new(vec![upload_connection]);
            return Ok((Link::Leased { link: Box::new(read), _leases: leases.clone() }, Link::Leased { link: Box::new(write), _leases: leases }));
        }

        let session = upload.config.session_id()?;
        let (reader, download_connection) = match download {
            Some(download) => {
                let lease = download.acquire()?;
                lease.charge();
                let reader = download.download(lease.connection(), &session, &control)?;
                (reader, lease)
            }
            None => {
                upload_connection.charge();
                let reader = upload.download(upload_connection.connection(), &session, &control)?;
                (reader, upload_connection.clone())
            }
        };
        let writer = if mode == XhttpMode::StreamUp {
            let request = upload.request(XhttpRequestKind::StreamUp { session: &session }, &[])?;
            upload_connection.charge();
            let stream = upload.start_stream(upload_connection.connection(), &request, &control)?;
            XhttpUpload::Stream(XhttpStreamUpload::new(stream)?)
        } else {
            let limit = upload.config.upload_limit()?;
            XhttpUpload::Packets {
                pending: PendingPackets::new(limit),
                upload: XhttpPacketUpload {
                    endpoint: upload,
                    connection: upload_connection.clone(),
                    control: control.clone(),
                    session,
                    last_post: None,
                },
            }
        };
        let client = Arc::new(XhttpClient {
            control,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            failed: OnceLock::new(),
        });
        let leases = Arc::new(vec![upload_connection, download_connection]);
        Ok((Link::Leased { link: Box::new(Link::Xhttp(client.clone())), _leases: leases.clone() }, Link::Leased { link: Box::new(Link::Xhttp(client)), _leases: leases }))
    };
    open().map_err(|_| OpenError::Transport)
}

enum Xdown {
    H2(Arc<xhttp_h2::Tracked>),
}

impl Xdown {
    fn pull(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::H2(io) => io.read(buf),
        }
    }
}

struct XhttpClient {
    control: Arc<xhttp_h2::Control>,
    reader: Mutex<Xdown>,
    writer: Mutex<XhttpUpload>,
    // The timer can fail after the caller has already handed off the header.
    // Reads must observe that failure without waiting on a concurrent POST.
    failed: OnceLock<std::io::ErrorKind>,
}

enum XhttpUpload {
    Stream(XhttpStreamUpload),
    Packets { pending: PendingPackets, upload: XhttpPacketUpload },
}

impl XhttpClient {
    fn check_upload(&self) -> std::io::Result<()> {
        match self.failed.get() {
            Some(kind) => Err((*kind).into()),
            None => Ok(()),
        }
    }

    fn pull(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.check_upload()?;
        self.reader.lock().expect("XHTTP reader").pull(buf)
    }

    fn push(self: &Arc<Self>, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut *self.writer.lock().expect("XHTTP writer") {
            XhttpUpload::Stream(stream) => stream.push(buf),
            XhttpUpload::Packets { pending, upload } => {
                self.check_upload()?;
                if pending.hold_first(buf) {
                    let client = Arc::downgrade(self);
                    let started = std::thread::Builder::new().spawn(move || {
                        std::thread::sleep(FIRST_PAYLOAD_WAIT);
                        let Some(client) = client.upgrade() else { return; };
                        let mut writer = client.writer.lock().expect("XHTTP writer");
                        if let XhttpUpload::Packets { pending, upload } = &mut *writer {
                            pending.release_on_timer(&client.failed, |seq, data| upload.post(seq, data));
                        }
                    });
                    return pending.timer_started(started.map(|_| ()), &self.failed);
                }
                let result = pending.push(buf, |seq, data| upload.post(seq, data));
                if let Err(error) = &result {
                    if !xhttp_retryable(error) {
                        let _ = self.failed.set(error.kind());
                    }
                }
                result
            }
        }
    }

    fn flush(&self) -> std::io::Result<()> {
        match &mut *self.writer.lock().expect("XHTTP writer") {
            XhttpUpload::Stream(stream) => stream.write.flush(),
            XhttpUpload::Packets { .. } => self.check_upload(),
        }
    }
}

struct XhttpStreamUpload {
    write: XhttpBodyWriter<Link>,
    _active: Arc<()>,
}

impl XhttpStreamUpload {
    fn new(stream: Link) -> std::io::Result<Self> {
        let active = Arc::new(());
        let watching = Arc::downgrade(&active);
        let Link::H2(stream) = stream else {
            return Err(std::io::Error::other("XHTTP streaming transport"));
        };
        let read = stream.clone();
        let write = Link::H2(stream);
        std::thread::Builder::new().spawn(move || {
            let mut read: Box<dyn Read> = Box::new(xhttp_h2::Drain(read));
            let mut scratch = [0; 4096];
            while watching.strong_count() != 0 {
                match read.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if xhttp_retryable(&error) => {}
                    Err(_) => break,
                }
            }
        })?;
        Ok(Self {
            write: XhttpBodyWriter::new(write, false),
            _active: active,
        })
    }

    fn push(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.write.write(bytes)
    }
}

/// Xray holds the VLESS request header for this long so it leaves in one request with the first payload.
const FIRST_PAYLOAD_WAIT: Duration = Duration::from_millis(100);

struct XhttpPacketUpload {
    endpoint: Arc<XhttpEndpoint>,
    connection: XhttpLease,
    control: Arc<xhttp_h2::Control>,
    session: String,
    last_post: Option<std::time::Instant>,
}

struct PendingPackets {
    limit: usize,
    sequence: u64,
    held: Vec<u8>,
    held_first: bool,
}

impl PendingPackets {
    fn new(limit: usize) -> Self {
        Self { limit: limit.max(1), sequence: 0, held: Vec::new(), held_first: false }
    }

    /// The first plaintext write is the VLESS header. It waits for the first payload or the deadline.
    fn hold_first(&mut self, bytes: &[u8]) -> bool {
        if self.held_first {
            return false;
        }
        self.held_first = true;
        self.held = bytes.to_vec();
        true
    }

    fn timer_started(
        &mut self,
        started: std::io::Result<()>,
        failed: &OnceLock<std::io::ErrorKind>,
    ) -> std::io::Result<usize> {
        // The caller cannot hand off this header without its release timer.
        if let Err(error) = started {
            self.held.clear();
            let error = packet_failure(error);
            let _ = failed.set(error.kind());
            return Err(error);
        }
        Ok(self.held.len())
    }

    fn release_on_timer(
        &mut self,
        failed: &OnceLock<std::io::ErrorKind>,
        post: impl FnMut(u64, &[u8]) -> std::io::Result<()>,
    ) {
        if failed.get().is_some() { return; }
        if let Err(error) = self.release(post) {
            // The caller already handed us the header, so nobody can retry it.
            let _ = failed.set(packet_failure(error).kind());
        }
    }

    fn release(&mut self, mut post: impl FnMut(u64, &[u8]) -> std::io::Result<()>) -> std::io::Result<()> {
        while !self.held.is_empty() {
            let n = self.limit.min(self.held.len());
            post(self.sequence, &self.held[..n])?;
            self.sequence += 1;
            self.held.drain(..n);
        }
        Ok(())
    }

    fn push(&mut self, bytes: &[u8], mut post: impl FnMut(u64, &[u8]) -> std::io::Result<()>) -> std::io::Result<usize> {
        if !self.held.is_empty() && self.held.len() + bytes.len() <= self.limit {
            // A failure before dispatch leaves the original header available
            // to either a synchronous retry or the first-payload timer.
            let header = self.held.len();
            self.held.extend_from_slice(bytes);
            if let Err(error) = post(self.sequence, &self.held) {
                self.held.truncate(header);
                return Err(error);
            }
            self.held.clear();
            self.sequence += 1;
            return Ok(bytes.len());
        }
        self.release(&mut post)?;
        let packet = &bytes[..bytes.len().min(self.limit)];
        post(self.sequence, packet)?;
        self.sequence += 1;
        Ok(packet.len())
    }
}

/// Once dispatch may have reached the server, retrying the application write
/// would risk submitting it twice. A failed background release is terminal too.
fn packet_failure(error: std::io::Error) -> std::io::Error {
    if xhttp_retryable(&error) {
        std::io::Error::new(std::io::ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

impl XhttpPacketUpload {
    fn post(&mut self, seq: u64, packet: &[u8]) -> std::io::Result<()> {
        let request = self.endpoint.request(
            XhttpRequestKind::PacketUp {
                session: &self.session,
                seq,
            },
            packet,
        )?;
        let delay = match self.last_post {
            Some(last) => self.endpoint.config.post_interval()?.saturating_sub(last.elapsed()),
            None => Duration::ZERO,
        };
        self.control.wait_for_post(delay)?;
        self.last_post = Some(std::time::Instant::now());
        self.endpoint.count_packet(&mut self.connection)?;
        let opening_error = |error| {
            if request.body.is_empty() { packet_failure(error) } else { error }
        };
        self.control.check_open()?;
        let XhttpCarrier::H2(conns) = self.connection.connection();
        let empty = request.body.is_empty();
        let tracked = self.endpoint.h2_stream(conns, &request, empty, &self.control).map_err(opening_error)?;
        if empty {
            tracked.stream.wait_response_for(XHTTP_REQUEST_TIMEOUT).map_err(packet_failure)?;
        } else {
            tracked.stream.finish_for(request.body, XHTTP_REQUEST_TIMEOUT).map_err(packet_failure)?;
        }
        Ok(())
    }
}

fn xhttp_retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
    )
}

impl Link {
    fn xhttp_control(&mut self) -> Option<Arc<xhttp_h2::Control>> {
        match self {
            Self::Leased { link, .. } => link.xhttp_control(),
            Self::Response(reader) => reader.inner_mut().xhttp_control(),
            Self::Vision(reader) => reader.inner_mut().xhttp_control(),
            Self::H2(link) => Some(link.control.clone()),
            Self::Xhttp(client) => Some(client.control.clone()),
            _ => None,
        }
    }

    fn supports_vision(&self) -> bool {
        matches!(self, Self::RealityRead(_))
    }

    fn set_timeout(&mut self, timeout: Duration) {
        match self {
            Self::Leased { link: inner, .. } => inner.set_timeout(timeout),
            Self::MaskedRead(link) => link.set_timeout(timeout),
            Self::MaskedWrite(link) => link.set_timeout(timeout),
            #[cfg(test)]
            Self::Tcp(tcp) => {
                tcp.set_read_timeout(Some(timeout)).ok();
                tcp.set_write_timeout(Some(timeout)).ok();
            }
            Self::Xhttp(client) => client.control.set_timeout(timeout),
            Self::RealityRead(link) => link.inner_mut().set_timeout(timeout),
            Self::RealityWrite(link) => link.inner_mut().set_timeout(timeout),
            Self::Response(inner) => inner.inner_mut().set_timeout(timeout),
            Self::Vision(inner) => inner.inner_mut().set_timeout(timeout),
            Self::H2(link) => link.control.set_timeout(timeout),
        }
    }
}

impl Read for Link {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Leased { link: inner, .. } => inner.read(buf),
            Self::MaskedRead(link) => link.read(buf),
            Self::MaskedWrite(_) => Err(std::io::ErrorKind::Unsupported.into()),
            #[cfg(test)]
            Self::Tcp(tcp) => tcp.read(buf),
            Self::Xhttp(http) => http.pull(buf),
            Self::RealityRead(link) => link.read(buf),
            Self::RealityWrite(_) => Err(std::io::Error::other("reality")),
            Self::Response(inner) => inner.read(buf),
            Self::Vision(inner) => inner.read(buf),
            Self::H2(link) => link.read(buf),
        }
    }
}

impl Write for Link {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Leased { link: inner, .. } => inner.write(buf),
            Self::MaskedWrite(link) => link.write(buf),
            Self::MaskedRead(_) => Err(std::io::ErrorKind::Unsupported.into()),
            #[cfg(test)]
            Self::Tcp(tcp) => tcp.write(buf),
            Self::Xhttp(http) => http.push(buf),
            Self::RealityRead(_) => Err(std::io::Error::other("reality")),
            Self::RealityWrite(link) => link.write(buf),
            Self::Response(inner) => inner.write(buf),
            Self::Vision(inner) => inner.write(buf),
            Self::H2(link) => link.stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Leased { link: inner, .. } => inner.flush(),
            Self::MaskedWrite(link) => link.flush(),
            Self::MaskedRead(_) => Ok(()),
            #[cfg(test)]
            Self::Tcp(tcp) => tcp.flush(),
            Self::Xhttp(http) => http.flush(),
            Self::RealityRead(_) => Ok(()),
            Self::RealityWrite(link) => link.flush(),
            Self::Response(inner) => inner.flush(),
            Self::Vision(inner) => inner.flush(),
            Self::H2(link) => link.stream.flush(),
        }
    }
}

impl kerlico_vless::VisionTransport for Link {
    fn read_direct(&mut self) -> std::io::Result<()> {
        match self {
            Self::RealityRead(reality) => reality.start_direct(),
            Self::Response(inner) => inner.inner_mut().read_direct(),
            _ => Err(std::io::Error::other("Vision requires a security record layer")),
        }
    }
    fn write_direct(&mut self) -> std::io::Result<()> {
        match self {
            Self::RealityWrite(reality) => reality.start_direct(),
            _ => Err(std::io::Error::other("Vision requires a security record layer")),
        }
    }
}

fn reality_proof(settings: &Settings) -> Result<Option<kerlico_vless::RealityMldsa65Verifier>, OpenError> {
    match settings.text("mldsa65Verify") {
        Ok(text) if !text.is_empty() => kerlico_vless::RealityMldsa65Verifier::from_base64(text).map(Some).ok_or(OpenError::Settings),
        _ => Ok(None),
    }
}

fn reality_alpn(settings: &Settings) -> Vec<String> {
    let names = alpn(settings);
    if names.is_empty() { vec!["h2".into(), "http/1.1".into()] } else { names }
}

fn alpn(settings: &Settings) -> Vec<String> {
    let names = kerlico_vless::string_list(settings.text("alpn").unwrap_or("")).unwrap_or_default();
    if names.is_empty() && matches!(settings.text("network").unwrap_or(""), "xhttp" | "splithttp") {
        vec!["h2".to_string()]
    } else {
        names
    }
}

const REVERSE_SESSION_LIMIT: usize = 128;
const REVERSE_QUEUE_LIMIT: usize = 1024 * 1024;
const REVERSE_TOTAL_LIMIT: usize = 8 * 1024 * 1024;

/// One reverse destination. UDP streams read and write whole datagrams.
pub struct ReverseFlow {
    destination: Destination,
    stream: Box<dyn InboundStream>,
}

impl ReverseFlow {
    pub fn destination(&self) -> &Destination { &self.destination }
    pub fn stream(&self) -> &dyn InboundStream { self.stream.as_ref() }
    pub fn into_parts(self) -> (Destination, Box<dyn InboundStream>) { (self.destination, self.stream) }
}

/// A multiplexed reverse connection. Accepting a flow never dials its target.
pub struct ReverseBridge {
    shared: Arc<ReverseShared>,
    incoming: Mutex<std::sync::mpsc::Receiver<ReverseFlow>>,
}

/// What Xray's bridge monitor reads from one reverse connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeLoad {
    /// Open mux sessions, the portal's control session included.
    Active(usize),
    /// The portal's last control message was not ACTIVE. Open sessions keep running.
    Draining,
    Closed,
}

impl ReverseBridge {
    fn new(mut read: Link, mut write: Link, prefix: Vec<u8>, wake: Option<&kerlico_shared::dispatch::Wake>) -> Self {
        read.set_timeout(Duration::from_millis(200));
        write.set_timeout(Duration::from_millis(200));
        let shared = Arc::new(ReverseShared {
            uplink: kerlico_vless::MuxUplink::default(),
            sessions: Mutex::new(std::collections::HashMap::new()),
            control: Mutex::new(PortalControl { sessions: std::collections::HashSet::new(), draining: false }),
            queued: std::sync::atomic::AtomicUsize::new(0),
            closed: std::sync::atomic::AtomicBool::new(false),
        });
        let (sender, incoming) = kerlico_shared::dispatch::sync_channel(64, wake);
        let writer = shared.clone();
        std::thread::spawn(move || {
            writer.uplink.run(write);
            writer.close_all();
        });
        let worker = shared.clone();
        std::thread::spawn(move || reverse_loop(read, prefix, worker, sender));
        Self { shared, incoming: Mutex::new(incoming) }
    }

    pub fn accept(&self) -> Result<ReverseFlow, OpenError> {
        match self.incoming.lock().expect("reverse").try_recv() {
            Ok(flow) => Ok(flow),
            Err(std::sync::mpsc::TryRecvError::Empty) if !self.shared.closed() => Err(OpenError::Again),
            Err(_) => Err(OpenError::Transport),
        }
    }

    pub fn load(&self) -> BridgeLoad {
        if self.shared.closed() { return BridgeLoad::Closed; }
        let control = self.shared.control.lock().expect("reverse");
        if control.draining { return BridgeLoad::Draining; }
        BridgeLoad::Active(control.sessions.len() + self.shared.sessions.lock().expect("reverse").len())
    }
}

impl Drop for ReverseBridge {
    fn drop(&mut self) { self.shared.close_all(); }
}

struct ReverseSession {
    destination: Destination,
    lanes: std::collections::HashMap<(String, u16), std::sync::Weak<ReverseLane>>,
}

struct ReverseShared {
    uplink: kerlico_vless::MuxUplink,
    sessions: Mutex<std::collections::HashMap<u16, ReverseSession>>,
    control: Mutex<PortalControl>,
    queued: std::sync::atomic::AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
}

struct PortalControl {
    sessions: std::collections::HashSet<u16>,
    draining: bool,
}

impl ReverseShared {
    fn closed(&self) -> bool { self.closed.load(std::sync::atomic::Ordering::Acquire) }

    fn send(&self, frame: &MuxFrame) -> std::io::Result<()> {
        let result = self.uplink.send(frame);
        if result.as_ref().is_err_and(|error| !retry_io(error)) { self.close_all(); }
        result
    }

    fn close_session(&self, id: u16) {
        let session = self.sessions.lock().expect("reverse").remove(&id);
        if let Some(session) = session {
            for lane in session.lanes.into_values().filter_map(|lane| lane.upgrade()) { lane.end(); }
        }
    }

    fn close_all(&self) {
        if self.closed.swap(true, std::sync::atomic::Ordering::AcqRel) { return; }
        let sessions = std::mem::take(&mut *self.sessions.lock().expect("reverse"));
        for session in sessions.into_values() {
            for lane in session.lanes.into_values().filter_map(|lane| lane.upgrade()) { lane.end(); }
        }
        self.uplink.close();
    }

    fn route(self: &Arc<Self>, frame: MuxFrame, incoming: &kerlico_shared::dispatch::SyncSender<ReverseFlow>) -> std::io::Result<()> {
        let id = frame.id;
        if frame.status == kerlico_vless::END {
            if !frame.payload.is_empty() {
                let lane = self.sessions.lock().expect("reverse").get(&id).and_then(|session| {
                    let key = (session.destination.host().to_string(), session.destination.port());
                    session.lanes.get(&key).and_then(std::sync::Weak::upgrade)
                });
                if let Some(lane) = lane { lane.push_incoming(frame.payload); }
            }
            self.close_session(id);
            return Ok(());
        }
        if !matches!(frame.status, NEW | KEEP) { return Err(std::io::Error::other("reverse session status")); }
        let (lane, fresh) = {
            let mut sessions = self.sessions.lock().expect("reverse");
            // The writer can close the bridge while the reader still holds
            // decoded frames. Never register a lane after close_all drained it.
            if self.closed() {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if frame.status == NEW {
                if sessions.contains_key(&id) { return Err(std::io::Error::other("duplicate reverse session")); }
                if sessions.len() >= REVERSE_SESSION_LIMIT {
                    drop(sessions);
                    self.uplink.end(id, true);
                    return Ok(());
                }
                let destination = reverse_destination(frame.address.as_ref(), frame.port, frame.network)?;
                sessions.insert(id, ReverseSession { destination, lanes: std::collections::HashMap::new() });
            }
            let Some(session) = sessions.get_mut(&id) else {
                drop(sessions);
                self.uplink.end(id, true);
                return Ok(());
            };
            let destination = if frame.status == KEEP && frame.address.is_some() {
                if session.destination.transport() != Transport::Udp || frame.network != 2 { return Err(std::io::Error::other("reverse target changed on TCP")); }
                reverse_destination(frame.address.as_ref(), frame.port, frame.network)?
            } else { session.destination.clone() };
            let key = (destination.host().to_string(), destination.port());
            let lane = session.lanes.get(&key).and_then(std::sync::Weak::upgrade);
            match lane {
                Some(lane) => (lane, false),
                None => {
                    // An extra UDP target cannot evict the existing ones.
                    if session.lanes.len() >= 64 { return Ok(()); }
                    let lane = Arc::new(ReverseLane { id, destination, shared: self.clone(), cv: std::sync::Condvar::new(), queue: Mutex::new(ReverseQueue { bytes: std::collections::VecDeque::new(), packets: std::collections::VecDeque::new(), size: 0, closed: false }) });
                    session.lanes.insert(key, Arc::downgrade(&lane));
                    (lane, true)
                }
            }
        };
        if lane.push_incoming(frame.payload) {
            if !fresh { return Ok(()); }
            let flow = ReverseFlow { destination: lane.destination.clone(), stream: Box::new(ReverseStream(lane.clone())) };
            if incoming.try_send(flow).is_ok() { return Ok(()); }
        }
        // A refused UDP KEEP loses one packet. Dropping a fresh lane also
        // frees its slot and byte budget so the next packet can retry.
        if frame.status == NEW || lane.destination.transport() == Transport::Tcp {
            self.close_session(id);
            self.uplink.end(id, true);
        }
        Ok(())
    }
}

fn retry_io(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted)
}

fn reverse_destination(address: Option<&Addr>, port: u16, network: u8) -> std::io::Result<Destination> {
    let host = match address {
        Some(Addr::V4(ip)) => ip.to_string(), Some(Addr::V6(ip)) => ip.to_string(),
        Some(Addr::Domain(host)) => host.clone(), None => return Err(std::io::Error::other("reverse target missing")),
    };
    let transport = match network { 1 => Transport::Tcp, 2 => Transport::Udp, _ => return Err(std::io::Error::other("reverse network")) };
    Destination::new(host, port, transport).map_err(|_| std::io::Error::other("reverse target"))
}

fn reverse_loop(mut read: Link, mut pending: Vec<u8>, shared: Arc<ReverseShared>, incoming: kerlico_shared::dispatch::SyncSender<ReverseFlow>) {
    let mut decoder = match &mut read {
        Link::Vision(reader) => reader.reverse_mux_decoder(),
        _ => kerlico_vless::ReverseMuxDecoder::default(),
    };
    let mut buf = [0; 8192];
    'connection: loop {
        if shared.closed() { break; }
        loop {
            match decoder.decode(&pending) {
                Ok((frame, used)) => {
                    pending.drain(..used);
                    if frame.status == kerlico_vless::KEEPALIVE { continue; }
                    let opens_control = frame.status == NEW && frame.network == 2 && frame.port == 0 && matches!(frame.address, Some(Addr::Domain(ref host)) if host == "reverse");
                    let mut control = shared.control.lock().expect("reverse");
                    if opens_control || control.sessions.contains(&frame.id) {
                        if frame.status == kerlico_vless::END {
                            control.sessions.remove(&frame.id);
                        } else {
                            control.sessions.insert(frame.id);
                        }
                        if !frame.payload.is_empty() {
                            let Some(state) = kerlico_vless::control_state(&frame.payload) else { break 'connection };
                            control.draining = state != 0;
                        }
                        continue;
                    }
                    drop(control);
                    if shared.route(frame, &incoming).is_err() { break 'connection; }
                }
                Err(kerlico_vless::HeaderError::Short) => break,
                Err(kerlico_vless::HeaderError::Bad) => break 'connection,
            }
        }
        match read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(error) if retry_io(&error) => {},
            Err(_) => break,
        }
    }
    shared.close_all();
}

struct ReverseQueue {
    bytes: std::collections::VecDeque<u8>,
    packets: std::collections::VecDeque<Vec<u8>>,
    size: usize,
    closed: bool,
}

struct ReverseLane {
    id: u16,
    destination: Destination,
    shared: Arc<ReverseShared>,
    queue: Mutex<ReverseQueue>,
    cv: std::sync::Condvar,
}

impl ReverseLane {
    fn end(&self) {
        self.queue.lock().expect("reverse").closed = true;
        self.cv.notify_all();
    }

    fn push_incoming(&self, payload: Vec<u8>) -> bool {
        if payload.is_empty() { return true; }
        let mut queue = self.queue.lock().expect("reverse");
        let len = payload.len();
        if queue.closed || queue.size + len > REVERSE_QUEUE_LIMIT || queue.packets.len() >= 64 { return false; }
        if self.shared.queued.try_update(std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire, |size| size.checked_add(len).filter(|size| *size <= REVERSE_TOTAL_LIMIT)).is_err() { return false; }
        queue.size += len;
        if self.destination.transport() == Transport::Udp { queue.packets.push_back(payload); }
        else { queue.bytes.extend(payload); }
        self.cv.notify_all();
        true
    }

    fn read(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        if buf.is_empty() { return Ok(0); }
        let mut queue = self.queue.lock().expect("reverse");
        loop {
            if queue.size > 0 {
                let n = if self.destination.transport() == Transport::Udp {
                    if queue.packets.front().is_some_and(|packet| packet.len() > buf.len()) { return Err(PlaneFault::Transport); }
                    let packet = queue.packets.pop_front().expect("queued datagram");
                    buf[..packet.len()].copy_from_slice(&packet);
                    packet.len()
                } else {
                    let n = buf.len().min(queue.bytes.len());
                    for (index, byte) in queue.bytes.drain(..n).enumerate() { buf[index] = byte; }
                    n
                };
                queue.size -= n;
                self.shared.queued.fetch_sub(n, std::sync::atomic::Ordering::AcqRel);
                return Ok(n);
            }
            if queue.closed || self.shared.closed() { return Err(PlaneFault::Closed); }
            let (next, waited) = self.cv.wait_timeout(queue, Duration::from_millis(200)).expect("reverse");
            queue = next;
            if waited.timed_out() { return Err(PlaneFault::Again); }
        }
    }

    fn write(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        if buf.is_empty() { return Ok(0); }
        if self.queue.lock().expect("reverse").closed || self.shared.closed() { return Err(PlaneFault::Closed); }
        let udp = self.destination.transport() == Transport::Udp;
        if udp && !kerlico_vless::UdpFraming::Mux.carries(buf) { return Ok(buf.len()); }
        let len = buf.len().min(u16::MAX as usize);
        let frame = MuxFrame { id: self.id, status: KEEP, option: DATA, network: if udp { 2 } else { 0 },
            port: if udp { self.destination.port() } else { 0 },
            address: if udp { Some(parse_addr(self.destination.host()).map_err(|_| PlaneFault::Transport)?) } else { None },
            payload: buf[..len].to_vec(),
            global_id: None,
        };
        self.shared.send(&frame).map_err(map_io)?;
        Ok(len)
    }
}

impl Drop for ReverseLane {
    fn drop(&mut self) {
        self.shared.queued.fetch_sub(self.queue.get_mut().expect("reverse").size, std::sync::atomic::Ordering::AcqRel);
        let end = {
            let mut sessions = self.shared.sessions.lock().expect("reverse");
            let Some(session) = sessions.get_mut(&self.id) else { return; };
            let key = (self.destination.host().to_string(), self.destination.port());
            if session.lanes.get(&key).is_none_or(|lane| !std::ptr::eq(lane.as_ptr(), self)) { return; }
            session.lanes.remove(&key);
            if session.lanes.is_empty() { sessions.remove(&self.id); true } else { false }
        };
        if end { self.shared.uplink.end(self.id, false); }
    }
}

struct ReverseStream(Arc<ReverseLane>);

impl InboundStream for ReverseStream {
    fn forward_datagram(&self, buf: &[u8], _: Option<std::net::SocketAddr>) -> Result<usize, PlaneFault> {
        if buf.is_empty() || !kerlico_vless::UdpFraming::Mux.carries(buf) { return Err(PlaneFault::Again); }
        self.0.write(buf)
    }
    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> { self.0.read(buf) }
    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> { self.0.write(buf) }
}

struct Bridge {
    bridge: ReverseBridge,
    first: Mutex<Option<Arc<dyn InboundStream>>>,
}

impl Bridge {
    fn from_reverse(bridge: ReverseBridge) -> Self { Self { bridge, first: Mutex::new(None) } }

    fn first(&self) -> Result<Arc<dyn InboundStream>, PlaneFault> {
        let mut first = self.first.lock().expect("reverse");
        if let Some(stream) = first.as_ref() { return Ok(stream.clone()); }
        match self.bridge.incoming.lock().expect("reverse").recv_timeout(Duration::from_millis(200)) {
            Ok(flow) => {
                let stream: Arc<dyn InboundStream> = Arc::from(flow.into_parts().1);
                *first = Some(stream.clone());
                Ok(stream)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(PlaneFault::Again),
            Err(_) => Err(PlaneFault::Closed),
        }
    }
}

impl InboundStream for Bridge {
    fn forward_datagram(&self, buf: &[u8], source: Option<std::net::SocketAddr>) -> Result<usize, PlaneFault> {
        self.first()?.forward_datagram(buf, source)
    }
    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> { self.first()?.read_from_user(buf) }
    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> { self.first()?.write_to_user(buf) }
}

struct Relay {
    read: Mutex<Link>,
    write: Mutex<Option<Link>>,
    xhttp: Option<Arc<xhttp_h2::Control>>,
    udp: bool,
    pending: Mutex<Vec<u8>>,
    staged: Mutex<Vec<u8>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(control) = &self.xhttp { control.close(); }
    }
}

impl InboundStream for Relay {
    fn forward_datagram(&self, buf: &[u8], _: Option<std::net::SocketAddr>) -> Result<usize, PlaneFault> {
        if !kerlico_vless::UdpFraming::Plain.carries(buf) { return Err(PlaneFault::Again); }
        self.write_to_user(buf)
    }
    fn finish_to_user(&self) -> Result<bool, PlaneFault> {
        if self.udp {
            return Ok(false);
        }
        match self.write.lock().expect("write").as_mut() {
            Some(Link::MaskedWrite(writer)) => writer.finish_plain_tcp().map_err(map_io),
            _ => Ok(false),
        }
    }

    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        if self.udp {
            return self.read_packet(buf);
        }
        let held = !self.pending.lock().expect("pending").is_empty() || !self.staged.lock().expect("staged").is_empty();
        if !held {
            // Nothing is held back, so the bytes go straight to the caller, as many as it has room for.
            let mut socket = self.read.lock().expect("read");
            socket.set_timeout(Duration::from_millis(200));
            return match socket.read(buf) {
                Ok(0) => Err(PlaneFault::Closed),
                Ok(n) => Ok(n),
                Err(error) => Err(map_io(error)),
            };
        }
        self.fill_pending()?;
        let mut pending = self.pending.lock().expect("pending");
        if pending.is_empty() {
            return Err(PlaneFault::Again);
        }
        let n = pending.len().min(buf.len());
        buf[..n].copy_from_slice(&pending[..n]);
        pending.drain(..n);
        Ok(n)
    }

    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        let mut write = self.write.lock().expect("write");
        let socket = write.as_mut().ok_or(PlaneFault::Closed)?;
        socket.set_timeout(Duration::from_millis(200));
        if !self.udp {
            // A byte stream needs no copy of its own: the link takes what it can and the caller
            // comes back with the rest.
            if buf.is_empty() {
                return Ok(0);
            }
            return match socket.write(buf) {
                Ok(0) => Err(PlaneFault::Closed),
                Ok(n) => Ok(n),
                Err(error) => Err(map_io(error)),
            };
        }
        kerlico_vless::write_udp(socket, buf).map_err(|error| {
            *write = None;
            map_io(error)
        })
    }
}

impl Relay {
    fn new(mut read: Link, write: Link, udp: bool) -> Self {
        Self {
            xhttp: read.xhttp_control(),
            read: Mutex::new(read), write: Mutex::new(Some(write)), udp,
            pending: Mutex::new(Vec::new()), staged: Mutex::new(Vec::new()),
        }
    }

    fn fill_pending(&self) -> Result<(), PlaneFault> {
        if !self.udp && !self.pending.lock().expect("pending").is_empty() {
            return Ok(());
        }
        let mut tmp = [0u8; 8192];
        let n = {
            let mut staged = self.staged.lock().expect("staged");
            if staged.is_empty() {
                drop(staged);
                let mut socket = self.read.lock().expect("read");
                socket.set_timeout(Duration::from_millis(200));
                match socket.read(&mut tmp) {
                    Ok(0) => return Err(PlaneFault::Closed),
                    Ok(n) => n,
                    Err(error) => return Err(map_io(error)),
                }
            } else {
                let n = staged.len().min(tmp.len());
                tmp[..n].copy_from_slice(&staged[..n]);
                staged.drain(..n);
                n
            }
        };
        self.pending.lock().expect("pending").extend_from_slice(&tmp[..n]);
        Ok(())
    }

    fn read_packet(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        loop {
            {
                let mut pending = self.pending.lock().expect("pending");
                match decode_udp(&pending) {
                    Ok((packet, used)) => {
                        if packet.len() > buf.len() {
                            return Err(PlaneFault::Transport);
                        }
                        if packet.is_empty() {
                            pending.drain(..used);
                            continue;
                        }
                        buf[..packet.len()].copy_from_slice(packet);
                        let n = packet.len();
                        pending.drain(..used);
                        return Ok(n);
                    }
                    Err(kerlico_vless::HeaderError::Bad) => return Err(PlaneFault::Transport),
                    Err(kerlico_vless::HeaderError::Short) => {}
                }
            }
            self.fill_pending()?;
            if self.pending.lock().expect("pending").is_empty() {
                return Err(PlaneFault::Again);
            }
        }
    }
}

fn map_io(error: std::io::Error) -> PlaneFault {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => PlaneFault::Again,
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::BrokenPipe => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerlico_vless::{decode_mux, decode_request, encode_mux, encode_response, Response};
    use std::net::{TcpListener, TcpStream};

    fn reverse_fixture() -> (ReverseBridge, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let reader = client.try_clone().unwrap();
        (ReverseBridge::new(Link::Tcp(reader), Link::Tcp(client), Vec::new(), None), peer)
    }

    fn accept_reverse(bridge: &ReverseBridge) -> ReverseFlow {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            match bridge.accept() {
                Ok(flow) => return flow,
                Err(OpenError::Again) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(1)),
                Err(error) => panic!("reverse accept: {error:?}"),
            }
        }
    }

    fn reverse_frame(peer: &mut TcpStream, pending: &mut Vec<u8>) -> MuxFrame {
        loop {
            match decode_mux(pending) {
                Ok((frame, used)) => { pending.drain(..used); return frame; },
                Err(kerlico_vless::HeaderError::Short) => {
                    let mut bytes = [0; 8192];
                    let n = peer.read(&mut bytes).unwrap();
                    assert!(n > 0, "EOF within mux frame");
                    pending.extend_from_slice(&bytes[..n]);
                }
                Err(error) => panic!("invalid reverse frame: {error:?}"),
            }
        }
    }

    #[test]
    fn reverse_accepts_interleaved_tcp_and_udp_destinations_and_ends() {
        let (bridge, mut peer) = reverse_fixture();
        let mut frames = encode_mux(&kerlico_vless::control_frame(1));
        frames.extend(encode_mux(&kerlico_vless::session_frame(3, true, 80, "first.test", b"first")));
        frames.extend(encode_mux(&kerlico_vless::session_frame(5, true, 443, "second.test", b"second")));
        frames.extend(encode_mux(&kerlico_vless::session_frame(7, false, 53, "dns-a.test", b"aaaa")));
        frames.extend(encode_mux(&MuxFrame { id: 7, status: KEEP, option: DATA, network: 2, port: 5353, address: Some(Addr::Domain("dns-b.test".into())), payload: b"bbbb".to_vec(), global_id: None }));
        frames.extend(encode_mux(&MuxFrame { id: 3, status: kerlico_vless::END, option: 0, network: 0, port: 0, address: None, payload: Vec::new(), global_id: None }));
        peer.write_all(&frames).unwrap();
        let first = accept_reverse(&bridge);
        let second = accept_reverse(&bridge);
        let udp_a = accept_reverse(&bridge);
        let udp_b = accept_reverse(&bridge);
        assert_eq!(first.destination().host(), "first.test");
        assert_eq!(second.destination().host(), "second.test");
        assert_eq!(udp_a.destination().port(), 53);
        assert_eq!(udp_b.destination().port(), 5353);
        assert_eq!(udp_b.destination().transport(), Transport::Udp);
        let mut buf = [0; 32];
        assert_eq!(first.stream().read_from_user(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"first");
        assert_eq!(first.stream().read_from_user(&mut buf), Err(PlaneFault::Closed));
        assert_eq!(second.stream().read_from_user(&mut buf).unwrap(), 6);
        assert_eq!(&buf[..6], b"second");
        assert_eq!(udp_a.stream().read_from_user(&mut [0; 3]), Err(PlaneFault::Transport));
        assert_eq!(udp_a.stream().read_from_user(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"aaaa");
        assert_eq!(udp_b.stream().read_from_user(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"bbbb");
        second.stream().write_to_user(b"tcp-reply").unwrap();
        udp_a.stream().write_to_user(b"udp-a-reply").unwrap();
        udp_b.stream().write_to_user(b"udp-b-reply").unwrap();
        let mut pending = Vec::new();
        assert_eq!(reverse_frame(&mut peer, &mut pending).payload, b"tcp-reply");
        let a = reverse_frame(&mut peer, &mut pending);
        let b = reverse_frame(&mut peer, &mut pending);
        assert_eq!(a.address, Some(Addr::Domain("dns-a.test".into())));
        assert_eq!(b.address, Some(Addr::Domain("dns-b.test".into())));
        assert_eq!((a.port, b.port), (53, 5353));
        drop(second);
        assert_eq!(reverse_frame(&mut peer, &mut pending).status, kerlico_vless::END);
        drop(udp_a);
        drop(udp_b);
        let end = reverse_frame(&mut peer, &mut pending);
        assert_eq!((end.id, end.status), (7, kerlico_vless::END));
    }

    #[test]
    fn reverse_shutdown_rejects_new_frames_and_drains_existing_data() {
        let (bridge, _peer) = reverse_fixture();
        let (sender, receiver) = kerlico_shared::dispatch::sync_channel(2, None);
        let request = |id| kerlico_vless::session_frame(id, true, 80, "target.test", b"ok");
        bridge.shared.route(request(3), &sender).unwrap();
        let existing = receiver.try_recv().unwrap();
        bridge.shared.close_all();
        let error = bridge.shared.route(request(5), &sender).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(receiver.try_recv().is_err());
        assert!(bridge.shared.sessions.lock().unwrap().is_empty());
        let mut buf = [0; 2];
        assert_eq!(existing.stream().read_from_user(&mut buf), Ok(2));
        assert_eq!(&buf, b"ok");
        assert_eq!(existing.stream().read_from_user(&mut buf), Err(PlaneFault::Closed));
    }

    #[test]
    fn reverse_load_counts_the_control_session_and_follows_drain() {
        let (bridge, mut peer) = reverse_fixture();
        let settle = |expected: BridgeLoad| {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while bridge.load() != expected {
                assert!(std::time::Instant::now() < deadline, "load {:?}, expected {expected:?}", bridge.load());
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        assert_eq!(bridge.load(), BridgeLoad::Active(0));
        let mut frames = encode_mux(&kerlico_vless::control_frame(1));
        frames.extend(encode_mux(&kerlico_vless::session_frame(3, true, 80, "first.test", b"first")));
        peer.write_all(&frames).unwrap();
        let flow = accept_reverse(&bridge);
        assert_eq!(bridge.load(), BridgeLoad::Active(2), "control session plus one flow");
        drop(flow);
        assert_eq!(bridge.load(), BridgeLoad::Active(1), "a finished flow leaves the count");
        let drain = vec![0x08, 0x01, 0x9a, 0x06, 0x01, 0x00];
        peer.write_all(&encode_mux(&MuxFrame { id: 1, status: KEEP, option: DATA, payload: drain, ..MuxFrame::default() })).unwrap();
        settle(BridgeLoad::Draining);
        drop(peer);
        settle(BridgeLoad::Closed);
    }

    #[test]
    fn reverse_response_larger_than_u16_remains_valid_mux() {
        let (bridge, mut peer) = reverse_fixture();
        peer.write_all(&encode_mux(&kerlico_vless::session_frame(3, true, 80, "large.test", b"request"))).unwrap();
        let flow = accept_reverse(&bridge);
        let expected: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let compare = expected.clone();
        let reader = std::thread::spawn(move || {
            let mut pending = Vec::new();
            let mut actual = Vec::new();
            while actual.len() < compare.len() {
                let frame = reverse_frame(&mut peer, &mut pending);
                assert_eq!((frame.id, frame.status), (3, KEEP));
                assert!(!frame.payload.is_empty());
                actual.extend(frame.payload);
            }
            assert_eq!(actual, compare);
        });
        let mut sent = 0;
        while sent < expected.len() {
            match flow.stream().write_to_user(&expected[sent..]) {
                Ok(n) => { assert!(n > 0); sent += n; },
                Err(PlaneFault::Again) => std::thread::yield_now(),
                Err(error) => panic!("reverse write: {error:?}"),
            }
        }
        reader.join().unwrap();
    }

    #[test]
    fn reverse_udp_overflow_leaves_other_targets_and_later_packets_intact() {
        let (bridge, _peer) = reverse_fixture();
        let (sender, incoming) = kerlico_shared::dispatch::sync_channel(1, None);
        let send = |status, port, byte| {
            let mut frame = kerlico_vless::session_frame(7, false, port, "dns.test", &[byte]);
            frame.status = status;
            bridge.shared.route(frame, &sender).unwrap();
        };
        send(NEW, 53, 0);
        let slow = incoming.try_recv().unwrap();
        for byte in 1..=64 { send(KEEP, 53, byte); }
        assert_eq!(bridge.load(), BridgeLoad::Active(1));
        send(KEEP, 54, 70);
        send(KEEP, 55, 71); // No room for a third target in the accept queue.
        let fast = incoming.try_recv().unwrap();
        send(KEEP, 54, 72);
        send(KEEP, 55, 73);
        let retry = incoming.try_recv().unwrap();
        let mut byte = [0];
        for value in [70, 72] {
            assert_eq!(fast.stream().read_from_user(&mut byte), Ok(1));
            assert_eq!(byte, [value]);
        }
        assert_eq!(retry.stream().read_from_user(&mut byte), Ok(1));
        assert_eq!(byte, [73]);
        for value in 0..64 {
            assert_eq!(slow.stream().read_from_user(&mut byte), Ok(1));
            assert_eq!(byte, [value]);
        }
        send(KEEP, 53, 99);
        assert_eq!(slow.stream().read_from_user(&mut byte), Ok(1));
        assert_eq!(byte, [99]);
        assert_eq!(bridge.shared.queued.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn reverse_udp_target_limit_reuses_a_released_slot() {
        let (bridge, _peer) = reverse_fixture();
        let (sender, incoming) = kerlico_shared::dispatch::sync_channel(64, None);
        let send = |port| {
            let mut frame = kerlico_vless::session_frame(7, false, port, "dns.test", b"x");
            if port != 1 { frame.status = KEEP; }
            bridge.shared.route(frame, &sender).unwrap();
        };
        for port in 1..=65 { send(port); }
        assert_eq!(bridge.load(), BridgeLoad::Active(1));
        let mut flows: Vec<_> = incoming.try_iter().collect();
        assert_eq!(flows.len(), 64);
        flows.pop();
        send(65);
        assert_eq!(incoming.try_recv().unwrap().destination().port(), 65);
        drop(flows);
        assert_eq!(bridge.load(), BridgeLoad::Active(0));
        assert_eq!(bridge.shared.queued.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn reverse_overflow_closes_only_the_slow_session() {
        let (bridge, mut peer) = reverse_fixture();
        peer.write_all(&encode_mux(&kerlico_vless::session_frame(3, true, 80, "slow.test", b"x"))).unwrap();
        let _slow = accept_reverse(&bridge);
        let frame = encode_mux(&MuxFrame { id: 3, status: KEEP, option: DATA, network: 0, port: 0, address: None, payload: vec![7; 65535], global_id: None });
        for _ in 0..17 { peer.write_all(&frame).unwrap(); }
        let mut pending = Vec::new();
        let end = reverse_frame(&mut peer, &mut pending);
        assert_eq!((end.id, end.status, end.option), (3, kerlico_vless::END, 2));
        peer.write_all(&encode_mux(&kerlico_vless::session_frame(5, true, 80, "live.test", b"ok"))).unwrap();
        let live = accept_reverse(&bridge);
        let mut got = [0; 2];
        assert_eq!(live.stream().read_from_user(&mut got).unwrap(), 2);
        assert_eq!(&got, b"ok");
    }

    #[test]
    fn xhttp_retries_keep_the_first_header_and_only_unacknowledged_chunks() {
        use std::io::ErrorKind::{TimedOut, WouldBlock};

        let mut pending = PendingPackets::new(32);
        assert!(pending.hold_first(b"HEAD"));
        let error = pending.push(b"body", |seq, bytes| {
            assert_eq!(seq, 0);
            assert_eq!(bytes, b"HEADbody");
            Err(TimedOut.into())
        }).unwrap_err();
        assert_eq!(map_io(error), PlaneFault::Again);
        assert_eq!(pending.push(b"body", |seq, bytes| {
            assert_eq!(seq, 0);
            assert_eq!(bytes, b"HEADbody");
            Ok(())
        }).unwrap(), 4);
        assert_eq!(pending.sequence, 1);
        pending.release_on_timer(&OnceLock::new(), |_, _| panic!("duplicate first header"));

        let mut split = PendingPackets::new(3);
        assert!(split.hold_first(b"abcdef"));
        let mut sent = Vec::new();
        let error = split.push(b"ghi", |seq, bytes| {
            if seq == 1 { return Err(WouldBlock.into()); }
            sent.push((seq, bytes.to_vec()));
            Ok(())
        }).unwrap_err();
        assert_eq!(map_io(error), PlaneFault::Again);
        assert_eq!(split.push(b"ghi", |seq, bytes| {
            sent.push((seq, bytes.to_vec()));
            Ok(())
        }).unwrap(), 3);
        assert_eq!(sent, [(0, b"abc".to_vec()), (1, b"def".to_vec()), (2, b"ghi".to_vec())]);
    }

    #[test]
    fn xhttp_background_header_timeout_is_terminal() {
        let mut pending = PendingPackets::new(32);
        assert!(pending.hold_first(b"HEAD"));
        let failed = OnceLock::new();
        pending.release_on_timer(&failed, |seq, bytes| {
            assert_eq!(seq, 0);
            assert_eq!(bytes, b"HEAD");
            Err(std::io::ErrorKind::TimedOut.into())
        });
        assert_eq!(map_io((*failed.get().unwrap()).into()), PlaneFault::Transport);
        pending.release_on_timer(&failed, |_, _| panic!("replayed failed POST"));
    }

    #[test]
    fn land_uses_xhttp_over_reality() {
        let (private, public) = kerlico_vless::reality_pair();
        let short_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let accept = |listener: &TcpListener| {
                let (socket, _) = listener.accept().unwrap();
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let record = kerlico_vless::read_tls_record(&mut reader).unwrap();
                let accepted = kerlico_vless::server_flight_with_alpn(&record, &private, &short_id, &["h2"]).unwrap();
                writer.write_all(&accepted.flight).unwrap();
                kerlico_vless::read_client_finished(&mut reader, &accepted.handshake, &accepted.expect).unwrap();
                let (client_app, server_app) = accepted.application_keys();
                kerlico_vless::RealityDuplex::new(
                    kerlico_vless::reality_reader(reader, client_app),
                    kerlico_vless::reality_writer(writer, server_app),
                )
            };
            let download = accept(&listener);
            let mut io = kerlico_vless::HttpIo::accept(download, "/xh/", "example.com", "POST").unwrap();
            let mut plain = Vec::new();
            let mut tmp = [0u8; 128];
            while decode_request(&plain).is_err() {
                let n = io.read(&mut tmp).unwrap();
                assert!(n > 0);
                plain.extend_from_slice(&tmp[..n]);
            }
            let mut answer = encode_response(&Response { flow: String::new(), seed: Vec::new() }).unwrap();
            answer.extend_from_slice(b"ok");
            io.write_all(&answer).unwrap();
        });
        let mut settings = Settings::default();
        settings.insert_text("encryption", "none");
        settings.insert_text("network", "xhttp");
        settings.insert_text("path", "/xh");
        settings.insert_text("host", "example.com");
        settings.insert_text("security", "reality");
        settings.insert_text("publicKey", kerlico_vless::encode_reality_key(&public));
        settings.insert_text("shortId", "0102030405060708");
        settings.insert_text("serverName", "example.com");
        settings.insert_text("id", "我爱🍉老师1314");
        let destination = Destination::new("example.com", 80, Transport::Tcp).unwrap();
        let stream = land("127.0.0.1", port, &settings, &destination).unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(stream.read_from_user(&mut buf).unwrap(), 2);
        assert_eq!(&buf, b"ok");
        server.join().unwrap();
    }

    #[test]
    fn land_posts_packets_over_reality_h2() {
        let (private, public) = kerlico_vless::reality_pair();
        let short_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let accept = |listener: &TcpListener| {
                let (socket, _) = listener.accept().unwrap();
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let record = kerlico_vless::read_tls_record(&mut reader).unwrap();
                let accepted = kerlico_vless::server_flight_with_alpn(&record, &private, &short_id, &["h2"]).unwrap();
                writer.write_all(&accepted.flight).unwrap();
                kerlico_vless::read_client_finished(&mut reader, &accepted.handshake, &accepted.expect).unwrap();
                let (client_app, server_app) = accepted.application_keys();
                kerlico_vless::RealityDuplex::new(
                    kerlico_vless::reality_reader(reader, client_app),
                    kerlico_vless::reality_writer(writer, server_app),
                )
            };
            let download_socket = accept(&listener);
            let mut preface = [0u8; 24];
            let (mut reader, writer) = download_socket.into_halves();
            reader.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, kerlico_vless::HTTP2_PREFACE);
            let conn = H2Conn::serve(reader, writer).unwrap();
            let mut download = conn.accept().unwrap();
            assert_eq!(download.header(":method").as_deref(), Some("GET"));
            assert!(download.header(":path").unwrap().starts_with("/xh/"));
            download.reply().unwrap();
            let upload = conn.accept().unwrap();
            assert_eq!(upload.header(":method").as_deref(), Some("POST"));
            let mut plain = Vec::new();
            let mut tmp = [0u8; 128];
            loop {
                let n = upload.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                plain.extend_from_slice(&tmp[..n]);
            }
            assert!(decode_request(&plain).is_ok());
            upload.reply().unwrap();
            let mut answer = encode_response(&Response { flow: String::new(), seed: Vec::new() }).unwrap();
            answer.extend_from_slice(b"ok");
            download.write_all(&answer).unwrap();
            let _ = release_rx.recv();
        });
        let mut settings = Settings::default();
        settings.insert_text("encryption", "none");
        settings.insert_text("network", "xhttp");
        settings.insert_text("mode", "packet-up");
        settings.insert_text("path", "/xh");
        settings.insert_text("host", "example.com");
        settings.insert_text("security", "reality");
        settings.insert_text("publicKey", kerlico_vless::encode_reality_key(&public));
        settings.insert_text("shortId", "0102030405060708");
        settings.insert_text("serverName", "example.com");
        settings.insert_text("id", "我爱🍉老师1314");
        let destination = Destination::new("example.com", 80, Transport::Tcp).unwrap();
        let stream = land("127.0.0.1", port, &settings, &destination).unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(stream.read_from_user(&mut buf).unwrap(), 2);
        assert_eq!(&buf, b"ok");
        let _ = release_tx.send(());
        server.join().unwrap();
    }

    #[test]
    fn land_streams_up_over_reality_h2() {
        let (private, public) = kerlico_vless::reality_pair();
        let short_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let accept = |listener: &TcpListener| {
                let (socket, _) = listener.accept().unwrap();
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let record = kerlico_vless::read_tls_record(&mut reader).unwrap();
                let accepted = kerlico_vless::server_flight_with_alpn(&record, &private, &short_id, &["h2"]).unwrap();
                writer.write_all(&accepted.flight).unwrap();
                kerlico_vless::read_client_finished(&mut reader, &accepted.handshake, &accepted.expect).unwrap();
                let (client_app, server_app) = accepted.application_keys();
                kerlico_vless::RealityDuplex::new(
                    kerlico_vless::reality_reader(reader, client_app),
                    kerlico_vless::reality_writer(writer, server_app),
                )
            };
            let download_socket = accept(&listener);
            let mut preface = [0u8; 24];
            let (mut reader, writer) = download_socket.into_halves();
            reader.read_exact(&mut preface).unwrap();
            let conn = H2Conn::serve(reader, writer).unwrap();
            let mut download = conn.accept().unwrap();
            assert_eq!(download.header(":method").as_deref(), Some("GET"));
            assert!(download.header(":path").unwrap().starts_with("/xh/"));
            download.reply().unwrap();
            let upload = conn.accept().unwrap();
            assert_eq!(upload.header(":method").as_deref(), Some("POST"));
            assert!(upload.header(":path").unwrap().starts_with("/xh/"));
            let mut plain = Vec::new();
            let mut tmp = [0u8; 128];
            while decode_request(&plain).is_err() {
                let n = upload.read(&mut tmp).unwrap();
                assert!(n > 0);
                plain.extend_from_slice(&tmp[..n]);
            }
            let mut answer = encode_response(&Response { flow: String::new(), seed: Vec::new() }).unwrap();
            answer.extend_from_slice(b"ok");
            download.write_all(&answer).unwrap();
            let _ = release_rx.recv();
        });
        let mut settings = Settings::default();
        settings.insert_text("encryption", "none");
        settings.insert_text("network", "xhttp");
        settings.insert_text("mode", "stream-up");
        settings.insert_text("path", "/xh");
        settings.insert_text("host", "example.com");
        settings.insert_text("security", "reality");
        settings.insert_text("publicKey", kerlico_vless::encode_reality_key(&public));
        settings.insert_text("shortId", "0102030405060708");
        settings.insert_text("serverName", "example.com");
        settings.insert_text("id", "我爱🍉老师1314");
        let destination = Destination::new("example.com", 80, Transport::Tcp).unwrap();
        let stream = land("127.0.0.1", port, &settings, &destination).unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(stream.read_from_user(&mut buf).unwrap(), 2);
        assert_eq!(&buf, b"ok");
        let _ = release_tx.send(());
        server.join().unwrap();
    }

    fn mux_policy(text: &str) -> Result<Option<mux::Policy>, OpenError> {
        let mut settings = Settings::default();
        settings.insert_text("mux", text);
        mux::Policy::parse(&settings)
    }

    #[test]
    fn routes_follow_the_xray_outbound() {
        use mux::{PoolKind, Route::*};
        let udp = |port| Destination::new("example.com", port, Transport::Udp).unwrap();
        let tcp = Destination::new("example.com", 80, Transport::Tcp).unwrap();
        let policy = |text| mux_policy(text).unwrap();
        let plain = Flow::Plain;
        let vision = Flow::Vision { udp443: false };
        let cases = [
            (plain, None, tcp.clone(), Ok(Direct(Command::Tcp))),
            (plain, None, udp(8000), Ok(Xudp)),
            (plain, None, udp(53), Ok(Direct(Command::Udp))),
            (plain, None, udp(443), Ok(Direct(Command::Udp))),
            (vision, None, udp(53), Ok(Xudp)),
            (vision, None, udp(443), Err(OpenError::Settings)),
            (Flow::Vision { udp443: true }, None, udp(443), Ok(Xudp)),
            (plain, policy("false"), udp(8000), Ok(Xudp)),
            (plain, policy("true"), tcp.clone(), Ok(Pooled(PoolKind::Mux, 8))),
            (plain, policy("true"), udp(53), Ok(Pooled(PoolKind::Mux, 8))),
            (plain, policy("true"), udp(443), Err(OpenError::Settings)),
            (plain, policy(r#"{"enabled":true,"xudpProxyUDP443":"reject"}"#), udp(443), Err(OpenError::Settings)),
            (plain, policy(r#"{"enabled":true,"xudpProxyUDP443":"allow"}"#), udp(443), Ok(Pooled(PoolKind::Mux, 8))),
            (plain, policy(r#"{"enabled":true,"xudpProxyUDP443":"skip"}"#), udp(443), Ok(Direct(Command::Udp))),
            (plain, policy(r#"{"enabled":true,"concurrency":3,"xudpConcurrency":5}"#), udp(80), Ok(Pooled(PoolKind::Xudp, 5))),
            (plain, policy(r#"{"enabled":true,"concurrency":3,"xudpConcurrency":5}"#), tcp.clone(), Ok(Pooled(PoolKind::Mux, 3))),
            (plain, policy(r#"{"enabled":true,"xudpConcurrency":-1}"#), udp(80), Ok(Xudp)),
            (plain, policy(r#"{"enabled":true,"concurrency":-1}"#), tcp.clone(), Ok(Direct(Command::Tcp))),
            (plain, policy(r#"{"enabled":true,"concurrency":-1}"#), udp(80), Ok(Xudp)),
            (plain, policy(r#"{"enabled":true,"concurrency":-1}"#), udp(443), Err(OpenError::Settings)),
            (plain, policy(r#"{"enabled":true,"concurrency":-1,"xudpConcurrency":2}"#), udp(80), Ok(Pooled(PoolKind::Xudp, 2))),
            (vision, policy("true"), tcp.clone(), Err(OpenError::Settings)),
            (vision, policy(r#"{"enabled":true,"concurrency":-1}"#), tcp.clone(), Ok(Direct(Command::Tcp))),
            (vision, policy(r#"{"enabled":true,"xudpProxyUDP443":"allow"}"#), udp(443), Ok(Pooled(PoolKind::Mux, 8))),
            (vision, policy(r#"{"enabled":true,"xudpProxyUDP443":"skip"}"#), udp(443), Err(OpenError::Settings)),
        ];
        for (index, (flow, policy, destination, expected)) in cases.into_iter().enumerate() {
            assert_eq!(mux::route(flow, policy, &destination), expected, "route case {index}");
        }
    }

    #[test]
    fn mux_settings_follow_the_xray_config() {
        assert_eq!(mux_policy("false"), Ok(None));
        assert_eq!(mux_policy(r#"{"concurrency":4}"#), Ok(None), "enabled defaults to false");
        assert!(mux_policy(r#"{"enabled":true,"xudpProxyUDP443":"drop"}"#).is_err());
        assert!(mux_policy(r#"{"enabled":true,"concurrency":40000}"#).is_err(), "concurrency is an int16");
        assert!(mux_policy("yes").is_err());
    }
    #[test]
    fn unsupported_combinations_are_rejected() {
        let destination = Destination::new("example.com", 443, Transport::Tcp).unwrap();
        let base = |network: &str, security: &str, flow: &str| {
            let mut settings = Settings::default();
            settings.insert_text("id", "combo-test");
            settings.insert_text("encryption", "none");
            if !network.is_empty() { settings.insert_text("network", network); }
            if !security.is_empty() { settings.insert_text("security", security); }
            if !flow.is_empty() { settings.insert_text("flow", flow); }
            settings
        };
        for (network, security, flow) in [
            ("ws", "reality", "xtls-rprx-vision"),
            ("grpc", "reality", ""),
            ("mkcp", "reality", ""),
            ("httpupgrade", "reality", ""),
            ("hysteria", "reality", ""),
            ("xdrive", "reality", ""),
            ("http", "reality", ""),
            ("tcp", "tls", "xtls-rprx-vision"),
            ("tcp", "none", "xtls-rprx-vision"),
            ("tcp", "", "xtls-rprx-vision"),
            ("tcp", "reality", ""),
            ("xhttp", "reality", "xtls-rprx-vision"),
            ("xhttp", "tls", ""),
            ("xhttp", "none", ""),
            ("xhttp", "", ""),
        ] {
            let settings = base(network, security, flow);
            assert!(
                land("127.0.0.1", 1, &settings, &destination).is_err(),
                "accepted {network}/{security}/{flow}"
            );
        }
        let mut encrypted = base("tcp", "reality", "xtls-rprx-vision");
        encrypted.insert_text("encryption", "mlkem768x25519plus.native.0rtt.key");
        assert!(land("127.0.0.1", 1, &encrypted, &destination).is_err());
    }

}
