//! Raw HTTP/2 client over REALITY used to compare how two servers apply the same `h2Params`.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use kerlico_vless::{AppReader, AppWriter, RealityDuplex};

use super::cases::{Keys, ID, SHORT_ID, TLS_NAME};
use super::support::{localhost, tcp_connect, Result};

pub const LIMIT_PARAMS: &str = r#"{"MaxConcurrentStreams":7,"MaxReadFrameSize":32768,"MaxDecoderHeaderTableSize":8192,"MaxReceiveBufferPerStream":524288,"MaxReceiveBufferPerConnection":2097152}"#;
pub const LIMIT_FRAME: usize = 32768;
pub const PING_PARAMS: &str = r#"{"sendpingtimeout":700000000,"PINGTIMEOUT":700000000}"#;

const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const ACK: u8 = 1;
const DATA: u8 = 0;
const HEADERS: u8 = 1;
pub const WRITE_PROBE_BYTES: usize = 8 * 1024 * 1024;

pub struct Wire {
    duplex: RealityDuplex<AppReader<TcpStream>, AppWriter<TcpStream>>,
}

impl Wire {
    pub fn connect(port: u16, keys: &Keys) -> Result<Self> {
        Self::connect_tcp(tcp_connect(port)?, keys)
    }

    pub fn connect_tcp(tcp: TcpStream, keys: &Keys) -> Result<Self> {
        let public = kerlico_vless::decode_reality_key(&keys.reality_public).ok_or("reality public key")?;
        let short_id = kerlico_vless::decode_short_id(SHORT_ID).ok_or("reality short id")?;
        let offer = kerlico_vless::reality_offer_fingerprint(&public, &short_id, TLS_NAME, &["h2".to_owned()], "chrome")?;
        let mut reader = tcp.try_clone()?;
        let mut writer = tcp;
        writer.write_all(&offer.record)?;
        writer.flush()?;
        let verifier = kerlico_vless::RealityDecoyVerifier::from_pem_roots(&keys.cert_pem)?;
        let flight = match kerlico_vless::read_server_flight_or_decoy(&mut reader, &offer, &public, None, &verifier, TLS_NAME)? {
            kerlico_vless::RealityClientResult::Verified(flight) => flight,
            kerlico_vless::RealityClientResult::Decoy(_) => return Err("REALITY authentication failed".into()),
        };
        if flight.alpn.as_deref().is_some_and(|protocol| protocol != b"h2") {
            return Err("REALITY did not select h2".into());
        }
        writer.write_all(&flight.finished)?;
        writer.flush()?;
        Ok(Self {
            duplex: RealityDuplex::new(
                kerlico_vless::reality_reader(reader, flight.read),
                kerlico_vless::reality_writer(writer, flight.write),
            ),
        })
    }

    fn wait(&mut self, timeout: Duration) {
        self.duplex.set_timeout(timeout);
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.duplex.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.duplex.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.duplex.flush()
    }
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

fn read_frame(wire: &mut Wire) -> io::Result<Frame> {
    let mut head = [0; 9];
    wire.read_exact(&mut head)?;
    let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let mut payload = vec![0; len];
    wire.read_exact(&mut payload)?;
    Ok(Frame {
        kind: head[3],
        flags: head[4],
        stream: u32::from_be_bytes(head[5..9].try_into().unwrap()) & 0x7fff_ffff,
        payload,
    })
}

fn write_frame(wire: &mut Wire, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(9 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    wire.write_all(&frame)?;
    wire.flush()
}

fn timed_out(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
    )
}

/// Keep H2 flow control open while stopping the TCP reads long enough to fill
/// the server's socket. The zero-timeout control must deliver every byte.
pub fn write_timeout(port: u16, origin: u16, enabled: bool, keys: &Keys) -> Result<()> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_recv_buffer_size(64 * 1024)?;
    socket.connect_timeout(&localhost(port).into(), Duration::from_secs(3))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let tcp: TcpStream = socket.into();
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut wire = Wire::connect_tcp(tcp, keys)?;
    wire.wait(Duration::from_secs(5));
    wire.write_all(kerlico_vless::HTTP2_PREFACE)?;
    let window = 16u32 * 1024 * 1024;
    write_frame(&mut wire, SETTINGS, 0, 0, &[&[0, 4][..], &window.to_be_bytes()].concat())?;
    write_frame(&mut wire, WINDOW_UPDATE, 0, 0, &(window - 65_535).to_be_bytes())?;
    let referer = format!("http://{TLS_NAME}/matrix/?x_padding={}", "0".repeat(100));
    let fields: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"), (b":scheme", b"http"), (b":authority", TLS_NAME.as_bytes()),
        (b":path", b"/matrix/"), (b"content-type", b"application/grpc"), (b"referer", referer.as_bytes()),
    ];
    write_frame(&mut wire, HEADERS, 4, 1, &hpack::Encoder::new().encode(fields))?;
    let mut request = kerlico_vless::encode_request(&kerlico_vless::Request {
        id: kerlico_vless::parse_id(ID).map_err(|_| "invalid test account")?,
        flow: String::new(), seed: Vec::new(), command: kerlico_vless::Command::Tcp,
        port: origin, address: kerlico_vless::Addr::V4(std::net::Ipv4Addr::LOCALHOST),
    }).map_err(|_| "invalid test VLESS request")?;
    request.push(0x31);
    write_frame(&mut wire, DATA, 0, 1, &request)?;

    let mut data = Vec::new();
    while data.len() < 3 {
        let frame = read_frame(&mut wire)?;
        if frame.kind == SETTINGS && frame.flags & ACK == 0 { write_frame(&mut wire, SETTINGS, ACK, 0, &[])?; }
        if frame.kind == DATA && frame.stream == 1 { data.extend(frame.payload); }
        if frame.kind == GOAWAY { return Err("GOAWAY before test data".into()); }
    }
    if data[..2] != [0, 0] || !data[2..].iter().all(|&b| b == 0x42) {
        return Err("unexpected VLESS response before the stalled write".into());
    }
    let mut received = data.len() - 2;
    std::thread::sleep(Duration::from_millis(900));
    loop {
        match read_frame(&mut wire) {
            Ok(frame) if frame.kind == DATA && frame.stream == 1 => {
                if !frame.payload.iter().all(|&b| b == 0x42) { return Err("corrupt stalled-write payload".into()); }
                received += frame.payload.len();
                if received == WRITE_PROBE_BYTES {
                    return if enabled { Err("server drained all data after its write deadline".into()) } else { Ok(()) };
                }
            }
            Ok(frame) if frame.kind == GOAWAY && enabled => return Ok(()),
            Err(error) if closed(&error) && enabled => return Ok(()),
            Err(error) => return Err(format!("connection ended after {received} data bytes: {error}").into()),
            _ => {}
        }
    }
}

/// What a server announces before it has seen any request.
#[derive(Debug, Default)]
pub struct Hello {
    pub settings: BTreeMap<u16, u32>,
    pub settings_order: Vec<u16>,
    pub window: Option<u32>,
}

pub fn handshake(wire: &mut Wire) -> Result<Hello> {
    wire.write_all(kerlico_vless::HTTP2_PREFACE)?;
    write_frame(wire, SETTINGS, 0, 0, &[])?;
    wire.wait(Duration::from_secs(3));
    let mut hello = Hello::default();
    loop {
        let frame = match read_frame(wire) {
            Ok(frame) => frame,
            Err(error) if timed_out(&error) && !hello.settings.is_empty() => return Ok(hello),
            Err(error) => return Err(format!("server preface: {error}").into()),
        };
        match frame.kind {
            SETTINGS if frame.flags & ACK == 0 => {
                for pair in frame.payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([pair[0], pair[1]]);
                    hello.settings_order.push(id);
                    hello.settings.insert(
                        id,
                        u32::from_be_bytes(pair[2..6].try_into().unwrap()),
                    );
                }
                write_frame(wire, SETTINGS, ACK, 0, &[])?;
                wire.wait(Duration::from_millis(400));
            }
            WINDOW_UPDATE if frame.stream == 0 && hello.window.is_none() => {
                hello.window = Some(u32::from_be_bytes(frame.payload[..4].try_into().unwrap()));
            }
            _ => {}
        }
    }
}

pub fn expect_limits(hello: &Hello) -> std::result::Result<(), String> {
    let expected = [(1, 8192), (3, 7), (4, 524_288), (5, 32_768), (6, 8512), (9, 1)];
    for (id, value) in expected {
        if hello.settings.get(&id) != Some(&value) {
            return Err(format!("SETTINGS {id} is {:?}, expected {value}", hello.settings.get(&id)));
        }
    }
    if hello.window != Some(2_097_152 - 65_535) {
        return Err(format!("connection WINDOW_UPDATE is {:?}, expected {}", hello.window, 2_097_152 - 65_535));
    }
    Ok(())
}

/// A frame of exactly the advertised size is ignored as an unknown type. One byte more ends the connection.
pub fn frame_limit(port: u16, keys: &Keys, limit: usize) -> Result<()> {
    let mut wire = Wire::connect(port, keys)?;
    handshake(&mut wire)?;
    write_frame(&mut wire, 0xfa, 0, 0, &vec![0; limit])?;
    write_frame(&mut wire, PING, 0, 0, b"12345678")?;
    wire.wait(Duration::from_secs(2));
    loop {
        match read_frame(&mut wire) {
            Ok(frame) if frame.kind == PING && frame.flags & ACK != 0 => break,
            Ok(frame) if frame.kind == GOAWAY => return Err("frame of the advertised size ended the connection".into()),
            Ok(_) => {}
            Err(error) => return Err(format!("frame of the advertised size: {error}").into()),
        }
    }

    let mut wire = Wire::connect(port, keys)?;
    handshake(&mut wire)?;
    let _ = write_frame(&mut wire, 0xfa, 0, 0, &vec![0; limit + 1]);
    wire.wait(Duration::from_secs(3));
    loop {
        match read_frame(&mut wire) {
            Ok(frame) if frame.kind == GOAWAY => return Ok(()),
            Ok(_) => {}
            Err(error) if closed(&error) => return Ok(()),
            Err(error) => return Err(format!("oversized frame left the connection open: {error}").into()),
        }
    }
}

fn next_ping(wire: &mut Wire, within: Duration) -> Result<Vec<u8>> {
    wire.wait(within);
    let start = Instant::now();
    loop {
        match read_frame(wire) {
            Ok(frame) if frame.kind == PING && frame.flags & ACK == 0 => return Ok(frame.payload),
            Ok(_) => {}
            Err(error) => return Err(format!("no PING after {:?}: {error}", start.elapsed()).into()),
        }
    }
}

/// An idle connection gets pinged. An unanswered ping closes it and an answered one keeps it alive.
pub fn pings(port: u16, keys: &Keys) -> Result<()> {
    let mut wire = Wire::connect(port, keys)?;
    handshake(&mut wire)?;
    next_ping(&mut wire, Duration::from_secs(3))?;
    wire.wait(Duration::from_secs(3));
    loop {
        match read_frame(&mut wire) {
            Ok(_) => {}
            Err(error) if closed(&error) => break,
            Err(error) => return Err(format!("unanswered ping left the connection open: {error}").into()),
        }
    }

    let mut wire = Wire::connect(port, keys)?;
    handshake(&mut wire)?;
    for round in 0..2 {
        let data = next_ping(&mut wire, Duration::from_secs(3)).map_err(|error| format!("ping {round}: {error}"))?;
        write_frame(&mut wire, PING, ACK, 0, &data)?;
    }
    Ok(())
}
