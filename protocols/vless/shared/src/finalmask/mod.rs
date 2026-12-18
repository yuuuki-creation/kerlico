//! Xray final masks between the carrier socket and the transport protocol.

mod custom;
mod xmc;
mod filter;
mod fragment;
mod sudoku;
mod wire_writer;

use std::io::{self, Read, Write};
use std::net::SocketAddr;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer};
use serde_json::Value;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Client,
    Server,
}

pub type TcpPair = (Box<dyn Read + Send>, Box<dyn Write + Send>);

/// The listener and dialer supply unconnected sockets. Carriers may use an
/// address other than the transport peer for their underlying datagrams.

pub use filter::GeoIpMatcher;

#[derive(Clone, Default)]
pub struct FinalMask {
    tcp: Vec<TcpMask>,
}

#[derive(Clone)]
enum TcpMask {
    Xmc(xmc::Xmc),
    Custom(custom::TcpHeader),
    Filter(filter::Filter),
    Fragment(fragment::Fragment),
    Sudoku(sudoku::Sudoku),
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct RawFinalMask {
    tcp: Vec<RawMask>,
    udp: Vec<RawMask>,
    quic_params: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMask {
    #[serde(rename = "type")]
    name: String,
    #[serde(default)]
    settings: Value,
}

impl FinalMask {
    pub fn parse(json: &str) -> io::Result<Self> {
        Self::parse_with_geoip(json, |_, _| Err(invalid("finalmask filter requires a GeoIP catalog")))
    }

    pub fn parse_with_geoip(
        json: &str,
        geoip: impl Fn(&str, &str) -> io::Result<GeoIpMatcher>,
    ) -> io::Result<Self> {
        Self::parse_with_context(json, geoip)
    }

    pub fn parse_with_context(
        json: &str,
        geoip: impl Fn(&str, &str) -> io::Result<GeoIpMatcher>,
    ) -> io::Result<Self> {
        Self::parse_with_cache(json, geoip)
    }

    pub(crate) fn parse_with_cache(
        json: &str,
        geoip: impl Fn(&str, &str) -> io::Result<GeoIpMatcher>,
    ) -> io::Result<Self> {
        let config: RawFinalMask = if json.trim().is_empty() {
            RawFinalMask::default()
        } else {
            serde_json::from_str(json).map_err(invalid)?
        };
        if !config.udp.is_empty() || config.quic_params.is_some() {
            return Err(invalid("UDP finalmask is not supported"));
        }
        let tcp = config.tcp.into_iter().map(|mask| {
            Ok(match mask.name.as_str() {
                "header-custom" => TcpMask::Custom(custom::TcpHeader::parse(mask.settings)?),
                "filter" => TcpMask::Filter(filter::Filter::parse(mask.settings, &geoip)?),
                "fragment" => TcpMask::Fragment(fragment::Fragment::parse(mask.settings)?),
                "xmc" => TcpMask::Xmc(xmc::Xmc::parse(mask.settings)?),
                "sudoku" => TcpMask::Sudoku(sudoku::Sudoku::parse(mask.settings)?),
                other => return Err(invalid(format!("unsupported TCP finalmask {other:?}"))),
            })
        }).collect::<io::Result<_>>()?;
        Ok(Self { tcp })
    }


    pub fn has_tcp(&self) -> bool {
        !self.tcp.is_empty()
    }

    pub fn validate(&self, _side: Side) -> io::Result<()> {
        Ok(())
    }

    pub fn wrap_tcp(
        &self,
        mut halves: TcpPair,
        local: SocketAddr,
        peer: SocketAddr,
        side: Side,
    ) -> io::Result<TcpPair> {
        for mask in self.tcp.iter().rev() {
            match mask {
                TcpMask::Xmc(config) => halves = config.wrap(halves, peer, side)?,
                TcpMask::Custom(config) => config.exchange(&mut halves, local, peer, side)?,
                TcpMask::Filter(filter) if side == Side::Server && filter.rejects(peer.ip()) => {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "TCP source rejected by finalmask filter"));
                }
                TcpMask::Filter(_) => {}
                TcpMask::Fragment(config) => halves.1 = Box::new(config.writer(halves.1)),
                TcpMask::Sudoku(config) => halves = config.tcp(halves, side),
            }
        }
        Ok(halves)
    }


}

fn settings<T: for<'de> Deserialize<'de>>(value: Value) -> io::Result<T> {
    let value = if value.is_null() { Value::Object(Default::default()) } else { value };
    serde_json::from_value(value).map_err(invalid)
}

fn invalid(err: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
}

fn decode_bytes(value: Value, kind: &str) -> io::Result<Vec<u8>> {
    let string = || value.as_str().ok_or_else(|| invalid("expected a packet string"));
    let base64 = |text: &str| {
        let text: Vec<_> = text.bytes().filter(|byte| !matches!(byte, b'\r' | b'\n')).collect();
        STANDARD.decode(text).map_err(invalid)
    };
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => match value {
            Value::Null => Ok(Vec::new()),
            Value::String(text) => base64(&text),
            other => serde_json::from_value(other).map_err(invalid),
        },
        "str" => Ok(string()?.as_bytes().to_vec()),
        "base64" => base64(string()?),
        "hex" => {
            let bytes = string()?.as_bytes();
            if !bytes.len().is_multiple_of(2) {
                return Err(invalid("odd hexadecimal packet length"));
            }
            bytes.as_chunks::<2>().0.iter().map(|pair| {
                let digit = |b: u8| char::from(b).to_digit(16).map(|n| n as u8).ok_or_else(|| invalid("invalid hexadecimal packet"));
                Ok(digit(pair[0])? << 4 | digit(pair[1])?)
            }).collect()
        }
        _ => Err(invalid(format!("invalid packet type {kind:?}"))),
    }
}

fn malformed(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}




#[derive(Clone, Copy, Default)]
struct Range {
    min: u32,
    max: u32,
}

impl Range {
    fn fixed(value: u32) -> Self {
        Self { min: value, max: value }
    }

    fn parse(value: &str) -> io::Result<Self> {
        let parse = |part: &str| part.parse::<u32>().map_err(invalid);
        if value.is_empty() {
            return Ok(Self::default());
        }
        if let Some((left, right)) = value.split_once('-') {
            let left = parse(left)?;
            let right = parse(right)?;
            return Ok(Self { min: left.min(right), max: left.max(right) });
        }
        parse(value).map(Self::fixed)
    }

    /// Xray uses a half-open interval, except when both endpoints are equal.
    fn pick(self) -> u32 {
        self.min + random_below(self.max - self.min)
    }

    fn pick_inclusive(self) -> u32 {
        let delta = self.max - self.min;
        if delta == u32::MAX {
            return OsRng.next_u32();
        }
        self.min + random_below(delta + 1)
    }
}


fn retryable(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted)
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Number(u32),
            String(String),
        }
        match Input::deserialize(deserializer)? {
            Input::Number(n) => Ok(Self::fixed(n)),
            Input::String(s) => Self::parse(&s).map_err(serde::de::Error::custom),
        }
    }
}

fn random_below(span: u32) -> u32 {
    if span <= 1 {
        return 0;
    }
    let threshold = span.wrapping_neg() % span;
    loop {
        let value = OsRng.next_u32();
        if value >= threshold {
            return value % span;
        }
    }
}
