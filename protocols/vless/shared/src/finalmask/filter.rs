use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use super::{invalid, settings};

#[derive(Clone)]
pub struct GeoIpMatcher {
    has_ipv4: bool,
    has_ipv6: bool,
    matches: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
}

impl GeoIpMatcher {
    pub fn new(
        has_ipv4: bool,
        has_ipv6: bool,
        matches: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            has_ipv4,
            has_ipv6,
            matches: Arc::new(matches),
        }
    }

    fn same_family(&self, ip: IpAddr) -> bool {
        if ip.is_ipv4() {
            self.has_ipv4
        } else {
            self.has_ipv6
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        (self.matches)(ip)
    }
}

#[derive(Clone, Copy)]
pub(super) enum IpNetwork {
    V4(u32, u32),
    V6(u128, u128),
}

impl IpNetwork {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        let (addr, prefix) = text.split_once('/').unwrap_or((text, ""));
        let addr = addr.trim();
        let addr = addr
            .strip_prefix('[')
            .and_then(|addr| addr.strip_suffix(']'))
            .unwrap_or(addr);
        let addr = addr.parse::<IpAddr>().map_err(invalid)?.to_canonical();
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let bits: u32 = if prefix.is_empty() {
            width
        } else {
            prefix.parse().map_err(invalid)?
        };
        if bits > width {
            return Err(invalid(format!("invalid prefix {text:?}")));
        }
        Ok(match addr {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                Self::V4(u32::from(ip) & mask, mask)
            }
            IpAddr::V6(ip) => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                Self::V6(u128::from(ip) & mask, mask)
            }
        })
    }

    fn matches(self, addr: IpAddr) -> bool {
        match (self, addr) {
            (Self::V4(net, mask), IpAddr::V4(ip)) => u32::from(ip) & mask == net,
            (Self::V6(net, mask), IpAddr::V6(ip)) => u128::from(ip) & mask == net,
            _ => false,
        }
    }

    fn same_family(self, addr: IpAddr) -> bool {
        matches!(self, Self::V4(..)) == addr.is_ipv4()
    }

}

#[derive(Clone, Default)]
struct Rules {
    cidrs: Vec<IpNetwork>,
    inverse_cidrs: Vec<IpNetwork>,
    geoip: Vec<GeoIpMatcher>,
    inverse_geoip: Vec<GeoIpMatcher>,
}

impl Rules {
    fn parse(
        entries: Vec<String>,
        geoip: &impl Fn(&str, &str) -> io::Result<GeoIpMatcher>,
    ) -> io::Result<Self> {
        let mut rules = Self::default();
        for entry in entries {
            let (entry, invert) = reverse(&entry);
            let category = if let Some(category) = entry.strip_prefix("geoip:") {
                Some(("geoip.dat", category))
            } else if let Some(ext) = entry
                .strip_prefix("ext:")
                .or_else(|| entry.strip_prefix("ext-ip:"))
            {
                Some(
                    ext.split_once(':')
                        .ok_or_else(|| invalid("GeoIP filter expects a file and category"))?,
                )
            } else {
                None
            };
            if let Some((file, category)) = category {
                let (category, category_inverted) = reverse(category);
                if file.is_empty() || category.is_empty() {
                    return Err(invalid("GeoIP filter expects a file and category"));
                }
                let matcher = geoip(file, &category.to_ascii_uppercase())?;
                if invert ^ category_inverted {
                    rules.inverse_geoip.push(matcher);
                } else {
                    rules.geoip.push(matcher);
                }
            } else {
                let net = IpNetwork::parse(entry)?;
                if invert {
                    rules.inverse_cidrs.push(net);
                } else {
                    rules.cidrs.push(net);
                }
            }
        }
        Ok(rules)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|net| net.matches(ip))
            || self.geoip.iter().any(|matcher| matcher.matches(ip))
            || (self.inverse_cidrs.iter().any(|net| net.same_family(ip))
                && !self.inverse_cidrs.iter().any(|net| net.matches(ip)))
            || (self
                .inverse_geoip
                .iter()
                .any(|matcher| matcher.same_family(ip))
                && !self.inverse_geoip.iter().any(|matcher| matcher.matches(ip)))
    }
}

fn reverse(text: &str) -> (&str, bool) {
    let value = text.trim_start_matches('!');
    (value, !(text.len() - value.len()).is_multiple_of(2))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(rename = "blockedSourceIPs")]
    blocked: Vec<String>,
    #[serde(rename = "allowedSourceIPs")]
    allowed: Vec<String>,
}

#[derive(Clone)]
pub(super) struct Filter {
    blocked: Rules,
    allowed: Option<Rules>,
}

impl Filter {
    pub(super) fn parse(
        value: Value,
        geoip: &impl Fn(&str, &str) -> io::Result<GeoIpMatcher>,
    ) -> io::Result<Self> {
        let config: Config = settings(value)?;
        let blocked = Rules::parse(config.blocked, geoip)?;
        let allowed = if config.allowed.is_empty() {
            None
        } else {
            Some(Rules::parse(config.allowed, geoip)?)
        };
        Ok(Self { blocked, allowed })
    }

    pub(super) fn rejects(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.blocked.matches(ip)
            || self
                .allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.matches(ip))
    }

}
