//! Adapters from application-owned services to VLESS transport callbacks.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kerlico_shared::runtime::{self as host, Network, NetworkDial, NetworkRoute, RuntimeContext};
use kerlico_shared::{OutboundChoice, Transport};

use crate::socket::{self, DialPlan, SocketKind, SocketOptions, SocketRole, TransportResolver};

#[derive(Clone, Debug)]
pub struct Resolver(pub Arc<dyn Network>);

impl TransportResolver for Resolver {
    fn lookup_ip(
        &self,
        name: &str,
        port: u16,
        family: Option<socket::AddressFamily>,
        source: socket::ResolutionSource,
    ) -> io::Result<Vec<SocketAddr>> {
        self.0.lookup_ip(
            name,
            port,
            family.map(|family| match family {
                socket::AddressFamily::V4 => host::AddressFamily::V4,
                socket::AddressFamily::V6 => host::AddressFamily::V6,
            }),
            match source {
                socket::ResolutionSource::Configured => host::ResolutionSource::Configured,
                socket::ResolutionSource::System => host::ResolutionSource::System,
            },
        )
    }
    fn lookup_srv(&self, name: &str) -> io::Result<Vec<socket::SrvRecord>> {
        self.0.lookup_srv(name).map(|records| {
            records
                .into_iter()
                .map(|record| socket::SrvRecord {
                    target: record.target,
                    port: record.port,
                    priority: record.priority,
                    weight: record.weight,
                })
                .collect()
        })
    }
    fn lookup_txt(&self, name: &str) -> io::Result<Vec<String>> {
        self.0.lookup_txt(name)
    }
}

#[derive(Debug)]
pub struct CarrierSocketFactory(pub SocketOptions);
impl host::SocketFactory for CarrierSocketFactory {
    fn open(&self, peer: SocketAddr, transport: Transport) -> io::Result<socket2::Socket> {
        self.0.open(
            if transport == Transport::Tcp {
                SocketKind::Tcp
            } else {
                SocketKind::Udp
            },
            SocketRole::Dialer,
            peer,
        )
    }
    fn requires_native_socket(&self) -> bool {
        self.0.requires_native_socket()
    }
}

#[derive(Clone, Debug)]
pub struct CarrierNetwork {
    pub network: Arc<dyn Network>,
    pub options: SocketOptions,
}

impl CarrierNetwork {
    pub fn new(network: Arc<dyn Network>, options: SocketOptions) -> Self { Self { network, options } }

    pub fn request(&self, host: &str, port: u16, transport: Transport) -> io::Result<NetworkDial> {
        plan_dial(self.network.clone(), &self.options, host, port, transport, NetworkRoute::Direct)
    }

    pub fn connect(&self, host: &str, port: u16, transport: Transport) -> io::Result<host::NetworkConnection> {
        self.network.connect(&self.request(host, port, transport)?)
    }

    pub fn tcp(&self, host: &str, port: u16) -> io::Result<host::NetworkConnection> { self.connect(host, port, Transport::Tcp) }

    pub fn resolve(&self, host: &str, port: u16, family: Option<socket::AddressFamily>) -> io::Result<Vec<SocketAddr>> {
        let plan = self.options.plan(host, port, SocketKind::Tcp, family, &Resolver(self.network.clone()))?;
        match plan {
            DialPlan::Direct(plan) => Ok(plan.addresses().to_vec()),
            DialPlan::Proxy(plan) => Resolver(self.network.clone()).lookup_ip(&plan.host, plan.port, family, socket::ResolutionSource::Configured),
        }
    }

}

fn plan_dial(network: Arc<dyn Network>, options: &SocketOptions, host: &str, port: u16, transport: Transport, default_route: NetworkRoute) -> io::Result<NetworkDial> {
        let kind = if transport == Transport::Tcp {
            SocketKind::Tcp
        } else {
            SocketKind::Udp
        };
        let plan = options.plan(host, port, kind, None, &Resolver(network.clone()))?;
        let mut race = None;
        let (host, port, addresses, route) = match plan {
            DialPlan::Direct(plan) => {
                race = plan
                    .connect_race()
                    .map(|(delay, max_concurrent)| host::ConnectRace {
                        delay,
                        max_concurrent,
                    });
                (
                    host.to_owned(),
                    port,
                    plan.addresses().to_vec(),
                    default_route,
                )
            }
            DialPlan::Proxy(plan) => {
                let choice = OutboundChoice::parse(&plan.selector).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "sockopt.dialerProxy must name an existing exit or default",
                    )
                })?;
                let addresses = if choice == OutboundChoice::Manual(kerlico_shared::Exit::Landing) { Vec::new() } else {
                    let family = match choice {
                        OutboundChoice::Manual(kerlico_shared::Exit::NativeV4 | kerlico_shared::Exit::WarpV4) => Some(host::AddressFamily::V4),
                        OutboundChoice::Manual(kerlico_shared::Exit::NativeV6 | kerlico_shared::Exit::WarpV6) => Some(host::AddressFamily::V6),
                        _ => None,
                    };
                    network.lookup_ip(&plan.host, plan.port, family, host::ResolutionSource::Configured)?
                };
                (
                    plan.host,
                    plan.port,
                    addresses,
                    NetworkRoute::Selected(choice),
                )
            }
        };
        Ok(NetworkDial {
            host,
            port,
            transport,
            addresses,
            route,
            socket_factory: Some(Arc::new(CarrierSocketFactory(options.clone()))),
            timeout: Duration::from_secs(10),
            race,
        })
}

pub fn parse_finalmask(json: &str, context: Option<&Arc<RuntimeContext>>) -> io::Result<crate::finalmask::FinalMask> {
    crate::finalmask::FinalMask::parse_with_cache(
        json,
        |file, category| {
            let context = context.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "finalmask GeoIP requires an application catalog",
                )
            })?;
            let set = context.geoip.load(file, category)?;
            Ok(crate::finalmask::GeoIpMatcher::new(
                set.has_ipv4,
                set.has_ipv6,
                move |ip| set.contains(ip),
            ))
        },
    )
}
