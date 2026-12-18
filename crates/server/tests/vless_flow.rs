#![cfg(all(feature = "vless", feature = "landing-vless"))]

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use kerlico_shared::{Accept, Destination, InboundStream, ListenAddr, NodeTag, OpenError, PlaneFault, Settings, Transport, UserEmail};

const SHORT_ID: &str = "0102030405060708";

fn settings(network: &str, mode: &str) -> (Settings, Settings) {
    let mut server = Settings::default();
    let mut client = Settings::default();
    for cfg in [&mut server, &mut client] {
        cfg.insert_text("network", network);
        cfg.insert_text("security", "reality");
        cfg.insert_text("path", "/vless");
        cfg.insert_text("mode", mode);
        cfg.insert_text("shortId", SHORT_ID);
    }
    server.insert_text("decryption", "none");
    server.insert_text("serverNames", "localhost");
    client.insert_text("encryption", "none");
    client.insert_text("id", "test-user");
    client.insert_text("serverName", "localhost");
    let (secret, public) = kerlico_vless::reality_pair();
    server.insert_text("privateKey", kerlico_vless::encode_reality_key(&secret));
    client.insert_text("publicKey", kerlico_vless::encode_reality_key(&public));
    if matches!(network, "tcp" | "raw") {
        server.insert_text("flow", "xtls-rprx-vision");
        client.insert_text("flow", "xtls-rprx-vision");
    }
    (server, client)
}

fn inbound(settings: &Settings) -> (Box<dyn Accept>, u16) {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut inbound = vless::listen(&NodeTag::parse("vless-test").unwrap(), &ListenAddr::v4(Ipv4Addr::LOCALHOST, port).unwrap(), settings).unwrap();
    let mut account = Settings::default();
    account.insert_text("id", "test-user");
    inbound.add_user(&UserEmail::parse("test-user").unwrap(), &account).unwrap();
    (inbound, port)
}

fn listen_error(settings: &Settings) -> OpenError {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    match vless::listen(&NodeTag::parse("vless-test").unwrap(), &ListenAddr::v4(Ipv4Addr::LOCALHOST, port).unwrap(), settings) {
        Ok(_) => panic!("invalid VLESS listener settings were accepted"),
        Err(error) => error,
    }
}

fn wait_handoff(inbound: &mut dyn Accept) -> kerlico_shared::Handoff {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match inbound.accept() {
            Ok(flow) => return flow,
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("no VLESS handoff: {:?}", error.err()),
        }
    }
}

fn send(stream: &dyn InboundStream, mut bytes: &[u8], udp: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !bytes.is_empty() {
        match stream.write_to_user(bytes) {
            Ok(n) if n > 0 => {
                if udp { assert_eq!(n, bytes.len(), "partial datagram write"); }
                bytes = &bytes[n..];
            }
            Err(PlaneFault::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(1)),
            other => panic!("VLESS write: {other:?}"),
        }
    }
}

fn receive(stream: &dyn InboundStream, expected: &[u8], udp: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut received = Vec::new();
    let mut buf = vec![0; 1024 * 1024];
    while received.len() < expected.len() {
        match stream.read_from_user(&mut buf) {
            Ok(n) if n > 0 => {
                if udp { assert_eq!(n, expected.len(), "datagram boundary changed"); }
                received.extend_from_slice(&buf[..n]);
            }
            Err(PlaneFault::Again) if Instant::now() < deadline => {}
            other => panic!("VLESS read after {} bytes: {other:?}", received.len()),
        }
    }
    assert_eq!(received, expected);
}

fn exchange(server: Settings, client: Settings, udp: bool) {
    exchange_host(server, client, udp, "127.0.0.1")
}

fn exchange_host(server: Settings, client: Settings, udp: bool, host: &str) {
    let (mut inbound, port) = inbound(&server);
    let transport = if udp { Transport::Udp } else { Transport::Tcp };
    let payloads: Vec<Vec<u8>> = if udp {
        [1, 511, 7526].into_iter().map(|len| (0..len).map(|i| (i % 251) as u8).collect()).collect()
    } else {
        [19, 196613].into_iter().map(|len| (0..len).map(|i| (i % 251) as u8).collect()).collect()
    };
    let sent = payloads.clone();
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let flow = wait_handoff(&mut *inbound);
        assert_eq!(flow.destination().transport(), transport);
        let stream = flow.stream();
        for payload in sent {
            receive(stream.as_ref(), &payload, udp);
            send(stream.as_ref(), &payload, udp);
        }
        done_tx.send(()).unwrap();
    });
    let destination = Destination::new("example.test", 80, transport).unwrap();
    let stream = landing_vless::land(host, port, &client, &destination).unwrap();
    for payload in payloads {
        send(stream.as_ref(), &payload, udp);
        receive(stream.as_ref(), &payload, udp);
    }
    done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn every_native_carrier_uses_the_owned_resolver_and_socket_settings() {
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    use kerlico_shared::runtime::*;

    struct OwnedNetwork { outbound: kerlico_outbound::Outbound, lookups: AtomicUsize, dials: AtomicUsize }
    impl std::fmt::Debug for OwnedNetwork {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("fixture network") }
    }
    impl Network for OwnedNetwork {
        fn lookup_ip(&self, host: &str, port: u16, _: Option<AddressFamily>, source: ResolutionSource) -> std::io::Result<Vec<std::net::SocketAddr>> {
            assert_eq!(host, "carrier.fixture.invalid");
            assert_eq!(source, ResolutionSource::Configured);
            self.lookups.fetch_add(1, Ordering::Relaxed);
            Ok(vec![(Ipv4Addr::LOCALHOST, port).into()])
        }
        fn connect(&self, request: &NetworkDial) -> std::io::Result<NetworkConnection> {
            assert_eq!(request.route, NetworkRoute::Direct);
            let conn = self.outbound.connect_transport(request, kerlico_outbound::Native { v4: true, v6: false })?;
            let NetworkConnection::Tcp(socket) = &conn else { panic!("TCP carrier"); };
            assert_eq!(socket.ttl()?, 43);
            self.dials.fetch_add(1, Ordering::Relaxed);
            Ok(conn)
        }
        fn open_datagram(&self, request: &NetworkDial) -> std::io::Result<NetworkConnection> {
            assert_eq!(request.route, NetworkRoute::Direct);
            let conn = self.outbound.open_datagram_transport(request, kerlico_outbound::Native { v4: true, v6: false })?;
            let NetworkConnection::Udp(socket) = &conn else { panic!("UDP carrier"); };
            assert_eq!(socket.ttl()?, 43);
            self.dials.fetch_add(1, Ordering::Relaxed);
            Ok(conn)
        }
    }
    #[derive(Debug)]
    struct Catalog;
    impl GeoIpCatalog for Catalog {
        fn load(&self, _: &str, _: &str) -> std::io::Result<GeoIpSet> { Ok(GeoIpSet::new(true, false, |ip| ip.is_loopback())) }
    }
    let network = Arc::new(OwnedNetwork { outbound: kerlico_outbound::Outbound::new(), lookups: AtomicUsize::new(0), dials: AtomicUsize::new(0) });
    let context = Arc::new(RuntimeContext { network: network.clone(), geoip: Arc::new(Catalog), dispatch: None });
    for (carrier, mode) in [("raw", "auto"), ("xhttp", "stream-one")] {
        eprintln!("runtime carrier {carrier} {mode}");
        let (server, mut client) = settings(carrier, mode);
        client.insert_text("sockopt", r#"{"domainStrategy":"ForceIPv4","customSockopt":[{"system":"linux","network":"","level":"0","opt":"2","value":"43","type":"int"}]}"#);
        client.set_runtime(context.clone());
        let before = network.dials.load(Ordering::Relaxed);
        exchange_host(server, client, false, "carrier.fixture.invalid");
        assert!(network.dials.load(Ordering::Relaxed) > before);
    }
    assert!(network.lookups.load(Ordering::Relaxed) >= 2);
}

/// Each side sends a datagram at its size limit, one a byte over it, then a short one. The
/// short one is the next datagram the other side reads. The server also writes an empty one.
fn datagram_limits(server: Settings, client: Settings, port: u16, client_limit: usize, server_limit: usize) {
    let (mut inbound, peer) = inbound(&server);
    let datagram = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
    let destination = Destination::new("example.test", port, Transport::Udp).unwrap();
    let client = landing_vless::land("127.0.0.1", peer, &client, &destination).unwrap();
    send(client.as_ref(), &datagram(client_limit), true);
    let flow = wait_handoff(&mut *inbound);
    let server = flow.stream();
    receive(server.as_ref(), &datagram(client_limit), true);
    assert_eq!(client.forward_datagram(&datagram(client_limit + 1), None), Err(PlaneFault::Again));
    send(client.as_ref(), &datagram(client_limit + 1), true);
    send(client.as_ref(), b"after", true);
    receive(server.as_ref(), b"after", true);
    send(server.as_ref(), &datagram(server_limit), true);
    receive(client.as_ref(), &datagram(server_limit), true);
    assert_eq!(server.forward_datagram(&datagram(server_limit + 1), None), Err(PlaneFault::Again));
    send(server.as_ref(), &datagram(server_limit + 1), true);
    assert_eq!(server.write_to_user(&[]), Ok(0), "an empty datagram keeps the flow open");
    send(server.as_ref(), b"after", true);
    receive(client.as_ref(), b"after", true);
}

#[test]
fn xudp_drops_datagrams_xray_would_skip() {
    let (server, client) = settings("raw", "auto");
    datagram_limits(server, client, 80, 8192 - 666, 8192);
}

#[test]
fn mux_udp_drops_datagrams_xray_would_skip() {
    let (server, mut client) = settings("raw", "auto");
    client.insert_text("mux", "true");
    datagram_limits(server, client, 80, 8192, 8192);
}

#[test]
fn plain_udp_drops_datagrams_xray_would_skip() {
    let (server, client) = settings("xhttp", "stream-one");
    datagram_limits(server, client, 53, 8192 - 2, 8192 - 2);
}

#[test]
fn reverse_udp_drops_datagrams_xray_would_skip() {
    let (server, client) = settings("raw", "auto");
    let (mut inbound, port) = inbound(&server);
    let tag = format!("sizes-{port}");
    let mut account = Settings::default();
    account.insert_text("id", "test-user");
    account.insert_text("reverse", &tag);
    inbound.add_user(&UserEmail::parse("test-user").unwrap(), &account).unwrap();
    let bridge = landing_vless::reverse_bridge("127.0.0.1", port, &client).unwrap();
    let datagram = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
    let deadline = Instant::now() + Duration::from_secs(5);
    let portal = loop {
        match vless::open_reverse(&tag, "example.test", 53, false, &datagram(8193)) {
            Ok(stream) => break stream,
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("reverse registration: {:?}", error.err()),
        }
    };
    let flow = loop {
        match bridge.accept() {
            Ok(flow) => break flow,
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("reverse flow: {:?}", error.err()),
        }
    };
    for (from, to) in [(portal.as_ref(), flow.stream()), (flow.stream(), portal.as_ref())] {
        send(from, &datagram(8192), true);
        receive(to, &datagram(8192), true);
        assert_eq!(from.forward_datagram(&datagram(8193), None), Err(PlaneFault::Again));
        send(from, &datagram(8193), true);
        send(from, b"after", true);
        receive(to, b"after", true);
    }
}

#[test]
fn xudp_session_reaches_each_destination() {
    let (server, client) = settings("raw", "auto");
    let (mut inbound, port) = inbound(&server);
    let targets = [5301, 5302].map(|port| Destination::new("example.test", port, Transport::Udp).unwrap());
    let session = landing_vless::land_udp("127.0.0.1", port, &client, &targets[0]).unwrap();
    let mut streams = Vec::new();
    let mut buf = [0; 64];
    for target in &targets {
        session.send_to(target, target.port().to_string().as_bytes()).unwrap();
        let flow = wait_handoff(inbound.as_mut());
        assert_eq!(flow.destination(), target, "one handoff per XUDP destination");
        let stream = flow.stream();
        receive(stream.as_ref(), target.port().to_string().as_bytes(), true);
        send(stream.as_ref(), b"reply", true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let (n, source) = loop {
            match session.recv_from(&mut buf) {
                Err(PlaneFault::Again) if Instant::now() < deadline => {}
                received => break received.unwrap(),
            }
        };
        assert_eq!((&buf[..n], &source), (&b"reply"[..], target));
        streams.push(stream);
    }
}

#[test]
fn mux_tcp_transfers_more_than_one_frame() {
    let (server, mut client) = settings("xhttp", "stream-one");
    client.insert_text("mux", "true");
    exchange(server, client, false);
}

fn uuid_text(id: [u8; 16]) -> String {
    let mut text = String::new();
    for (index, byte) in id.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) { text.push('-'); }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

#[test]
fn uuid_route_bytes_preserve_account_identity() {
    let (server, mut client) = settings("raw", "auto");
    let (mut inbound, port) = inbound(&server);
    let mut id = kerlico_vless::parse_id("test-user").unwrap();
    id[6..8].copy_from_slice(&[0xab, 0xcd]);
    client.insert_text("id", uuid_text(id));
    let target = Destination::new("example.test", 80, Transport::Tcp).unwrap();
    let stream = landing_vless::land("127.0.0.1", port, &client, &target).unwrap();
    send(stream.as_ref(), b"route bytes", false);
    let flow = wait_handoff(inbound.as_mut());
    assert_eq!(flow.user().as_str(), "test-user");
    receive(flow.stream().as_ref(), b"route bytes", false);
}

#[test]
fn removed_carriers_and_invalid_vless_combinations_are_rejected() {
    let (mut server, _) = settings("raw", "auto");
    server.remove("flow");
    assert!(matches!(listen_error(&server), OpenError::Settings), "tcp REALITY without Vision");
    let (mut server, _) = settings("xhttp", "stream-one");
    server.insert_text("flow", "xtls-rprx-vision");
    assert!(matches!(listen_error(&server), OpenError::Settings), "xhttp REALITY with Vision");
    let (mut server, _) = settings("raw", "auto");
    server.insert_text("decryption", "vless");
    assert!(matches!(listen_error(&server), OpenError::Settings), "VLESS Encryption");
    for security in ["none", "tls"] {
        let (mut server, _) = settings("raw", "auto");
        server.insert_text("security", security);
        assert!(matches!(listen_error(&server), OpenError::Settings), "raw {security}");
    }
    for network in ["ws", "httpupgrade", "http", "grpc", "mkcp", "hysteria", "xdrive"] {
        let (server, _) = settings(network, "auto");
        assert!(matches!(listen_error(&server), OpenError::Settings), "removed network {network}");
    }

    let (_, mut client) = settings("raw", "auto");
    client.remove("flow");
    let destination = Destination::new("example.test", 80, Transport::Tcp).unwrap();
    assert!(matches!(landing_vless::land("127.0.0.1", 1, &client, &destination), Err(OpenError::Settings)), "tcp REALITY without Vision");
    let (_, mut client) = settings("xhttp", "stream-one");
    client.insert_text("flow", "xtls-rprx-vision");
    assert!(matches!(landing_vless::land("127.0.0.1", 1, &client, &destination), Err(OpenError::Settings)), "xhttp REALITY with Vision");
    for (key, value) in [("encryption", "vless"), ("security", "none"), ("security", "tls")] {
        let (_, mut client) = settings("raw", "auto");
        client.insert_text(key, value);
        assert!(matches!(landing_vless::land("127.0.0.1", 1, &client, &destination), Err(OpenError::Settings)), "{key}={value}");
    }
    for network in ["ws", "httpupgrade", "http", "grpc", "mkcp", "hysteria", "xdrive"] {
        let (_, client) = settings(network, "auto");
        assert!(matches!(landing_vless::land("127.0.0.1", 1, &client, &destination), Err(OpenError::Settings)), "removed network {network}");
    }

    let (server, _) = settings("xhttp", "stream-one");
    let (mut inbound, _) = inbound(&server);
    let mut account = Settings::default();
    account.insert_text("id", "flow-user");
    account.insert_text("flow", "xtls-rprx-vision");
    assert!(matches!(inbound.add_user(&UserEmail::parse("flow-user").unwrap(), &account), Err(OpenError::Settings)), "xhttp account flow");
}

#[test]
fn removing_or_replacing_reverse_user_revokes_the_portal() {
    for replace in [false, true] {
        let (server, client) = settings("raw", "auto");
        let (mut inbound, port) = inbound(&server);
        let tag = format!("revoke-{port}");
        let email = UserEmail::parse("test-user").unwrap();
        let mut account = Settings::default();
        account.insert_text("id", "test-user");
        account.insert_text("reverse", &tag);
        inbound.add_user(&email, &account).unwrap();
        let bridge = landing_vless::reverse_bridge("127.0.0.1", port, &client).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let _session = loop {
            match vless::open_reverse(&tag, "example.test", 80, true, b"before revoke") {
                Ok(stream) => break stream,
                Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                error => panic!("reverse registration: {:?}", error.err()),
            }
        };
        let flow = loop {
            match bridge.accept() {
                Ok(flow) => break flow,
                Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                error => panic!("reverse flow: {:?}", error.err()),
            }
        };
        receive(flow.stream(), b"before revoke", false);
        if replace {
            account.insert_text("id", "replacement-user");
            inbound.add_user(&email, &account).unwrap();
        } else {
            inbound.remove_user(&email).unwrap();
        }
        assert!(matches!(vless::open_reverse(&tag, "example.test", 80, true, b"after revoke"), Err(OpenError::Again)));
    }
}

/// Forwards one TCP connection to the VLESS listener after prepending a PROXY header.
fn proxy_relay(server_port: u16, header: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let Ok((mut client, _)) = listener.accept() else { return; };
        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", server_port)) else { return; };
        if upstream.write_all(header).is_err() { return; }
        let Ok(mut client_read) = client.try_clone() else { return; };
        let Ok(mut upstream_write) = upstream.try_clone() else { return; };
        let upload = thread::spawn(move || {
            let _ = io::copy(&mut client_read, &mut upstream_write);
            let _ = upstream_write.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = upload.join();
    });
    port
}

#[test]
fn proxy_header_preserves_vless_payload_and_datagram_peer() {
    let header = b"PROXY TCP4 203.0.113.1 192.0.2.1 1234 443\r\n";
    for (network, mode) in [("raw", "auto"), ("xhttp", "stream-one")] {
        let (mut server, client) = settings(network, mode);
        server.insert_text("acceptProxyProtocol", "true");
        let (mut inbound, port) = inbound(&server);
        let relay = proxy_relay(port, header);
        let destination = Destination::new("example.test", 53, Transport::Udp).unwrap();
        let stream = landing_vless::land("127.0.0.1", relay, &client, &destination).unwrap();
        send(stream.as_ref(), b"datagram", true);
        let flow = wait_handoff(inbound.as_mut());
        assert_eq!(flow.peer(), Some("203.0.113.1:1234".parse().unwrap()), "{network} peer");
        let server = flow.stream();
        receive(server.as_ref(), b"datagram", true);
        send(server.as_ref(), b"datagram", true);
        receive(stream.as_ref(), b"datagram", true);
    }
}

#[test]
fn trusted_forwarding_sets_the_handoff_peer_on_every_http_carrier() {
    for carrier in ["xhttp", "splithttp"] {
        for marker in [true, false] {
            let (mut server, mut client) = settings(carrier, "stream-one");
            server.insert_text("sockopt", r#"{"trustedXForwardedFor":["X-Trusted-CDN"]}"#);
            let headers = if marker {
                r#"{"X-Forwarded-For":"203.0.113.8, 198.51.100.1","X-Trusted-CDN":"1"}"#
            } else {
                r#"{"X-Forwarded-For":"203.0.113.8, 198.51.100.1"}"#
            };
            client.insert_text("headers", headers);
            let (mut inbound, port) = inbound(&server);
            let destination = Destination::new("example.test", 53, Transport::Udp).unwrap();
            let stream = landing_vless::land("127.0.0.1", port, &client, &destination).unwrap();
            send(stream.as_ref(), b"ping", true);
            let flow = wait_handoff(inbound.as_mut());
            let peer = flow.peer().expect("UDP session source");
            if marker {
                assert_eq!(peer, "203.0.113.8:0".parse().unwrap(), "{carrier} trusted");
            } else {
                assert!(peer.ip().is_loopback() && peer.port() != 0, "{carrier} forged: {peer}");
            }
        }
    }
}

#[test]
fn outbound_landing_uses_the_nodes_reverse_portal() {
    struct Counters;
    impl kerlico_shared::Traffic for Counters {
        fn bind(&self, _: &UserEmail, _: &NodeTag, _: &str) -> kerlico_shared::TrafficCounters {
            kerlico_shared::TrafficCounters::new(Default::default(), Default::default())
        }
    }
    let (server, client) = settings("raw", "auto");
    let (mut inbound, port) = inbound(&server);
    let tag = format!("landing-{port}");
    let mut account = Settings::default();
    account.insert_text("id", "reverse-user");
    account.insert_text("reverse", &tag);
    inbound.add_user(&UserEmail::parse("reverse-user").unwrap(), &account).unwrap();
    let dial = inbound.reverse_landing(&tag).unwrap();
    let mut bridge_settings = client.clone();
    bridge_settings.insert_text("id", "reverse-user");
    let bridge = landing_vless::reverse_bridge("127.0.0.1", port, &bridge_settings).unwrap();
    let target = Destination::new("example.test", 80, Transport::Tcp).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let probe = loop {
        match dial(&target) {
            Ok(stream) => break stream,
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("reverse landing registration: {:?}", error.err()),
        }
    };
    drop(probe);
    loop {
        match bridge.accept() {
            Ok(flow) => { drop(flow); break; }
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("reverse probe: {:?}", error.err()),
        }
    }
    let outbound = kerlico_outbound::Outbound::new();
    outbound.install_reverse_landing(dial);
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let handoff = wait_handoff(inbound.as_mut());
        let target = kerlico_outbound::DialTarget::from_destination(handoff.destination(), Vec::new());
        let result = outbound.dispatch(handoff, kerlico_outbound::Exit::Landing, target, &Counters);
        done_tx.send(result).unwrap();
    });
    let forward = landing_vless::land("127.0.0.1", port, &client, &target).unwrap();
    send(forward.as_ref(), b"ping over reverse landing", false);
    let remote = loop {
        match bridge.accept() {
            Ok(flow) => break flow,
            Err(OpenError::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            error => panic!("reverse landing flow: {:?}", error.err()),
        }
    };
    assert_eq!(remote.destination(), &target);
    receive(remote.stream(), b"ping over reverse landing", false);
    send(remote.stream(), b"pong", false);
    receive(forward.as_ref(), b"pong", false);
    drop(forward);
    drop(remote);
    drop(bridge);
    assert!(done_rx.recv_timeout(Duration::from_secs(5)).is_ok());
}

#[test]
fn xhttp_reality_modes_transfer_large_streams() {
    for mode in ["packet-up", "stream-up", "stream-one"] {
        eprintln!("XHTTP REALITY {mode}");
        let (server, client) = settings("xhttp", mode);
        exchange(server, client, false);
    }
}

#[test]
fn tcp_masks_remain_below_security_and_transports() {
    let masks = r#"{"tcp":[{"type":"sudoku","settings":{"password":"mask-flow-test","paddingMin":5,"paddingMax":15}}]}"#;
    for (network, mode) in [("raw", "auto"), ("xhttp", "stream-one"), ("splithttp", "packet-up")] {
        eprintln!("masked {network} {mode}");
        let (mut server, mut client) = settings(network, mode);
        server.insert_text("finalmask", masks);
        client.insert_text("finalmask", masks);
        exchange(server, client, false);
    }
}

#[test]
fn udp_masks_are_rejected() {
    let masks = r#"{"udp":[{"type":"salamander","settings":{"password":"mask-pass"}}]}"#;
    let (mut server, _) = settings("xhttp", "stream-one");
    server.insert_text("finalmask", masks);
    assert!(matches!(listen_error(&server), OpenError::Settings));
    let (_, mut client) = settings("xhttp", "stream-one");
    client.insert_text("finalmask", masks);
    let destination = Destination::new("example.test", 80, Transport::Tcp).unwrap();
    assert!(matches!(landing_vless::land("127.0.0.1", 1, &client, &destination), Err(OpenError::Settings)));
}

fn assert_user_rejected(inbound: &mut dyn Accept, port: u16, client: &Settings) {
    let destination = Destination::new("example.test", 80, Transport::Tcp).unwrap();
    if let Ok(stream) = landing_vless::land("127.0.0.1", port, client, &destination) {
        let _ = stream.write_to_user(b"x");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 16];
        loop {
            match stream.read_from_user(&mut buf) {
                Err(PlaneFault::Again) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                Err(PlaneFault::Closed) | Err(PlaneFault::Transport) => break,
                Ok(0) => break,
                Ok(n) => panic!("removed account replied with {n} bytes"),
                other => panic!("removed account reply: {other:?}"),
            }
        }
    }
    thread::sleep(Duration::from_millis(20));
    assert!(matches!(inbound.accept(), Err(OpenError::Again)), "removed account produced a handoff");
}

#[test]
fn changed_and_removed_uuid_cannot_authenticate() {
    let (settings, mut base_client) = settings("raw", "auto");
    let (mut inbound, port) = inbound(&settings);
    let email = UserEmail::parse("test-user").unwrap();
    let mut replacement = Settings::default();
    replacement.insert_text("id", "replacement");
    inbound.add_user(&email, &replacement).unwrap();
    inbound.remove_user(&email).unwrap();
    for id in ["test-user", "replacement"] {
        base_client.insert_text("id", id);
        assert_user_rejected(inbound.as_mut(), port, &base_client);
    }
}

enum RawLink {
    RealityRead(kerlico_vless::AppReader<Box<dyn Read + Send>>),
    RealityWrite(kerlico_vless::AppWriter<Box<dyn Write + Send>>),
    Response(Box<kerlico_vless::ResponseReader<RawLink>>),
}

impl Read for RawLink {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            RawLink::RealityRead(link) => link.read(buf),
            RawLink::Response(reader) => reader.read(buf),
            RawLink::RealityWrite(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

impl Write for RawLink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            RawLink::RealityWrite(link) => link.write(buf),
            RawLink::Response(reader) => reader.write(buf),
            RawLink::RealityRead(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            RawLink::RealityWrite(link) => link.flush(),
            RawLink::Response(reader) => reader.flush(),
            RawLink::RealityRead(_) => Ok(()),
        }
    }
}

impl kerlico_vless::VisionTransport for RawLink {
    fn read_direct(&mut self) -> io::Result<()> {
        match self {
            RawLink::RealityRead(link) => link.start_direct(),
            RawLink::Response(reader) => kerlico_vless::VisionTransport::read_direct(reader.inner_mut()),
            RawLink::RealityWrite(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
    fn write_direct(&mut self) -> io::Result<()> {
        match self {
            RawLink::RealityWrite(link) => link.start_direct(),
            RawLink::Response(reader) => kerlico_vless::VisionTransport::write_direct(reader.inner_mut()),
            RawLink::RealityRead(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

/// Runs REALITY and Vision by hand so a test can exchange raw VLESS frames over TCP+REALITY+Vision.
fn raw_vision_client(port: u16, public: &[u8; 32], short_id: [u8; 8], id: [u8; 16], request: &[u8]) -> (Box<dyn Read>, Box<dyn Write>) {
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    socket.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    socket.set_nodelay(true).ok();
    let mut reader = socket.try_clone().unwrap();
    let mut writer = socket;
    let protocols = vec!["h2".to_string(), "http/1.1".to_string()];
    let offer = kerlico_vless::reality_offer_fingerprint(public, &short_id, "localhost", &protocols, "chrome").unwrap();
    writer.write_all(&offer.record).unwrap();
    let (read_traffic, write_traffic, finished, _) = kerlico_vless::read_server_flight_for_offer(&mut reader, &offer, public, None).unwrap();
    writer.write_all(&finished).unwrap();
    let mut app_write = kerlico_vless::reality_writer(Box::new(writer) as Box<dyn Write + Send>, write_traffic);
    app_write.write_all(request).unwrap();
    app_write.flush().unwrap();
    let app_read = kerlico_vless::reality_reader(Box::new(reader) as Box<dyn Read + Send>, read_traffic);
    let read_side = RawLink::Response(Box::new(kerlico_vless::ResponseReader::new(RawLink::RealityRead(app_read))));
    let write_side = RawLink::RealityWrite(app_write);
    let (read, write) = kerlico_vless::vision_pair(read_side, write_side, id, &[]).unwrap();
    (Box::new(read), Box::new(write))
}

#[test]
fn xudp_keep_routes_each_datagram_to_its_own_target() {
    use kerlico_vless::{Addr, Command, MuxFrame, Request, DATA, NEW};
    let (settings, client) = settings("raw", "auto");
    let public = kerlico_vless::decode_reality_key(client.text("publicKey").unwrap()).unwrap();
    let short_id = kerlico_vless::decode_short_id(client.text("shortId").unwrap()).unwrap();
    let id = kerlico_vless::parse_id("test-user").unwrap();
    let (mut inbound, port) = inbound(&settings);
    let request = kerlico_vless::encode_request(&Request {
        id, flow: "xtls-rprx-vision".into(), seed: Vec::new(),
        command: Command::Mux, port: 0, address: Addr::Domain(String::new()),
    }).unwrap();
    let (mut read, mut write) = raw_vision_client(port, &public, short_id, id, &request);
    write.write_all(&kerlico_vless::encode_mux(&MuxFrame {
        id: 0, status: NEW, option: DATA, network: 2, port: 80,
        address: Some(Addr::V4(Ipv4Addr::LOCALHOST)), payload: b"A".to_vec(), global_id: None,
    })).unwrap();
    write.flush().unwrap();
    let first = wait_handoff(&mut *inbound);
    assert_eq!(first.destination().host(), "127.0.0.1");
    assert_eq!(first.destination().port(), 80);
    // Xray XUDP KEEP includes network + destination after the four fixed metadata bytes.
    write.write_all(&[0, 12, 0, 0, 2, 1, 2, 0, 81, 1, 127, 0, 0, 2, 0, 1, b'B']).unwrap();
    write.flush().unwrap();
    let second = wait_handoff(&mut *inbound);
    assert_eq!(second.destination().host(), "127.0.0.2");
    assert_eq!(second.destination().port(), 81);
    let first = first.stream();
    let second = second.stream();
    receive(first.as_ref(), b"A", true);
    receive(second.as_ref(), b"B", true);
    send(first.as_ref(), b"one", true);
    send(second.as_ref(), b"two", true);
    // The helper's response reader consumes the VLESS response ahead of the first Vision frame.
    let mut wire = Vec::new();
    for (port, ip, payload) in [(80, Ipv4Addr::LOCALHOST, b"one"), (81, Ipv4Addr::new(127, 0, 0, 2), b"two")] {
        let frame = loop {
            if let Ok((frame, used)) = kerlico_vless::decode_mux(&wire) {
                wire.drain(..used);
                break frame;
            }
            let mut buf = [0; 256];
            let n = read.read(&mut buf).unwrap();
            assert!(n > 0);
            wire.extend_from_slice(&buf[..n]);
        };
        assert_eq!(frame.port, port);
        assert_eq!(frame.address, Some(Addr::V4(ip)));
        assert_eq!(frame.payload, payload);
    }
}
