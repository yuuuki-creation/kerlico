use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::support::Result;

pub const ID: &str = "db275cb4-f058-4073-897b-a45f265120ba";
pub const INGRESS_ID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
pub const ORIGIN_NAME: &str = "matrix-origin.test";
pub const TLS_NAME: &str = "localhost";
const PATH: &str = "/matrix";
pub const SHORT_ID: &str = "12ab34cd";
pub const FORWARDED: &str = "203.0.113.8";

#[derive(Clone, Copy)]
pub enum Network {
    Raw,
    Xhttp(&'static str),
}

impl Network {
    fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Xhttp(_) => "xhttp",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Security {
    Reality,
}

impl Security {
    fn name(self) -> &'static str {
        match self {
            Self::Reality => "reality",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    Tcp,
    TwoTcp,
    Rounds(usize),
    Udp,
    Udp53,
    Udp443,
}

impl Payload {
    pub fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::Udp53 | Self::Udp443)
    }

    pub fn origin_port(self) -> u16 {
        match self {
            Self::Udp53 => 53,
            Self::Udp443 => 443,
            _ => 0,
        }
    }
}

/// What a tap between the client and the server must see: how many carriers, and the VLESS
/// command each one opens with when the carrier is plaintext.
#[derive(Clone, Copy)]
pub struct Carriers {
    pub count: usize,
    pub command: Option<u8>,
}

pub struct Case {
    pub name: String,
    network: Network,
    pub security: Security,
    pub payload: Payload,
    flow: &'static str,
    mux: Option<Value>,
    /// Run Xray with its default cone UDP instead of `xray.cone.disabled`.
    pub cone: bool,
    pub carriers: Option<Carriers>,
    /// The client must refuse the flow before it opens a carrier.
    pub rejected: bool,
    mldsa: bool,
    xhttp: Option<XhttpOptions>,
    h2_params: Option<&'static str>,
    xmux: Option<&'static str>,
    xff: Option<bool>,
    sockopt: Option<&'static str>,
}

#[derive(Clone, Copy)]
enum XhttpOptions {
    Header,
    Cookie,
    Query,
    Stream,
    SeparateDownload,
}

impl Case {
    pub fn new(
        name: impl Into<String>,
        network: Network,
        security: Security,
        payload: Payload,
    ) -> Self {
        Self {
            name: name.into(),
            network,
            security,
            payload,
            flow: "",
            mux: None,
            cone: false,
            carriers: None,
            rejected: false,
            mldsa: false,
            xhttp: None,
            h2_params: None,
            xmux: None,
            xff: None,
            sockopt: None,
        }
    }

    pub fn sockopt(mut self, json: &'static str) -> Self {
        self.sockopt = Some(json);
        self
    }

    /// The client sends X-Forwarded-For. The server trusts it only when `marker` adds the trusted header.
    pub fn xff(mut self, marker: bool) -> Self {
        self.xff = Some(marker);
        self
    }

    pub fn forwarded(&self) -> Option<bool> {
        self.xff
    }

    fn xff_headers(&self) -> Value {
        let mut headers = json!({"X-Forwarded-For": FORWARDED, "X-Test": "forwarded"});
        if self.xff == Some(true) {
            headers["X-Trusted-CDN"] = json!("1");
        }
        headers
    }

    pub fn h2_params(mut self, params: &'static str) -> Self {
        self.h2_params = Some(params);
        self
    }

    pub fn xmux(mut self, xmux: &'static str) -> Self {
        self.xmux = Some(xmux);
        self
    }

    pub fn counts_carriers(&self) -> bool {
        self.xmux.is_some()
    }

    /// Vision is required on RAW carriers and forbidden on XHTTP carriers.
    pub fn vision(mut self, allow_443: bool) -> Self {
        self.flow = if allow_443 {
            "xtls-rprx-vision-udp443"
        } else {
            "xtls-rprx-vision"
        };
        self
    }

    fn mux(self) -> Self {
        self.mux_with(json!({"enabled": true, "concurrency": 8,
            "xudpConcurrency": 8, "xudpProxyUDP443": "allow"}))
    }

    /// Both clients get the same Xray `mux` object.
    fn mux_with(mut self, mux: Value) -> Self {
        self.mux = Some(mux);
        self
    }

    fn cone(mut self) -> Self {
        self.cone = true;
        self
    }

    fn carriers(mut self, count: usize, command: Option<u8>) -> Self {
        self.carriers = Some(Carriers { count, command });
        self
    }

    fn rejected(mut self) -> Self {
        self.rejected = true;
        self.carriers(0, None)
    }

    fn mldsa(mut self) -> Self { self.mldsa = true; self }

    fn xhttp(mut self, options: XhttpOptions) -> Self {
        self.xhttp = Some(options);
        self
    }

    pub fn separate_download(&self) -> bool {
        matches!(self.xhttp, Some(XhttpOptions::SeparateDownload))
    }

    fn xhttp_settings(&self, keys: &Keys, mode: &str, server: bool) -> Value {
        let mut settings = json!({"path": PATH, "host": TLS_NAME, "mode": mode});
        if self.xff.is_some() && !server {
            settings["headers"] = self.xff_headers();
        }
        for (key, text) in [("h2Params", self.h2_params), ("xmux", self.xmux)] {
            if let Some(text) = text {
                settings[key] = serde_json::from_str(text).expect("XHTTP fixture JSON");
            }
        }
        let extra = match self.xhttp {
            Some(XhttpOptions::Header) => json!({
                "sessionIDPlacement": "query", "sessionIDKey": "session",
                "seqPlacement": "cookie", "seqKey": "packet",
                "uplinkDataPlacement": "header", "uplinkDataKey": "X-Data-Chunk",
                "uplinkChunkSize": 95, "uplinkHTTPMethod": "GET",
                "xPaddingObfsMode": true, "xPaddingPlacement": "queryInHeader",
                "xPaddingHeader": "X-Cover", "xPaddingKey": "cover", "xPaddingMethod": "tokenish",
                "xPaddingBytes": "80-123", "scMaxEachPostBytes": "2048-3072",
                "scMinPostsIntervalMs": 1, "serverMaxHeaderBytes": 16384
            }),
            Some(XhttpOptions::Cookie) => json!({
                "sessionIDPlacement": "header", "seqPlacement": "query",
                "uplinkDataPlacement": "cookie", "uplinkDataKey": "data",
                "uplinkChunkSize": "64-144", "uplinkHTTPMethod": "OPTIONS",
                "xPaddingObfsMode": true, "xPaddingPlacement": "cookie",
                "xPaddingKey": "cover", "xPaddingBytes": 97,
                "scMaxEachPostBytes": "2048-3072", "scMinPostsIntervalMs": 1,
                "headers": {"X-Matrix": "custom"}
            }),
            Some(XhttpOptions::Query) => json!({
                "sessionIDPlacement": "cookie", "seqPlacement": "header",
                "uplinkDataPlacement": "body", "uplinkHTTPMethod": "GET",
                "xPaddingObfsMode": true, "xPaddingPlacement": "query",
                "xPaddingMethod": "tokenish", "xPaddingBytes": 90
            }),
            Some(XhttpOptions::Stream) => json!({
                "sessionIDPlacement": "header",
                "uplinkHTTPMethod": "PATCH", "noGRPCHeader": true, "noSSEHeader": true,
                "xPaddingObfsMode": true, "xPaddingPlacement": "header", "xPaddingBytes": 110,
                "scStreamUpServerSecs": 1
            }),
            Some(XhttpOptions::SeparateDownload) if !server => json!({
                "downloadSettings": {
                    "address": "127.0.0.1", "port": keys.download,
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"fingerprint": "chrome", "serverName": TLS_NAME,
                        "password": keys.reality_public, "shortId": SHORT_ID},
                    "xhttpSettings": {"path": format!("{PATH}?download=1"), "host": TLS_NAME}
                }
            }),
            _ => return settings,
        };
        settings["extra"] = extra;
        settings
    }

    fn inbound_flow(&self) -> &'static str {
        self.flow.strip_suffix("-udp443").unwrap_or(self.flow)
    }

    pub fn xray_client(&self, keys: &Keys, front: u16, peer: u16, origin: u16) -> Value {
        let network = if self.payload.udp() { "udp" } else { "tcp" };
        let mut outbound = json!({
            "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": peer, "id": ID,
                "encryption": "none", "flow": self.flow},
            "streamSettings": self.xray_stream(keys, false),
        });
        if let Some(mux) = &self.mux {
            outbound["mux"] = mux.clone();
        }
        json!({"log": {"loglevel": "info"}, "inbounds": [{
            "protocol": "tunnel", "listen": "127.0.0.1", "port": front,
            "settings": {"address": "127.0.0.1", "port": origin, "network": network},
        }], "outbounds": [outbound]})
    }

    pub fn xray_server(&self, keys: &Keys, peer: u16, origin: u16) -> Value {
        json!({
            "log": {"loglevel": "info"},
            "dns": {"hosts": {ORIGIN_NAME: "127.0.0.1"}},
            "inbounds": [{
                "protocol": "vless", "listen": "127.0.0.1", "port": peer,
                "settings": {"decryption": "none", "users": [{"id": ID, "flow": self.inbound_flow()}]},
                "streamSettings": self.xray_stream(keys, true),
            }],
            "outbounds": [{"protocol": "freedom",
                "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}},
                "settings": {"finalRules": [{"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"], "port": origin.to_string()}]},
            }],
        })
    }

    fn xray_stream(&self, keys: &Keys, server: bool) -> Value {
        let mut stream = json!({"network": self.network.name(), "security": self.security.name()});
        stream["realitySettings"] = if server {
            json!({"target": format!("127.0.0.1:{}", keys.decoy),
                "serverNames": [TLS_NAME], "privateKey": keys.reality_private, "shortIds": [SHORT_ID]})
        } else {
            json!({"fingerprint": "chrome", "serverName": TLS_NAME,
                "password": keys.reality_public, "shortId": SHORT_ID})
        };
        if self.mldsa {
            stream["realitySettings"][if server { "mldsa65Seed" } else { "mldsa65Verify" }] = json!(if server { &keys.mldsa_seed } else { &keys.mldsa_verify });
        }
        if let Network::Xhttp(mode) = self.network {
            stream["xhttpSettings"] = self.xhttp_settings(keys, mode, server);
        }
        if let Some(sockopt) = self.sockopt {
            stream["sockopt"] = serde_json::from_str(sockopt).expect("sockopt fixture JSON");
        }
        if server && self.xff.is_some() {
            stream["sockopt"] = json!({"trustedXForwardedFor": ["X-Trusted-CDN"]});
        }
        stream
    }

    pub fn kerlico_server(&self, keys: &Keys, port: u16) -> Value {
        let mut settings = self.kerlico_settings(keys, true);
        settings["users"] =
            json!([{"email": "matrix-user", "id": ID, "flow": self.inbound_flow()}]);
        json!({"inbounds": [{"tag": "matrix", "protocol": "vless", "listen": "127.0.0.1", "port": port,
            "outbound": "native-v4", "rules": [{"geoip": ["private"], "outbound": "native-v4"}], "settings": settings}]})
    }

    pub fn kerlico_landing(&self, keys: &Keys, port: u16, peer: u16) -> Value {
        let mut inbound = self.kerlico_settings(keys, true);
        inbound["users"] =
            json!([{"email": "matrix-user", "id": ID, "flow": self.inbound_flow()}]);
        json!({
            "inbounds": [{"tag": "matrix", "protocol": "vless", "listen": "127.0.0.1", "port": port,
                "outbound": "landing", "rules": [{"geoip": ["private"], "outbound": "landing"}],
                "settings": inbound}],
            "landing": {"protocol": "vless", "address": "127.0.0.1", "port": peer,
                "settings": self.kerlico_settings(keys, false)},
        })
    }

    fn kerlico_settings(&self, keys: &Keys, server: bool) -> Value {
        let mut settings =
            json!({"network": self.network.name(), "security": self.security.name()});
        if server {
            settings["decryption"] = json!("none");
            if matches!(self.network, Network::Raw) {
                settings["flow"] = json!(self.inbound_flow());
            }
        } else {
            settings["encryption"] = json!("none");
            settings["id"] = json!(ID);
            settings["flow"] = json!(self.flow);
            settings["mux"] = self.mux.clone().unwrap_or(json!(false));
        }
        settings["shortId"] = json!(SHORT_ID);
        if server {
            settings["privateKey"] = json!(keys.reality_private);
            settings["target"] = json!(format!("127.0.0.1:{}", keys.decoy));
        } else {
            settings["publicKey"] = json!(keys.reality_public);
            settings["serverName"] = json!(TLS_NAME);
        }
        if self.mldsa {
            settings[if server { "mldsa65Seed" } else { "mldsa65Verify" }] = json!(if server { &keys.mldsa_seed } else { &keys.mldsa_verify });
        }
        if let Network::Xhttp(mode) = self.network {
            let xhttp = self.xhttp_settings(keys, mode, server);
            settings.as_object_mut().unwrap().extend(xhttp.as_object().unwrap().clone());
        }
        if let Some(sockopt) = self.sockopt {
            settings["sockopt"] = serde_json::from_str(sockopt).expect("sockopt fixture JSON");
        }
        if server && self.xff.is_some() {
            settings["sockopt"] = json!({"trustedXForwardedFor": ["X-Trusted-CDN"]});
        }
        settings
    }
}

pub struct Keys {
    pub cert: PathBuf,
    pub cert_pem: String,
    pub key_pem: String,
    pub pin: String,
    pub decoy: u16,
    pub download: u16,
    pub reality_private: String,
    pub reality_public: String,
    pub mldsa_seed: String,
    pub mldsa_verify: String,
}

impl Keys {
    pub fn generate(dir: &Path, case: &Case) -> Result<Self> {
        let mut certificate = rcgen::CertificateParams::new(vec![TLS_NAME.to_string()])?;
        if case.mldsa {
            // Xray REALITY copies the decoy's TLS record lengths. Leave room for
            // the 3309-byte ML-DSA-65 signature in its replacement certificate.
            let mut padding = vec![0x04, 0x82, 0x10, 0x00]; // DER OCTET STRING, 4096 bytes
            padding.resize(4 + 4096, 0);
            certificate.custom_extensions.push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 32473, 1],
                padding,
            ));
        }
        let key_pair = rcgen::KeyPair::generate()?;
        let certificate = certificate.self_signed(&key_pair)?;
        let cert = dir.join("cert.pem");
        let pin = format!("{:x}", Sha256::digest(certificate.der().as_ref()));
        let cert_pem = certificate.pem();
        let key_pem = key_pair.serialize_pem();
        std::fs::write(&cert, &cert_pem)?;
        let (reality_private, reality_public) = kerlico_vless::reality_pair();
        let (mldsa_seed, mldsa_verify) = if case.mldsa {
            let (seed, _) = kerlico_vless::reality_pair();
            let seed = kerlico_vless::encode_reality_key(&seed);
            let signer = kerlico_vless::RealityMldsa65Signer::from_base64(&seed).ok_or("ML-DSA seed")?;
            let public = signer.verification_key();
            (seed, public)
        } else { (String::new(), String::new()) };
        Ok(Self {
            cert,
            cert_pem,
            key_pem,
            pin,
            decoy: 0,
            download: 0,
            reality_private: kerlico_vless::encode_reality_key(&reality_private),
            reality_public: kerlico_vless::encode_reality_key(&reality_public),
            mldsa_seed,
            mldsa_verify,
        })
    }
}

/// Combinations Kerlico no longer serves: only RAW+REALITY+Vision and XHTTP+REALITY/H2 remain.
pub struct RemovedCombination {
    pub name: &'static str,
    pub network: &'static str,
    pub security: &'static str,
    pub flow: &'static str,
    pub encryption: &'static str,
}

pub fn removed_combinations() -> Vec<RemovedCombination> {
    let combination = |name, network, security, flow| RemovedCombination {
        name, network, security, flow, encryption: "none",
    };
    vec![
        combination("removed-ws-reality", "ws", "reality", "xtls-rprx-vision"),
        combination("removed-httpupgrade-reality", "httpupgrade", "reality", "xtls-rprx-vision"),
        combination("removed-grpc-reality", "grpc", "reality", "xtls-rprx-vision"),
        combination("removed-http-reality", "http", "reality", "xtls-rprx-vision"),
        combination("removed-mkcp-reality", "mkcp", "reality", "xtls-rprx-vision"),
        combination("removed-hysteria-reality", "hysteria", "reality", "xtls-rprx-vision"),
        combination("removed-xdrive-reality", "xdrive", "reality", "xtls-rprx-vision"),
        combination("removed-raw-tls", "raw", "tls", "xtls-rprx-vision"),
        combination("removed-raw-none", "raw", "none", "xtls-rprx-vision"),
        combination("removed-xhttp-tls", "xhttp", "tls", ""),
        combination("removed-raw-without-vision", "raw", "reality", ""),
        combination("removed-xhttp-with-vision", "xhttp", "reality", "xtls-rprx-vision"),
        RemovedCombination {
            name: "removed-raw-encryption",
            network: "raw",
            security: "reality",
            flow: "xtls-rprx-vision",
            encryption: "mlkem768x25519plus.native.0rtt",
        },
    ]
}

pub fn cases() -> Vec<Case> {
    use Network::*;
    use Payload::*;
    use Security::*;

    let mut cases = Vec::new();
    // RAW carriers require Vision; XHTTP carries empty flow over REALITY/H2 only.
    cases.push(Case::new("raw-reality-mldsa65", Raw, Reality, Tcp).vision(false).mldsa());
    cases.push(Case::new("raw-reality-vision-tcp", Raw, Reality, Tcp).vision(false));
    cases.push(Case::new("raw-reality-vision-udp", Raw, Reality, Udp).vision(false));
    cases.push(Case::new("raw-reality-vision-udp-cone", Raw, Reality, Udp).vision(false).cone().carriers(1, None));
    cases.push(Case::new("raw-reality-vision-udp53-cone", Raw, Reality, Udp53).vision(true).cone().carriers(1, None));
    cases.push(Case::new("raw-reality-vision-udp443", Raw, Reality, Udp443).vision(true).cone().carriers(1, None));
    cases.push(Case::new("raw-mux-xudp", Raw, Reality, Udp).vision(false).mux());
    cases.push(
        Case::new("raw-mux-udp443-allow", Raw, Reality, Udp443)
            .vision(false)
            .cone()
            .mux_with(json!({"enabled": true, "xudpProxyUDP443": "allow"}))
            .carriers(1, None),
    );

    for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
        cases.push(Case::new(
            format!("xhttp-h2-reality-{mode}"),
            Xhttp(mode),
            Reality,
            Tcp,
        ));
    }
    cases.push(Case::new("xhttp-h2-reality-header-get", Xhttp("packet-up"), Reality, Tcp).xhttp(XhttpOptions::Header));
    cases.push(Case::new("xhttp-h2-reality-cookie-options", Xhttp("packet-up"), Reality, Tcp).xhttp(XhttpOptions::Cookie));
    cases.push(Case::new("xhttp-h2-reality-query-get", Xhttp("packet-up"), Reality, Tcp).xhttp(XhttpOptions::Query));
    cases.push(Case::new("xhttp-h2-reality-stream-patch", Xhttp("stream-up"), Reality, Tcp).xhttp(XhttpOptions::Stream));
    cases.push(Case::new("xhttp-h2-reality-auto-separate-download", Xhttp("auto"), Reality, Tcp).xhttp(XhttpOptions::SeparateDownload));
    cases.push(Case::new("xhttp-h2-reality-max-streams-1", Xhttp("packet-up"), Reality, TwoTcp).h2_params(r#"{"MaxConcurrentStreams":1}"#));
    for rounds in [1, 2, 3, 4, 5, 6, 7, 8] {
        cases.push(Case::new(format!("xhttp-h2-reality-xmux-requests-3-rounds-{rounds}"), Xhttp("packet-up"), Reality, Rounds(rounds)).xmux(r#"{"hMaxRequestTimes":3}"#));
    }
    cases.push(Case::new("xhttp-h2-reality-xmux-requests-1-rounds-3", Xhttp("packet-up"), Reality, Rounds(3)).xmux(r#"{"hMaxRequestTimes":1}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-requests-2-rounds-4", Xhttp("packet-up"), Reality, Rounds(4)).xmux(r#"{"hMaxRequestTimes":2}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-stream-up-requests-1", Xhttp("stream-up"), Reality, TwoTcp).xmux(r#"{"hMaxRequestTimes":1}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-stream-up-requests-2", Xhttp("stream-up"), Reality, TwoTcp).xmux(r#"{"hMaxRequestTimes":2}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-stream-one-requests-1", Xhttp("stream-one"), Reality, TwoTcp).xmux(r#"{"hMaxRequestTimes":1}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-reuse-1", Xhttp("packet-up"), Reality, TwoTcp).xmux(r#"{"cMaxReuseTimes":1}"#));
    cases.push(Case::new("xhttp-h2-reality-xmux-connections-2", Xhttp("packet-up"), Reality, TwoTcp).xmux(r#"{"maxConnections":2}"#));
    for marker in [true, false] {
        let name = format!("xhttp-h2-reality-forwarded-{}", if marker { "trusted" } else { "forged" });
        cases.push(Case::new(name, Xhttp("packet-up"), Reality, Tcp).xff(marker));
    }
    #[cfg(target_os = "linux")]
    const SOCKOPT: &str = r#"{"TCPKeepAliveIdle":30,"tcpKEEPALIVEInterval":10,"TcpUserTimeout":10000,"Penetrate":true,"TcpFastOpen":false,"DomainStrategy":"UseIPv4","UnknownOption":{"nested":[1]}}"#;
    #[cfg(not(target_os = "linux"))]
    const SOCKOPT: &str = r#"{"TCPKeepAliveIdle":30,"tcpKEEPALIVEInterval":10,"Penetrate":true,"TcpFastOpen":false,"DomainStrategy":"UseIPv4","UnknownOption":{"nested":[1]}}"#;
    cases.push(Case::new("raw-reality-vision-sockopt-mixed-case", Raw, Reality, Tcp).vision(false).sockopt(SOCKOPT));
    cases.push(Case::new("xhttp-h2-reality-sockopt-mixed-case", Xhttp("packet-up"), Reality, Tcp).sockopt(SOCKOPT));
    cases
}

/// Flows the clients refuse at dispatch even though they accept the config.
pub fn rejected_cases() -> Vec<Case> {
    use Network::Raw;
    use Payload::Udp443;
    use Security::Reality;

    vec![
        Case::new("reject-mux-udp443-default", Raw, Reality, Udp443)
            .vision(false)
            .cone()
            .mux_with(json!({"enabled": true}))
            .rejected(),
        Case::new("reject-mux-udp443-reject", Raw, Reality, Udp443)
            .vision(false)
            .cone()
            .mux_with(json!({"enabled": true, "xudpProxyUDP443": "reject"}))
            .rejected(),
    ]
}
