//! VLESS header, UUID mapping, and UDP length prefix.

mod config;
pub mod runtime;
mod proxy;
mod transport;
mod response;
pub mod xmux;
pub mod finalmask;
mod reality;
mod reality_tls;
mod reality_rate;
mod reality_spider;
pub use reality_rate::{RealityRateLimit, RealityRateLimitedRead, RealityRateLimitedWrite};
pub use reality_spider::{RealitySpiderConfig, run_reality_spider};
pub use reality_tls::{RealityTargetShape, RealityTargetFailure, server_flight_with_target, RealityDecoyVerifier, RealityClientFlight, RealityClientResult, read_server_flight_or_decoy};
pub use reality_tls::{alert_for, alert_record, is_too_many_useless_records, post_handshake_records, read_client_finished_limited, writer_at as reality_writer_at, ALERT_UNEXPECTED_MESSAGE, DEFAULT_MAX_USELESS_RECORDS};
pub use reality_tls::{probe_post_handshake_lengths, probe_useless_record_limit, RealityAlpn, RealityProbeStream, ALERT_WINDOW, POST_HANDSHAKE_WINDOW};
mod header;
mod mux;
mod http;
mod go_json;
mod h2_params;
mod tls;
mod uuid;
mod vision;
mod xhttp;

pub use proxy::{accept_proxy, TrustedForwardedFor};
pub use transport::{mask_network, mask_tcp, mask_tcp_at, MaskedRead, MaskedWrite};
pub use reality::{auth_key, decode_reality_key, decode_short_id, encode_reality_key, open_session, read_tls_record, read_client_hello, reality_accept, reality_offer_hybrid, reality_offer_hybrid_with_alpn, reality_pair, seal_session};
pub use reality_tls::{client_keys, read_client_finished, read_server_flight, read_server_flight_with_alpn, reader as reality_reader, server_flight, server_flight_with_alpn, take_flight, writer as reality_writer, AppReader, AppWriter, RealityDuplex, ServerHello};
pub use http::{goaway_frame, H2Conn, H2Limits, H2Request, H2Stream, HttpIo, SharedHttp, HTTP2_PREFACE, INADEQUATE_SECURITY};
pub use h2_params::H2Params;
pub use header::{decode_request, decode_response, encode_request, encode_response, Addr, Command, Request, Response};
pub use mux::{control_frame, control_keep, control_state, decode_mux, encode_mux, heartbeat_due, session_frame, xudp_global_id, MuxFrame, MuxUplink, DATA, END, KEEP, KEEPALIVE, NEW};
pub use header::{decode_udp, encode_udp, write_udp, HeaderError, UdpFraming};
pub use tls::{accept_tls, accept_tls_split, accept_tls_over, client_config, client_config_pinned, client_config_versions, connect_tls, connect_tls_split, connect_tls_over, server_config, server_config_versions, ClientConfig, ServerConfig, TlsConfigError, TlsLink, TlsRead, TlsWrite};
pub use uuid::{parse_id, UuidError};
pub use vision::{ReverseMuxDecoder, Vision, VisionIo, VisionTransport, vision_pair};
pub use response::ResponseReader;
pub use config::{host_matches, string_list, reverse_tag};
pub use reality::{RealityPolicy, reality_accept_with_policy, decode_reality_version};
pub use reality_tls::{RealityMldsa65Signer, RealityMldsa65Verifier, server_flight_with_auth, read_server_flight_with_auth};
pub use xhttp::{XhttpBodyWriter, XhttpConfig, XhttpDownload, XhttpMode, XhttpRequest, XhttpRequestKind};

mod advanced_tls;
pub use advanced_tls::{advanced_client_config, advanced_server_config, accept_advanced_tls_over, connect_advanced_tls_over, AdvancedTlsClientCache, AdvancedTlsClientConfig, AdvancedTlsServerConfig, AdvancedTlsOptions, TlsCertificate, AdvancedTlsRead, AdvancedTlsWrite};
pub use reality::{RealityOffer, reality_offer_fingerprint};
pub use reality_tls::read_server_flight_for_offer;


pub mod socket;
