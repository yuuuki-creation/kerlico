#pragma once

/// WireGuard Noise protocol core, following RFC 7764 (WireGuard protocol)
/// and wireguard-go device/noise-{protocol,helpers,types}.go:
///
///   Handshake message 1 (initiation):
///     type(1)=1 | sender_index(4) | ephemeral(32) | enc_static(48) |
///     enc_timestamp(28) | mac1(16) | mac2(16)
///   Handshake message 2 (response):
///     type(1)=2 | sender_index(4) | receiver_index(4) | ephemeral(32) |
///     enc_empty(16) | mac1(16) | mac2(16)
///
///   KDFn = HKDF over HMAC-BLAKE2s; mixKey/mixHash chain per the protocol.
///   TAIP64N timestamp; ChaCha20-Poly1305 AEAD with zero nonce.
///   mac1 = Keyed-BLAKE2s(chaining_key, msg[..-32]); cookie MACs optional.
///
///   Transport: ChaCha20-Poly1305 with an 8-byte little-endian counter
///   extended to the 12-byte nonce.

#include "../../core/domain.hpp"
#include "../../dns/dns.hpp"
#include "../../outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::wg {

constexpr size_t kKeySize = 32;
constexpr size_t kTagSize = 16;
constexpr size_t kIndexSize = 4;

struct PublicKey {
    std::array<uint8_t, kKeySize> bytes{};
    bool operator==(const PublicKey& other) const { return bytes == other.bytes; }
    bool operator!=(const PublicKey& other) const { return bytes != other.bytes; }
    bool operator<(const PublicKey& other) const { return bytes < other.bytes; }
};

struct PrivateKey {
    std::array<uint8_t, kKeySize> bytes{};
};

// X25519 helpers.
PublicKey public_of(const PrivateKey& private_key);
std::optional<std::array<uint8_t, kKeySize>> x25519(
    const PrivateKey& private_key, const PublicKey& peer_public);
// Parses a base64 (or 64-char hex) 32-byte key (the .conf format).
std::optional<std::array<uint8_t, kKeySize>> parse_key_b64(const std::string& text);
std::string encode_key_b64(const std::array<uint8_t, kKeySize>& key);

// ---------------------------------------------------------------- Noise ---

// BLAKE2s-256 with a key (RFC 7693). key may be empty (plain hash).
std::array<uint8_t, 32> blake2s(const uint8_t* data, size_t length,
                                const uint8_t* key = nullptr, size_t key_length = 0);

// BLAKE2s-128 keyed MAC (RFC 7693, digest_length = 16), used for WireGuard mac1/mac2.
std::array<uint8_t, 16> blake2s_128(const uint8_t* data, size_t length,
                                    const uint8_t* key, size_t key_length);

// HMAC-BLAKE2s.
std::array<uint8_t, 32> hmac_blake2s(const uint8_t* key, size_t key_length,
                                     const uint8_t* in0, size_t in0_length,
                                     const uint8_t* in1 = nullptr,
                                     size_t in1_length = 0);

// KDF1/2/3 per the WireGuard spec.
std::array<uint8_t, 32> kdf1(const std::array<uint8_t, 32>& key,
                             const uint8_t* input, size_t input_length);
void kdf2(std::array<uint8_t, 32>& t0, std::array<uint8_t, 32>& t1,
          const std::array<uint8_t, 32>& key, const uint8_t* input,
          size_t input_length);
void kdf3(std::array<uint8_t, 32>& t0, std::array<uint8_t, 32>& t1,
          std::array<uint8_t, 32>& t2, const std::array<uint8_t, 32>& key,
          const uint8_t* input, size_t input_length);

// ChaCha20-Poly1305 AEAD with the WireGuard zero nonce (counter = 0).
bool aead_seal(const std::array<uint8_t, 32>& key,
               const std::vector<uint8_t>& plaintext,
               const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out);  // ciphertext || tag
bool aead_open(const std::array<uint8_t, 32>& key, const uint8_t* ciphertext,
               size_t length, const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out);

// ChaCha20-Poly1305 AEAD with an explicit 64-bit counter (nonce = [0..4=0, 4..12=LE(counter)]).
bool aead_seal_counter(const std::array<uint8_t, 32>& key, uint64_t counter,
                       const uint8_t* plaintext, size_t plaintext_len,
                       const uint8_t* ad, size_t ad_len,
                       std::vector<uint8_t>& out);
bool aead_open_counter(const std::array<uint8_t, 32>& key, uint64_t counter,
                       const uint8_t* ciphertext, size_t ciphertext_len,
                       const uint8_t* ad, size_t ad_len,
                       std::vector<uint8_t>& out);

// TAI64N timestamp: 8-byte seconds + 4-byte nanoseconds (monotonically increasing).
std::array<uint8_t, 12> tai64n_now();

// MAC1 over a message (all bytes before the two trailing MACs).
// Note: `mac1_key` is HASH("mac1----" || peer_static_pub), computed by `mac1_key_for`.
std::array<uint8_t, 32> mac1_key_for(const PublicKey& peer_static_public);
std::array<uint8_t, 16> mac1(const std::array<uint8_t, 32>& mac1_key,
                             const uint8_t* message, size_t length);

// Cookie / MAC2 helpers (WireGuard whitepaper §5.4.7).
std::array<uint8_t, 32> cookie_key_for(const PublicKey& peer_static_public);
std::array<uint8_t, 16> mac2(const std::array<uint8_t, 16>& cookie,
                             const uint8_t* message, size_t length);
void apply_mac2(std::vector<uint8_t>& handshake_wire,
                const std::array<uint8_t, 16>& cookie);
bool verify_mac2(const uint8_t* handshake_wire, size_t wire_len,
                 const std::array<uint8_t, 16>& cookie);
std::array<uint8_t, 16> compute_peer_cookie(const std::array<uint8_t, 32>& secret,
                                            const uint8_t* addr_bytes,
                                            size_t addr_len,
                                            uint16_t port);

// Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s protocol constants.
std::array<uint8_t, 32> initial_chain_key();
std::array<uint8_t, 32> initial_chain_hash();

// ------------------------------------------------------------ Messages ----

constexpr size_t kInitiationSize = 148;
constexpr size_t kResponseSize = 92;
constexpr size_t kCookieReplySize = 64;
constexpr size_t kTransportHeaderSize = 16;
constexpr size_t kMinTransportSize = kTransportHeaderSize + kTagSize;

// WireGuard session lifecycle constants (whitepaper §6.1-6.5).
constexpr uint32_t kRekeyAfterTimeSec = 120;
constexpr uint32_t kRejectAfterTimeSec = 180;
constexpr uint32_t kZeroizeAfterTimeSec = kRejectAfterTimeSec * 3;  // 540s
constexpr uint32_t kRekeyTimeoutSec = 5;
constexpr uint32_t kRekeyMaxAgeSec = 165;
constexpr uint32_t kKeepaliveTimeoutSec = 10;
constexpr uint32_t kCookieLifetimeSec = 120;
constexpr uint32_t kMinHandshakeIntervalMs = 20;
constexpr uint64_t kRekeyAfterMessages = (1ULL << 60);

struct MessageInitiation {
    uint32_t sender_index{};
    PublicKey ephemeral{};
    std::array<uint8_t, 48> enc_static{};
    std::array<uint8_t, 28> enc_timestamp{};
    std::array<uint8_t, 16> mac1_bytes{};
    std::array<uint8_t, 16> mac2_bytes{};

    std::vector<uint8_t> marshal() const;
    static std::optional<MessageInitiation> unmarshal(const uint8_t* data,
                                                      size_t length);
};

struct MessageResponse {
    uint32_t sender_index{};
    uint32_t receiver_index{};
    PublicKey ephemeral{};
    std::array<uint8_t, 16> enc_empty{};
    std::array<uint8_t, 16> mac1_bytes{};
    std::array<uint8_t, 16> mac2_bytes{};

    std::vector<uint8_t> marshal() const;
    static std::optional<MessageResponse> unmarshal(const uint8_t* data,
                                                    size_t length);
};

struct MessageCookieReply {
    uint32_t receiver_index{};
    std::array<uint8_t, 24> nonce{};
    std::array<uint8_t, 32> encrypted_cookie{};

    std::vector<uint8_t> marshal() const;
    static std::optional<MessageCookieReply> unmarshal(const uint8_t* data,
                                                       size_t length);
};

// Creates a 64-byte Type 3 CookieReply using XChaCha20-Poly1305.
std::optional<std::vector<uint8_t>> create_cookie_reply(
    const PublicKey& responder_public,
    uint32_t receiver_index,
    const std::array<uint8_t, 16>& last_mac1,
    const std::array<uint8_t, 16>& cookie);

// Verifies and decrypts a 64-byte Type 3 CookieReply into a 16-byte cookie.
std::optional<std::array<uint8_t, 16>> consume_cookie_reply(
    const PublicKey& responder_public,
    const std::array<uint8_t, 16>& last_mac1,
    const uint8_t* reply_wire,
    size_t reply_len,
    uint32_t* out_receiver_index = nullptr);

// Fast pre-DH check: validates Type 1 framing and MAC1 before doing X25519.
bool verify_initiation_mac1(const PublicKey& responder_public,
                            const uint8_t* init_wire,
                            size_t init_len,
                            uint32_t* out_sender_index = nullptr,
                            std::array<uint8_t, 16>* out_mac1 = nullptr);

struct TransportAead;

// The transport keys derived at the end of the handshake.
struct TransportKeys {
    std::array<uint8_t, 32> send_key{};   // our direction's ChaCha key
    std::array<uint8_t, 32> recv_key{};   // the peer's direction
    uint64_t send_counter{0};
    uint64_t recv_counter{0};
    std::shared_ptr<TransportAead> aead{};

    // Initializes cached BoringSSL EVP_AEAD_CTX instances for send_key and recv_key.
    bool init_aead();
    // Securely zeroes key material and releases cached AEAD contexts.
    void cleanse();
};

// Sliding 8128-packet anti-replay window matching Linux kernel wg & wireguard-go.
class ReplayWindow {
public:
    static constexpr uint64_t kWordBits = 64;
    static constexpr uint64_t kWords = 128;
    static constexpr uint64_t kTotalBits = kWordBits * kWords;
    static constexpr uint64_t kWindowSize = kTotalBits - kWordBits;  // 8128
    static constexpr uint64_t kRejectAfterMessages = UINT64_MAX - kWindowSize - 1;

    void reset();
    // Checks if `counter` is acceptable before AEAD verification.
    bool will_accept(uint64_t counter) const;
    // Records `counter` after AEAD verification succeeds.
    void mark_accepted(uint64_t counter);

private:
    uint64_t next_{0};
    std::array<uint64_t, kWords> bitmap_{};
};

// Full Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s Initiator state.
struct InitiatorHandshake {
    uint32_t local_index{};
    PrivateKey static_private{};
    PublicKey static_public{};
    PublicKey peer_public{};
    std::array<uint8_t, 32> psk{};
    PrivateKey ephemeral_private{};
    std::array<uint8_t, 32> chaining_key{};
    std::array<uint8_t, 32> hash{};
    std::array<uint8_t, 16> last_mac1{};
};

struct CompletedSession {
    uint32_t local_index{};
    uint32_t peer_index{};
    TransportKeys keys{};
};

// Initiator step 1: builds a 148-byte Type 1 Handshake Initiation packet.
std::optional<std::vector<uint8_t>> initiate_handshake(
    const PrivateKey& local_private,
    const PublicKey& peer_public,
    const std::array<uint8_t, 32>& preshared_key,
    uint32_t local_index,
    InitiatorHandshake& out_state);

// Initiator step 2: verifies a 92-byte Type 2 Handshake Response and derives keys.
std::optional<CompletedSession> complete_handshake(
    const InitiatorHandshake& state,
    const uint8_t* response_wire,
    size_t response_len);

// Responder step 1a: verifies MAC1 on a 148-byte Type 1 packet and decrypts the
// initiator's static public key so the server can look up the peer account.
struct ParsedInitiation {
    MessageInitiation msg;
    PublicKey initiator_static;
    std::array<uint8_t, 32> chaining_key;
    std::array<uint8_t, 32> hash;
};

std::optional<ParsedInitiation> verify_and_extract_peer(
    const PrivateKey& responder_private,
    const PublicKey& responder_public,
    const uint8_t* init_wire,
    size_t init_len);

// Responder step 1b: verifies TAI64N timestamp, completes Noise IK response,
// outputs the 92-byte Type 2 packet, and derives Responder TransportKeys.
struct ResponderAccepted {
    std::vector<uint8_t> response_wire;
    std::array<uint8_t, 12> tai64n;
    CompletedSession session;
};

std::optional<ResponderAccepted> respond_handshake(
    const PrivateKey& responder_private,
    const ParsedInitiation& parsed,
    const std::array<uint8_t, 32>& preshared_key,
    const std::optional<std::array<uint8_t, 12>>& last_tai64n,
    uint32_t responder_index);

// Type 4 Transport Data packet framing:
//   [4, 0, 0, 0, receiver_index(4 LE), counter(8 LE), AEAD(padded_ip_packet)]
// Pads non-empty IP packets with zeros to a multiple of 16 bytes (up to `mtu`).
// Seals directly in-place into `out_wire` with zero temporary buffer allocations.
bool seal_transport_packet_into(
    uint32_t peer_index,
    TransportKeys& keys,
    const uint8_t* ip_packet,
    size_t ip_len,
    size_t mtu,
    std::vector<uint8_t>& out_wire);

std::optional<std::vector<uint8_t>> seal_transport_packet(
    uint32_t peer_index,
    TransportKeys& keys,
    const uint8_t* ip_packet,
    size_t ip_len,
    size_t mtu);

// Verifies counter against `replay`, opens Type 4 packet, advances `replay`,
// and writes the decrypted padded payload (empty for keepalive) to `out_plaintext`.
bool open_transport_packet(
    uint32_t expected_local_index,
    const TransportKeys& keys,
    ReplayWindow& replay,
    const uint8_t* wire,
    size_t wire_len,
    std::vector<uint8_t>& out_plaintext);

}  // namespace kerlico::wg

namespace kerlico {

struct WgPeerAccount {
    std::string email;
    std::string public_key;               // base64 32-byte X25519 public key
    std::string preshared_key;            // optional base64 32-byte PSK (all-zero if empty)
    std::vector<std::string> allowed_ips; // e.g. {"10.66.0.2/32"}
};

class WgInbound {
public:
    WgInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~WgInbound();

    bool listen(const std::string& address, uint16_t port,
                const std::string& private_key_b64, uint16_t mtu = 1420);
    bool add_user(const WgPeerAccount& peer);
    bool remove_user(const std::string& email);
    uint16_t bound_port() const;
    // Defaults to wg::kRejectAfterTimeSec (180s); exposed for deterministic expiry tests.
    void set_reject_after_seconds_for_test(uint32_t seconds);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct WgLandingConfig {
    std::string address;
    uint16_t port{};
    std::string private_key;     // client X25519 private key (base64)
    std::string peer_public_key; // server X25519 public key (base64)
    std::string preshared_key;   // optional PSK (base64)
    std::string local_ipv4{"10.66.0.2"};
    std::string local_ipv6;      // optional e.g. "fd00::2"
    uint16_t mtu{1420};
    std::array<uint8_t, 3> reserved{0, 0, 0}; // Cloudflare WARP reserved bytes if set
    std::shared_ptr<DnsResolver> dns;
};

LandFn make_wg_landing(WgLandingConfig config);

namespace wg {
using kerlico::WgInbound;
using kerlico::WgLandingConfig;
using kerlico::WgPeerAccount;
using kerlico::make_wg_landing;
}  // namespace wg

}  // namespace kerlico
