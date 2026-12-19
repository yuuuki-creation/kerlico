#pragma once

/// OpenVPN TCP-carrier protocol core & server inbound, following OpenVPN's
/// official src/openvpn/ssl_pkt.{h,c}, reliable.h, ssl.c, and crypto.c:
///
///   Packet: opcode(5 bits) | key_id(3 bits) as the first byte, then
///   on the wire (without tls-auth/tls-crypt):
///     sender_sid(8) ack_len(1) [ack ids...] [remote_sid(8)] [msg_id(4) payload...]
///   P_ACK_V1: sender_sid(8) ack_len(1) [ids] [remote_sid] (no msg_id)
///   P_DATA_V2: [opcode|key_id(1) | peer_id(3 BE) | pkt_id(4 BE)] (8-byte AAD)
///              || AEAD_TAG(16) || AEAD_CIPHERTEXT
///
///   TCP framing: every packet is prefixed with a 16-bit big-endian length.

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::openvpn {

constexpr size_t kSessionIdSize = 8;
constexpr uint8_t kOpcodeShift = 3;
constexpr uint8_t kKeyIdMask = 0x07;
constexpr size_t kReliableAckSize = 8;
constexpr size_t kMaxTcpFrameSize = 16 * 1024;
constexpr size_t kDataV2HeaderSize = 8;
constexpr size_t kAeadTagSize = 16;

// OpenVPN's 16-byte in-tunnel keepalive ping payload (`ping_bytes` in ping.c).
inline constexpr std::array<uint8_t, 16> kOpenVpnPingBytes = {
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
    0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
};

enum Opcode : uint8_t {
    ControlHardResetClientV1 = 1,
    ControlHardResetServerV1 = 2,
    ControlSoftResetV1 = 3,
    ControlV1 = 4,
    AckV1 = 5,
    DataV1 = 6,
    ControlHardResetClientV2 = 7,
    ControlHardResetServerV2 = 8,
    DataV2 = 9,
    ControlHardResetClientV3 = 10,
    ControlWkcV1 = 11,
    ControlV2 = 12,
    ControlWkcV2 = 13,
};

// The reliability-layer header of a control packet (standalone body layout).
struct ControlHeader {
    uint8_t opcode{};
    uint8_t key_id{};
    std::array<uint8_t, kSessionIdSize> remote_sid{};  // sender's session id
    std::vector<uint32_t> acks;                          // acked message ids
    std::array<uint8_t, kSessionIdSize> ack_sid{};      // remote sid in the ack block
    uint32_t message_id{};                              // this packet's reliable id
    std::vector<uint8_t> payload;                        // TLS ciphertext etc.

    std::vector<uint8_t> marshal() const;
    static std::optional<ControlHeader> unmarshal(const uint8_t* data, size_t length);
};

// Builds the server HARD_RESET_V2 body (standalone layout).
std::vector<uint8_t> hard_reset_server_v2(
    const std::array<uint8_t, kSessionIdSize>& remote_sid);

// Builds a pure P_ACK_V1 body (standalone layout).
std::vector<uint8_t> ack_v1(const std::vector<uint32_t>& acks,
                            const std::array<uint8_t, kSessionIdSize>& remote_sid,
                            uint32_t message_id);

// TCP stream framing: a 16-bit big-endian length prefix per packet.
// Splits a stream; `offset` advances past any complete packets found.
std::optional<std::vector<std::vector<uint8_t>>> split_tcp_frames(
    const uint8_t* data, size_t length, size_t& offset);

// Wraps a single OpenVPN packet with its 16-bit big-endian TCP length prefix.
std::vector<uint8_t> frame_tcp_packet(const uint8_t* data, size_t length);

// Full OpenVPN 2.x wire control packet (includes the 8-byte sender session ID
// immediately after `opcode|key_id`, and omits `message_id` on `P_ACK_V1`,
// matching official OpenVPN 2.x `ssl_pkt.c`).
struct WireControlPacket {
    uint8_t opcode{};
    uint8_t key_id{};
    std::array<uint8_t, kSessionIdSize> local_sid{};
    std::vector<uint32_t> acks;
    std::array<uint8_t, kSessionIdSize> ack_remote_sid{};
    std::optional<uint32_t> message_id;  // nullopt for AckV1
    std::vector<uint8_t> payload;

    std::vector<uint8_t> marshal() const;
    static std::optional<WireControlPacket> unmarshal(const uint8_t* data, size_t length);
};

// OpenVPN classic `key_method 2` TLS 1.0 PRF (`P_MD5 ^ P_SHA1`) deriving the
// 256-byte `key2` block (client_key[128] || server_key[128]) from pre_master,
// random1/random2, and client/server session IDs (`src/openvpn/ssl.c`).
std::array<uint8_t, 256> derive_keys_openvpn_prf(
    const std::array<uint8_t, 48>& client_pre_master,
    const std::array<uint8_t, 32>& client_random1,
    const std::array<uint8_t, 32>& server_random1,
    const std::array<uint8_t, 32>& client_random2,
    const std::array<uint8_t, 32>& server_random2,
    const std::array<uint8_t, kSessionIdSize>& client_sid,
    const std::array<uint8_t, kSessionIdSize>& server_sid);

enum class DataCipherKind {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
};

const char* cipher_name(DataCipherKind kind);

// OpenVPN `P_DATA_V2` AEAD data channel context (with 128-packet replay window).
class DataChannelCipher {
public:
    DataChannelCipher();
    ~DataChannelCipher();
    DataChannelCipher(const DataChannelCipher&) = delete;
    DataChannelCipher& operator=(const DataChannelCipher&) = delete;

    // Initializes send/receive AEAD contexts from a 256-byte `key2` block
    // (`material[0..128]` = client->server, `material[128..256]` = server->client).
    bool init(DataCipherKind kind,
              const std::array<uint8_t, 256>& material,
              bool is_server,
              uint8_t key_id = 0,
              uint32_t peer_id = 0);

    // Encrypts `plaintext` into a `P_DATA_V2` packet:
    //   [op|key_id(1), peer_id(3 BE), pkt_id(4 BE), tag(16), ciphertext(N)]
    bool seal_into(const uint8_t* plaintext, size_t len, std::vector<uint8_t>& out_frame);
    std::optional<std::vector<uint8_t>> seal(const uint8_t* plaintext, size_t len);

    // Encrypts `plaintext` directly into a length-prefixed OpenVPN TCP frame:
    //   [BE16(frame_len), op|key_id(1), peer_id(3 BE), pkt_id(4 BE), tag(16), ciphertext(N)]
    // into `out_wire` with zero per-packet heap allocations when `out_wire` is reused.
    bool seal_tcp_frame(const uint8_t* plaintext, size_t len, std::vector<uint8_t>& out_wire);

    // Verifies anti-replay window + AEAD tag and decrypts a `P_DATA_V2` packet into `out_plain`
    // with zero per-packet heap allocations when `out_plain` is reused.
    bool open(const uint8_t* frame, size_t frame_len, std::vector<uint8_t>& out_plain);
    std::optional<std::vector<uint8_t>> open(const uint8_t* frame, size_t frame_len);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::openvpn

namespace kerlico {

struct OpenVpnAccount {
    std::string email;
    std::string common_name;     // client certificate X.509 CN (or SHA256 fingerprint)
};

struct OpenVpnServerConfig {
    std::string ca_pem;
    std::string cert_pem;
    std::string key_pem;
    std::string subnet_v4{"10.8.0.0/24"}; // server=.1, clients=.2..
    uint16_t mtu{1400};
};

class OpenVpnInbound {
public:
    OpenVpnInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~OpenVpnInbound();

    bool listen(const std::string& address, uint16_t port,
                const OpenVpnServerConfig& config);
    bool add_user(const OpenVpnAccount& account);
    bool remove_user(const std::string& email);
    uint16_t bound_port() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

namespace openvpn {
using kerlico::OpenVpnAccount;
using kerlico::OpenVpnInbound;
using kerlico::OpenVpnServerConfig;
}  // namespace openvpn

}  // namespace kerlico
