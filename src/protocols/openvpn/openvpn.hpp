#pragma once

/// OpenVPN TCP-carrier protocol core, following OpenVPN's official
/// src/openvpn/ssl_pkt.{h,c} and reliable.h:
///
///   Packet: opcode(5 bits) | key_id(3 bits) as the first byte, then
///   for reliable control messages:
///     ack_len(1) [ack ids...] [remote_sid(8)] msg_id(4) payload...
///   P_ACK_V1: ack_len(1) [ids] [remote_sid] msg_id(4)
///   P_DATA_V2: peer-id TLV framing (28 bits) then the AEAD ciphertext.
///
///   TCP framing: every packet is prefixed with a 16-bit length.
///   HARD_RESET_V2 (server): ack_len=1, ack=0, remote sid, pid 0.
///   Session ids are 8 bytes; packet ids big-endian 32-bit.

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::openvpn {

constexpr size_t kSessionIdSize = 8;
constexpr uint8_t kOpcodeShift = 3;
constexpr uint8_t kKeyIdMask = 0x07;
constexpr size_t kReliableAckSize = 8;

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

// The reliability-layer header of a control packet.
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

// Builds the server HARD_RESET_V2 body (without the outer opcode byte).
std::vector<uint8_t> hard_reset_server_v2(
    const std::array<uint8_t, kSessionIdSize>& remote_sid);

// Builds a pure P_ACK_V1 body.
std::vector<uint8_t> ack_v1(const std::vector<uint32_t>& acks,
                            const std::array<uint8_t, kSessionIdSize>& remote_sid,
                            uint32_t message_id);

// TCP stream framing: a 16-bit big-endian length prefix per packet.
// Splits a stream; `offset` advances past any complete packets found.
std::optional<std::vector<std::vector<uint8_t>>> split_tcp_frames(
    const uint8_t* data, size_t length, size_t& offset);

}  // namespace kerlico::openvpn
