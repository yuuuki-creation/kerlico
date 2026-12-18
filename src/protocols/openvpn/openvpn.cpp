#include "openvpn.hpp"

namespace kerlico::openvpn {

namespace {

void write_u32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(uint8_t(value >> 24));
    out.push_back(uint8_t(value >> 16));
    out.push_back(uint8_t(value >> 8));
    out.push_back(uint8_t(value));
}

std::optional<uint32_t> read_u32(const uint8_t* data, size_t length, size_t& at) {
    if (at + 4 > length) return std::nullopt;
    uint32_t value = (uint32_t(data[at]) << 24) | (uint32_t(data[at + 1]) << 16) |
                     (uint32_t(data[at + 2]) << 8) | data[at + 3];
    at += 4;
    return value;
}

}  // namespace

std::vector<uint8_t> ControlHeader::marshal() const {
    std::vector<uint8_t> out;
    out.reserve(1 + 1 + kReliableAckSize * 4 + kSessionIdSize + 4 + payload.size());
    out.push_back(uint8_t((opcode << kOpcodeShift) | (key_id & kKeyIdMask)));
    out.push_back(uint8_t(acks.size()));
    for (uint32_t ack : acks) write_u32(out, ack);
    // The ack block's session id: present iff there are acks (read_control_auth).
    if (!acks.empty()) {
        out.insert(out.end(), ack_sid.begin(), ack_sid.end());
    }
    write_u32(out, message_id);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::optional<ControlHeader> ControlHeader::unmarshal(const uint8_t* data,
                                                      size_t length) {
    if (length < 2) return std::nullopt;
    ControlHeader header;
    header.opcode = data[0] >> kOpcodeShift;
    header.key_id = data[0] & kKeyIdMask;
    size_t at = 1;
    uint8_t ack_count = data[at++];
    if (ack_count > kReliableAckSize) return std::nullopt;
    for (uint8_t i = 0; i < ack_count; ++i) {
        auto ack = read_u32(data, length, at);
        if (!ack.has_value()) return std::nullopt;
        header.acks.push_back(*ack);
    }
    if (ack_count > 0) {
        if (at + kSessionIdSize > length) return std::nullopt;
        std::memcpy(header.ack_sid.data(), data + at, kSessionIdSize);
        header.remote_sid = header.ack_sid;  // one sid: the acked peer's
        at += kSessionIdSize;
    }
    auto message_id = read_u32(data, length, at);
    if (!message_id.has_value()) return std::nullopt;
    header.message_id = *message_id;
    header.payload.assign(data + at, data + length);
    return header;
}

std::vector<uint8_t> hard_reset_server_v2(
    const std::array<uint8_t, kSessionIdSize>& remote_sid) {
    // From tls_reset_standalone: ack_len=1, ack=0, remote sid, pid=0.
    std::vector<uint8_t> out;
    out.push_back(uint8_t(ControlHardResetServerV2 << kOpcodeShift));
    out.push_back(1);  // ack length
    write_u32(out, 0);
    out.insert(out.end(), remote_sid.begin(), remote_sid.end());
    write_u32(out, 0);
    return out;
}

std::vector<uint8_t> ack_v1(const std::vector<uint32_t>& acks,
                            const std::array<uint8_t, kSessionIdSize>& remote_sid,
                            uint32_t message_id) {
    ControlHeader header;
    header.opcode = AckV1;
    header.acks = acks;
    header.ack_sid = remote_sid;
    header.remote_sid = remote_sid;
    header.message_id = message_id;
    return header.marshal();
}

std::optional<std::vector<std::vector<uint8_t>>> split_tcp_frames(
    const uint8_t* data, size_t length, size_t& offset) {
    std::vector<std::vector<uint8_t>> frames;
    while (offset + 2 <= length) {
        size_t frame_length = (size_t(data[offset]) << 8) | data[offset + 1];
        if (frame_length == 0) return std::nullopt;
        if (offset + 2 + frame_length > length) break;
        frames.emplace_back(data + offset + 2, data + offset + 2 + frame_length);
        offset += 2 + frame_length;
    }
    return frames;
}

}  // namespace kerlico::openvpn
