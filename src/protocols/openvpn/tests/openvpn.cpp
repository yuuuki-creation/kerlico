// OpenVPN packet-layer tests against the official ssl_pkt.c layouts:
// opcode/key-id packing, the reliable ACK block, session ids, the server
// HARD_RESET_V2 body, and TCP stream framing.

#include "../openvpn.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::openvpn;

int main() {
    // Opcode/key-id packing.
    ControlHeader header;
    header.opcode = ControlV1;
    header.key_id = 3;
    header.remote_sid = {1, 2, 3, 4, 5, 6, 7, 8};
    header.message_id = 7;
    header.payload = {0xAA, 0xBB};
    auto wire = header.marshal();
    auto back = ControlHeader::unmarshal(wire.data(), wire.size());
    assert(back.has_value());
    assert(back->opcode == ControlV1 && back->key_id == 3);
    assert(back->message_id == 7);
    assert(back->payload == header.payload);
    assert(back->acks.empty());

    // Ack block: multiple ids carry the remote sid once after them.
    ControlHeader acking;
    acking.opcode = AckV1;
    acking.acks = {1, 2, 3};
    acking.ack_sid = {9, 9, 9, 9, 9, 9, 9, 9};
    acking.remote_sid = {1, 1, 1, 1, 1, 1, 1, 1};
    acking.message_id = 4;
    wire = acking.marshal();
    back = ControlHeader::unmarshal(wire.data(), wire.size());
    assert(back.has_value());
    assert(back->acks == acking.acks);
    assert(back->ack_sid == acking.ack_sid);

    // The server HARD_RESET_V2 body layout: op, 1, ack 0, remote sid, pid 0.
    std::array<uint8_t, 8> client_sid = {0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8};
    auto reset = hard_reset_server_v2(client_sid);
    assert(reset.size() == 1 + 1 + 4 + 8 + 4);
    assert(reset[0] == uint8_t(ControlHardResetServerV2 << kOpcodeShift));
    assert(reset[1] == 1);
    assert(reset[2] == 0 && reset[3] == 0 && reset[4] == 0 && reset[5] == 0);
    assert(std::memcmp(reset.data() + 6, client_sid.data(), 8) == 0);
    // The trailing packet id is 0.
    for (size_t i = 14; i < reset.size(); ++i) assert(reset[i] == 0);
    auto reset_back = ControlHeader::unmarshal(reset.data(), reset.size());
    assert(reset_back.has_value());
    assert(reset_back->opcode == ControlHardResetServerV2);
    assert(reset_back->acks == std::vector<uint32_t>{0});
    assert(reset_back->remote_sid == client_sid);

    // P_ACK_V1 helper.
    auto ack = ack_v1({5}, client_sid, 2);
    auto ack_back = ControlHeader::unmarshal(ack.data(), ack.size());
    assert(ack_back.has_value());
    assert(ack_back->opcode == AckV1);
    assert(ack_back->acks == std::vector<uint32_t>{5});
    assert(ack_back->message_id == 2);

    // Malformed: too-short, oversized ack list.
    assert(!ControlHeader::unmarshal(nullptr, 0).has_value());
    std::vector<uint8_t> bad = {uint8_t(ControlV1 << 3), 9};
    assert(!ControlHeader::unmarshal(bad.data(), bad.size()).has_value());

    // TCP framing: 16-bit length prefix, multiple frames, partial tails.
    std::vector<uint8_t> stream;
    auto append_frame = [&](const std::vector<uint8_t>& frame) {
        stream.push_back(uint8_t(frame.size() >> 8));
        stream.push_back(uint8_t(frame.size()));
        stream.insert(stream.end(), frame.begin(), frame.end());
    };
    append_frame(reset);
    auto ack_frame = ack_v1({1}, client_sid, 3);
    append_frame(ack_frame);
    size_t offset = 0;
    auto frames = split_tcp_frames(stream.data(), stream.size(), offset);
    assert(frames.has_value() && frames->size() == 2);
    assert((*frames)[0] == reset);
    assert((*frames)[1] == ack_frame);
    assert(offset == stream.size());

    // A partial frame stays unconsumed.
    stream.push_back(0x00); stream.push_back(0x0A); stream.push_back(1);
    offset = 0;
    frames = split_tcp_frames(stream.data(), stream.size(), offset);
    assert(frames.has_value() && frames->size() == 2);  // the partial stays
    assert(offset == stream.size() - 3);

    // A zero length prefix is invalid.
    std::vector<uint8_t> zero = {0, 0};
    offset = 0;
    assert(!split_tcp_frames(zero.data(), zero.size(), offset).has_value());

    std::printf("openvpn packet layer tests ok\n");
    return 0;
}
