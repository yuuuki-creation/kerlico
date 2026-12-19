// OpenVPN packet-layer tests against the official ssl_pkt.c layouts:
// opcode/key-id packing, the reliable ACK block, session ids, the server
// HARD_RESET_V2 body, and TCP stream framing.

#include "../openvpn.hpp"
#include "../ip_stack.hpp"

#undef NDEBUG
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

    // Zero-allocation `seal_tcp_frame` & reusable `open(..., rx_plain_buf)` verification.
    std::array<uint8_t, 256> key_mat{};
    for (size_t i = 0; i < key_mat.size(); ++i) key_mat[i] = static_cast<uint8_t>(i ^ 0x5Au);
    DataChannelCipher srv_tx, cli_rx, srv_ref;
    assert(srv_tx.init(DataCipherKind::Aes256Gcm, key_mat, true, 0, 7));
    assert(srv_ref.init(DataCipherKind::Aes256Gcm, key_mat, true, 0, 7));
    assert(cli_rx.init(DataCipherKind::Aes256Gcm, key_mat, false, 0, 7));

    std::vector<uint8_t> tx_wire_buf;
    tx_wire_buf.reserve(2048);
    const void* tx_ptr = tx_wire_buf.data();
    std::vector<uint8_t> rx_plain_buf;
    rx_plain_buf.reserve(2048);
    const void* rx_ptr = rx_plain_buf.data();

    for (size_t plen : {size_t(0), size_t(16), size_t(61), size_t(513), size_t(1400)}) {
        std::vector<uint8_t> msg(plen);
        for (size_t i = 0; i < plen; ++i) msg[i] = static_cast<uint8_t>((i * 19 + 3) & 0xFFu);

        assert(srv_tx.seal_tcp_frame(msg.data(), msg.size(), tx_wire_buf));
        assert(tx_wire_buf.data() == tx_ptr);

        auto ref_sealed = srv_ref.seal(msg.data(), msg.size());
        assert(ref_sealed.has_value());
        auto ref_wire = frame_tcp_packet(ref_sealed->data(), ref_sealed->size());
        assert(tx_wire_buf == ref_wire);

        size_t f_len = (size_t(tx_wire_buf[0]) << 8) | size_t(tx_wire_buf[1]);
        assert(2 + f_len == tx_wire_buf.size());
        assert(cli_rx.open(tx_wire_buf.data() + 2, f_len, rx_plain_buf));
        assert(rx_plain_buf.data() == rx_ptr);
        assert(rx_plain_buf == msg);
    }

    // Verify 64-bit IPv4/IPv6 checksum & single-allocation TCP/UDP packet builders.
    auto ref_csum = [](const uint8_t* buf, size_t len, uint32_t sum = 0) -> uint16_t {
        for (size_t i = 0; i + 1 < len; i += 2) {
            sum += (uint32_t(buf[i]) << 8) | uint32_t(buf[i + 1]);
        }
        if (len & 1u) sum += uint32_t(buf[len - 1]) << 8;
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum & 0xFFFFu);
    };
    auto v4_a = *stack::IpAddr::parse("10.8.0.1");
    auto v4_b = *stack::IpAddr::parse("10.8.0.2");
    auto v6_a = *stack::IpAddr::parse("fd08::1");
    auto v6_b = *stack::IpAddr::parse("fd08::2");
    std::vector<uint8_t> raw_pay(300);
    for (size_t i = 0; i < raw_pay.size(); ++i) raw_pay[i] = static_cast<uint8_t>((i * 41 + 0xFFu) & 0xFFu);
    for (size_t len : {size_t(0), size_t(1), size_t(3), size_t(8), size_t(31),
                       size_t(32), size_t(33), size_t(127), size_t(201)}) {
        const uint8_t* p = raw_pay.data() + 1;
        auto t4 = stack::build_tcp_ip_packet(v4_a, 80, v4_b, 50000, 0x11223344u, 0x55667788u,
                                             0x18, 65535, {2, 4, 0x05, 0x50, 3, 3, 2}, p, len, 99);
        assert(t4.size() == 20 + 28 + len);
        assert(ref_csum(t4.data(), 20) == 0);
        uint32_t ph4 = (uint32_t(t4[12]) << 8 | t4[13]) + (uint32_t(t4[14]) << 8 | t4[15]) +
                       (uint32_t(t4[16]) << 8 | t4[17]) + (uint32_t(t4[18]) << 8 | t4[19]) +
                       6u + static_cast<uint32_t>(28 + len);
        assert(ref_csum(t4.data() + 20, 28 + len, ph4) == 0);

        auto t6 = stack::build_tcp_ip_packet(v6_a, 443, v6_b, 50001, 1, 2,
                                             0x10, 32768, {}, p, len, 100);
        assert(t6.size() == 40 + 20 + len);
        uint32_t ph6 = 6u + static_cast<uint32_t>(20 + len);
        for (size_t i = 8; i < 40; i += 2) ph6 += (uint32_t(t6[i]) << 8) | t6[i + 1];
        assert(ref_csum(t6.data() + 40, 20 + len, ph6) == 0);
    }

    std::printf("openvpn packet layer tests ok\n");
    return 0;
}
