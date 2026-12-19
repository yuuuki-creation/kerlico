// WireGuard Noise core tests: BLAKE2s RFC 7693 vectors, HMAC, KDF, the
// AEAD, key parsing, TAI64N, and message marshal/unmarshal roundtrips.

#include "../wg.hpp"
#include "../ip_stack.hpp"

#include <atomic>
#undef NDEBUG
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>

using namespace kerlico::wg;

bool equal32(const std::array<uint8_t, 32>& a, const uint8_t* b) {
    return std::memcmp(a.data(), b, 32) == 0;
}

int main() {
    // BLAKE2s-256 of the empty input (RFC 7693 appendix test vector).
    auto empty_hash = blake2s(nullptr, 0);
    const uint8_t expected_empty[32] = {
        0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94, 0xe1, 0x11, 0x21, 0xd0,
        0x42, 0x35, 0x4a, 0x7c, 0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e,
        0x1b, 0x25, 0x0d, 0xfd, 0x1e, 0xd0, 0xee, 0xf9};
    assert(equal32(empty_hash, expected_empty));

    // BLAKE2s-256 of "abc".
    const char* abc = "abc";
    auto abc_hash = blake2s(reinterpret_cast<const uint8_t*>(abc), 3);
    const uint8_t expected_abc[32] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3,
        0x4e, 0xeb, 0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82};
    assert(equal32(abc_hash, expected_abc));

    // Keyed BLAKE2s with a 32-byte zero key: keylen enters the parameter
    // block, so the digest differs from the unkeyed one (RFC 7693).
    std::array<uint8_t, 32> zero_key{};
    auto keyed_zero = blake2s(reinterpret_cast<const uint8_t*>(abc), 3,
                              zero_key.data(), zero_key.size());
    const uint8_t expected_keyed_zero[32] = {
        0x4a, 0x33, 0xd5, 0x0f, 0x22, 0xe5, 0x24, 0xb0, 0x7a, 0xc2, 0xd8, 0xe2,
        0x95, 0x57, 0xbc, 0x11, 0x81, 0x0b, 0xf0, 0xd6, 0xe9, 0xc6, 0x44, 0x51,
        0xbc, 0x75, 0x68, 0x1a, 0x5c, 0x05, 0xf3, 0x29};
    assert(equal32(keyed_zero, expected_keyed_zero));
    assert(keyed_zero != abc_hash);

    // A non-zero key changes the digest.
    std::array<uint8_t, 32> some_key{};
    some_key[0] = 1;
    auto keyed = blake2s(reinterpret_cast<const uint8_t*>(abc), 3, some_key.data(),
                         some_key.size());
    assert(keyed != abc_hash);

    // HMAC-BLAKE2s over two inputs concatenates them.
    auto mac_two = hmac_blake2s(zero_key.data(), zero_key.size(),
                                reinterpret_cast<const uint8_t*>(abc), 3,
                                reinterpret_cast<const uint8_t*>("def"), 3);
    std::string joined = "abcdef";
    auto mac_one = hmac_blake2s(zero_key.data(), zero_key.size(),
                                reinterpret_cast<const uint8_t*>(joined.data()), 6);
    assert(mac_two == mac_one);

    // KDF1 deterministic.
    std::array<uint8_t, 32> material{};
    material[31] = 1;
    auto k1a = kdf1(zero_key, material.data(), material.size());
    auto k1b = kdf1(zero_key, material.data(), material.size());
    assert(k1a == k1b);
    auto k1c = kdf1(some_key, material.data(), material.size());
    assert(k1a != k1c);

    // KDF2/KDF3 produce distinct stages.
    std::array<uint8_t, 32> t0, t1, t2;
    kdf2(t0, t1, zero_key, material.data(), material.size());
    assert(t0 != t1);
    kdf3(t0, t1, t2, zero_key, material.data(), material.size());
    assert(t0 != t1 && t1 != t2);

    // X25519: public key derivation and a shared secret agree both ways.
    PrivateKey a_priv{}, b_priv{};
    a_priv.bytes[0] = 0x48;
    b_priv.bytes[0] = 0x91;
    auto a_pub = public_of(a_priv);
    auto b_pub = public_of(b_priv);
    auto s1 = x25519(a_priv, b_pub);
    auto s2 = x25519(b_priv, a_pub);
    assert(s1.has_value() && s2.has_value() && *s1 == *s2);

    // Key base64 roundtrip.
    auto encoded = encode_key_b64(a_priv.bytes);
    auto decoded = parse_key_b64(encoded);
    assert(decoded.has_value() && *decoded == a_priv.bytes);
    assert(!parse_key_b64("short").has_value());

    // AEAD roundtrip with associated data.
    std::array<uint8_t, 32> aead_key{};
    aead_key[15] = 0x99;
    std::vector<uint8_t> plain = {1, 2, 3, 4, 5};
    std::vector<uint8_t> ad = {9};
    std::vector<uint8_t> sealed, opened;
    assert(aead_seal(aead_key, plain, ad, sealed));
    assert(sealed.size() == plain.size() + 16);
    assert(aead_open(aead_key, sealed.data(), sealed.size(), ad, opened));
    assert(opened == plain);
    // Wrong AD fails.
    assert(!aead_open(aead_key, sealed.data(), sealed.size(), {8}, opened));
    // Tampering fails.
    sealed[0] ^= 1;
    assert(!aead_open(aead_key, sealed.data(), sealed.size(), ad, opened));

    // TAI64N is 12 bytes and monotone.
    auto stamp = tai64n_now();
    assert(stamp.size() == 12);

    // MAC1: 16 bytes, deterministic.
    auto m1a = mac1(zero_key, reinterpret_cast<const uint8_t*>(abc), 3);
    auto m1b = mac1(zero_key, reinterpret_cast<const uint8_t*>(abc), 3);
    assert(m1a == m1b);
    assert(m1a != mac1(some_key, reinterpret_cast<const uint8_t*>(abc), 3));

    // Message marshal/unmarshal roundtrips.
    MessageInitiation init;
    init.sender_index = 0xDEADBEEF;
    init.ephemeral.bytes[7] = 5;
    init.enc_static[0] = 1;
    init.enc_timestamp[27] = 2;
    init.mac1_bytes[3] = 3;
    auto init_wire = init.marshal();
    assert(init_wire.size() == kInitiationSize);
    auto init_back = MessageInitiation::unmarshal(init_wire.data(), init_wire.size());
    assert(init_back.has_value());
    assert(init_back->sender_index == init.sender_index);
    assert(init_back->ephemeral.bytes == init.ephemeral.bytes);
    assert(init_back->enc_static == init.enc_static);
    assert(init_back->enc_timestamp == init.enc_timestamp);
    assert(init_back->mac1_bytes == init.mac1_bytes);

    MessageResponse resp;
    resp.sender_index = 1;
    resp.receiver_index = 0x12345678;
    resp.ephemeral.bytes[0] = 9;
    resp.enc_empty[15] = 7;
    auto resp_wire = resp.marshal();
    assert(resp_wire.size() == kResponseSize);
    auto resp_back = MessageResponse::unmarshal(resp_wire.data(), resp_wire.size());
    assert(resp_back.has_value());
    assert(resp_back->sender_index == resp.sender_index);
    assert(resp_back->receiver_index == resp.receiver_index);
    assert(resp_back->ephemeral.bytes == resp.ephemeral.bytes);

    // Wrong type/length rejected.
    assert(!MessageInitiation::unmarshal(resp_wire.data(), resp_wire.size()).has_value());
    assert(!MessageResponse::unmarshal(init_wire.data(), init_wire.size()).has_value());

    // Official WireGuard Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s initial constants
    // (verified against wireguard-go and boringtun).
    const uint8_t expected_init_ck[32] = {
        96,  226, 109, 174, 243, 39,  239, 192, 46,  195, 53,
        226, 160, 37,  210, 208, 22,  235, 66,  6,   248, 114,
        119, 245, 45,  56,  209, 152, 139, 120, 205, 54};
    const uint8_t expected_init_hash[32] = {
        34,  17,  179, 97,  8,   26,  197, 102, 105, 18,  67,
        219, 69,  138, 213, 50,  45,  156, 108, 102, 34,  147,
        232, 183, 14,  225, 156, 101, 186, 7,   158, 243};
    assert(equal32(initial_chain_key(), expected_init_ck));
    assert(equal32(initial_chain_hash(), expected_init_hash));

    // Full Noise_IKpsk2 handshake + Type 4 transport roundtrip + replay check.
    std::array<uint8_t, 32> psk{};
    psk[0] = 0x55;
    InitiatorHandshake hs_state{};
    auto hs_init = initiate_handshake(a_priv, b_pub, psk, 0x11223344u, hs_state);
    assert(hs_init.has_value() && hs_init->size() == kInitiationSize);

    auto parsed_init = verify_and_extract_peer(b_priv, b_pub, hs_init->data(), hs_init->size());
    assert(parsed_init.has_value());
    assert(parsed_init->initiator_static == a_pub);

    auto accepted = respond_handshake(b_priv, *parsed_init, psk, std::nullopt, 0xAABBCCDDu);
    assert(accepted.has_value() && accepted->response_wire.size() == kResponseSize);

    // Replayed TAI64N timestamp must be rejected.
    assert(!respond_handshake(b_priv, *parsed_init, psk, accepted->tai64n, 0xAABBCCEEu).has_value());

    // Wrong PSK must fail handshake completion on initiator.
    InitiatorHandshake bad_psk_state = hs_state;
    bad_psk_state.psk[0] ^= 0xFF;
    assert(!complete_handshake(bad_psk_state,
                               accepted->response_wire.data(),
                               accepted->response_wire.size()).has_value());

    auto init_sess = complete_handshake(hs_state,
                                        accepted->response_wire.data(),
                                        accepted->response_wire.size());
    assert(init_sess.has_value());
    assert(init_sess->peer_index == 0xAABBCCDDu);
    assert(init_sess->keys.send_key == accepted->session.keys.recv_key);
    assert(init_sess->keys.recv_key == accepted->session.keys.send_key);

    // Type 4 Transport Data seal/open + 8128-packet replay window check.
    ReplayWindow resp_replay{};
    std::vector<uint8_t> sample_ip(20, 0x45);
    auto t4 = seal_transport_packet(init_sess->peer_index, init_sess->keys,
                                    sample_ip.data(), sample_ip.size(), 1420);
    assert(t4.has_value() && (*t4)[0] == 4);
    std::vector<uint8_t> dec_ip;
    assert(open_transport_packet(accepted->session.local_index,
                                 accepted->session.keys, resp_replay,
                                 t4->data(), t4->size(), dec_ip));
    assert(dec_ip.size() == 32);  // 20-byte IP packet padded to 32-byte multiple of 16
    assert(std::memcmp(dec_ip.data(), sample_ip.data(), 20) == 0);
    // Exact replay rejected!
    assert(!open_transport_packet(accepted->session.local_index,
                                  accepted->session.keys, resp_replay,
                                  t4->data(), t4->size(), dec_ip));

    // Verify in-place seal_transport_packet_into + cached EVP_AEAD_CTX + buffer reuse.
    assert(init_sess->keys.aead != nullptr);
    assert(accepted->session.keys.aead != nullptr);
    std::vector<uint8_t> reusable_wire;
    reusable_wire.reserve(2048);
    const void* initial_wire_ptr = reusable_wire.data();
    std::vector<uint8_t> reusable_plain;
    reusable_plain.reserve(2048);
    const void* initial_plain_ptr = reusable_plain.data();
    for (size_t plen : {size_t(0), size_t(20), size_t(63), size_t(511), size_t(1380)}) {
        std::vector<uint8_t> pkt_in(plen);
        for (size_t i = 0; i < plen; ++i) pkt_in[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFFu);
        assert(seal_transport_packet_into(init_sess->peer_index, init_sess->keys,
                                          pkt_in.data(), pkt_in.size(), 1420, reusable_wire));
        assert(reusable_wire.data() == initial_wire_ptr);
        assert(open_transport_packet(accepted->session.local_index,
                                     accepted->session.keys, resp_replay,
                                     reusable_wire.data(), reusable_wire.size(), reusable_plain));
        assert(reusable_plain.data() == initial_plain_ptr);
        if (plen == 0) {
            assert(reusable_plain.empty());
        } else {
            assert(reusable_plain.size() >= plen);
            assert(std::memcmp(reusable_plain.data(), pkt_in.data(), plen) == 0);
        }
    }

    // Verify 64-bit IPv4/IPv6 checksum & single-allocation UDP packet builder across odd/even sizes.
    auto ref_csum = [](const uint8_t* buf, size_t len, uint32_t sum = 0) -> uint16_t {
        for (size_t i = 0; i + 1 < len; i += 2) {
            sum += (uint32_t(buf[i]) << 8) | uint32_t(buf[i + 1]);
        }
        if (len & 1u) sum += uint32_t(buf[len - 1]) << 8;
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum & 0xFFFFu);
    };
    auto v4_src = *stack::IpAddr::parse("10.66.0.2");
    auto v4_dst = *stack::IpAddr::parse("198.51.100.7");
    auto v6_src = *stack::IpAddr::parse("fd00::2");
    auto v6_dst = *stack::IpAddr::parse("2001:db8::99");
    std::vector<uint8_t> raw_pay(300);
    for (size_t i = 0; i < raw_pay.size(); ++i) raw_pay[i] = static_cast<uint8_t>(0xFFu - (i % 251));
    for (size_t len : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(7),
                       size_t(8), size_t(15), size_t(31), size_t(32), size_t(33),
                       size_t(63), size_t(64), size_t(65), size_t(199)}) {
        // Test unaligned pointer offset (+1) as well.
        const uint8_t* p = raw_pay.data() + 1;
        auto p4 = stack::build_udp_ip_packet(v4_src, 12345, v4_dst, 53, p, len, 0x4242);
        assert(p4.size() == 28 + len);
        assert(ref_csum(p4.data(), 20) == 0);
        uint32_t ph4 = (uint32_t(p4[12]) << 8 | p4[13]) + (uint32_t(p4[14]) << 8 | p4[15]) +
                       (uint32_t(p4[16]) << 8 | p4[17]) + (uint32_t(p4[18]) << 8 | p4[19]) +
                       17u + static_cast<uint32_t>(8 + len);
        assert(ref_csum(p4.data() + 20, 8 + len, ph4) == 0);

        auto p6 = stack::build_udp_ip_packet(v6_src, 54321, v6_dst, 443, p, len, 1);
        assert(p6.size() == 48 + len);
        uint32_t ph6 = 17u + static_cast<uint32_t>(8 + len);
        for (size_t i = 8; i < 40; i += 2) ph6 += (uint32_t(p6[i]) << 8) | p6[i + 1];
        assert(ref_csum(p6.data() + 40, 8 + len, ph6) == 0);
    }

    // -----------------------------------------------------------------------
    // Regression tests: TAI64N whitening + monotonicity (WireGuard §5.4.2)
    // -----------------------------------------------------------------------
    {
        auto prev = tai64n_now();
        for (int i = 0; i < 100; ++i) {
            auto cur = tai64n_now();
            uint32_t nanos = (uint32_t(cur[8]) << 24) | (uint32_t(cur[9]) << 16) |
                             (uint32_t(cur[10]) << 8) | uint32_t(cur[11]);
            assert((nanos & ((1u << 24) - 1u)) == 0);
            assert(nanos < 1'000'000'000u);
            assert(std::memcmp(cur.data(), prev.data(), 12) > 0);
            prev = cur;
        }
    }

    // -----------------------------------------------------------------------
    // Regression tests: Type 3 CookieReply roundtrip & MAC2 (WireGuard §5.4.7)
    // -----------------------------------------------------------------------
    {
        InitiatorHandshake c_hs{};
        auto c_init = initiate_handshake(a_priv, b_pub, psk, 0xCAFEBABEu, c_hs);
        assert(c_init.has_value() && c_init->size() == kInitiationSize);

        uint32_t parsed_sender = 0;
        std::array<uint8_t, 16> parsed_mac1{};
        assert(verify_initiation_mac1(b_pub, c_init->data(), c_init->size(),
                                      &parsed_sender, &parsed_mac1));
        assert(parsed_sender == 0xCAFEBABEu);
        assert(parsed_mac1 == c_hs.last_mac1);

        std::array<uint8_t, 32> secret{};
        for (size_t i = 0; i < secret.size(); ++i) secret[i] = static_cast<uint8_t>(i + 0x11);
        const uint8_t peer_ip[4] = {203, 0, 113, 42};
        auto cookie = compute_peer_cookie(secret, peer_ip, 4, 51820);

        auto reply_wire = create_cookie_reply(b_pub, parsed_sender, parsed_mac1, cookie);
        assert(reply_wire.has_value() && reply_wire->size() == kCookieReplySize);

        uint32_t rx_idx = 0;
        auto dec_cookie = consume_cookie_reply(b_pub, c_hs.last_mac1,
                                               reply_wire->data(), reply_wire->size(), &rx_idx);
        assert(dec_cookie.has_value());
        assert(rx_idx == 0xCAFEBABEu);
        assert(*dec_cookie == cookie);

        // Wrong last_mac1 AAD must fail XChaCha20-Poly1305 authentication.
        auto bad_mac1 = c_hs.last_mac1;
        bad_mac1[0] ^= 0x01;
        assert(!consume_cookie_reply(b_pub, bad_mac1, reply_wire->data(),
                                     reply_wire->size()).has_value());

        // MAC2 attachment & verification.
        assert(!verify_mac2(c_init->data(), c_init->size(), cookie));
        apply_mac2(*c_init, *dec_cookie);
        assert(verify_mac2(c_init->data(), c_init->size(), cookie));
        auto wrong_cookie = cookie;
        wrong_cookie[15] ^= 0x80;
        assert(!verify_mac2(c_init->data(), c_init->size(), wrong_cookie));
    }

    // -----------------------------------------------------------------------
    // Regression tests: Shared UserSpaceStack (P0-14)
    // -----------------------------------------------------------------------
    auto read_be32 = [](const uint8_t* p) -> uint32_t {
        return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
               (uint32_t(p[2]) << 8) | uint32_t(p[3]);
    };
    auto read_be16 = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
    };

    // 1. IPv6 MTU = 576 must NOT trigger std::clamp UB (max_mss = 516 < 536).
    {
        std::vector<std::vector<uint8_t>> sent_v6;
        stack::UserSpaceStack st6(
            576,
            [&](uint64_t, std::vector<uint8_t> pkt) { sent_v6.push_back(std::move(pkt)); },
            [](uint64_t, kerlico::Destination, std::shared_ptr<stack::TunnelStream>) {});
        auto syn6 = stack::build_tcp_ip_packet(
            v6_src, 40001, v6_dst, 443, 1000, 0, 0x02 /*SYN*/, 65535,
            {2, 4, 0x05, 0xA0}, nullptr, 0, 1);
        st6.receive_ip_packet(1, syn6.data(), syn6.size());
        assert(sent_v6.size() == 1);
        assert(sent_v6[0].size() >= 40 + 24);
        const uint8_t* tcp = sent_v6[0].data() + 40;
        assert(tcp[13] == 0x12);  // SYN|ACK
        assert(tcp[20] == 2 && tcp[21] == 4);
        uint16_t synack_mss = read_be16(tcp + 22);
        assert(synack_mss == 516);
    }

    // 2. SYN flood: SYN without ACK does NOT spawn Outbound flow; per-peer cap = 512.
    {
        std::atomic<int> flows_spawned{0};
        std::vector<std::vector<uint8_t>> sent_pkts;
        std::shared_ptr<stack::TunnelStream> captured_stream;
        stack::UserSpaceStack syn_stack(
            1420,
            [&](uint64_t, std::vector<uint8_t> pkt) { sent_pkts.push_back(std::move(pkt)); },
            [&](uint64_t, kerlico::Destination, std::shared_ptr<stack::TunnelStream> s) {
                ++flows_spawned;
                captured_stream = std::move(s);
            });

        // Send 520 SYNs from peer 1: capped at 512, 0 flows spawned!
        for (uint16_t p = 10000; p < 10520; ++p) {
            auto syn = stack::build_tcp_ip_packet(
                v4_src, p, v4_dst, 80, 5000 + p, 0, 0x02, 65535, {}, nullptr, 0, p);
            syn_stack.receive_ip_packet(1, syn.data(), syn.size());
        }
        assert(flows_spawned.load() == 0);
        assert(syn_stack.active_tcp_count() == stack::UserSpaceStack::kMaxPerPeerTcpConns);

        // Peer 2 is NOT starved by peer 1 hitting its per-peer cap.
        auto syn_p2 = stack::build_tcp_ip_packet(
            v4_src, 20001, v4_dst, 80, 7777, 0, 0x02, 65535, {}, nullptr, 0, 1);
        syn_stack.receive_ip_packet(2, syn_p2.data(), syn_p2.size());
        assert(syn_stack.active_tcp_count() == stack::UserSpaceStack::kMaxPerPeerTcpConns + 1);
        assert(flows_spawned.load() == 0);

        // Complete 3-way handshake for peer 2 -> NOW flows_spawned becomes 1!
        const auto& sa = sent_pkts.back();
        uint32_t srv_iss = read_be32(sa.data() + 20 + 4);
        auto ack_p2 = stack::build_tcp_ip_packet(
            v4_src, 20001, v4_dst, 80, 7778, srv_iss + 1, 0x10, 65535, {}, nullptr, 0, 2);
        syn_stack.receive_ip_packet(2, ack_p2.data(), ack_p2.size());
        assert(flows_spawned.load() == 1);
        assert(captured_stream != nullptr);

        // Verify read_sniff timeout (-1) and immediate data read (>0).
        uint8_t sniff_buf[64];
        assert(captured_stream->read_sniff(sniff_buf, sizeof(sniff_buf), 15) == -1);
        const char* hello = "GET / HTTP/1.1\r\n";
        auto data_p2 = stack::build_tcp_ip_packet(
            v4_src, 20001, v4_dst, 80, 7778, srv_iss + 1, 0x18, 65535, {},
            reinterpret_cast<const uint8_t*>(hello), std::strlen(hello), 3);
        syn_stack.receive_ip_packet(2, data_p2.data(), data_p2.size());
        int64_t got_sniff = captured_stream->read_sniff(sniff_buf, sizeof(sniff_buf), 50);
        assert(got_sniff == static_cast<int64_t>(std::strlen(hello)));
        assert(std::memcmp(sniff_buf, hello, std::strlen(hello)) == 0);

        // Unacked SynReceived entries from peer 1 are pruned after 10s timeout.
        syn_stack.tick_at(std::chrono::steady_clock::now() + std::chrono::seconds(11));
        assert(syn_stack.active_tcp_count() == 1);  // Only peer 2's established flow remains!
    }

    // 3. Zero-window persist probe survives past 8 probes (15.8s) without aborting,
    //    and resumes cleanly when peer window opens.
    {
        std::mutex pkt_mu;
        std::vector<std::vector<uint8_t>> tx_pkts;
        std::shared_ptr<stack::TunnelStream> srv_stream;
        stack::UserSpaceStack zw_stack(
            1420,
            [&](uint64_t, std::vector<uint8_t> pkt) {
                std::lock_guard<std::mutex> lk(pkt_mu);
                tx_pkts.push_back(std::move(pkt));
            },
            [&](uint64_t, kerlico::Destination, std::shared_ptr<stack::TunnelStream> s) {
                srv_stream = std::move(s);
            });

        auto syn = stack::build_tcp_ip_packet(
            v4_src, 31000, v4_dst, 9000, 100, 0, 0x02, 65535, {}, nullptr, 0, 1);
        zw_stack.receive_ip_packet(1, syn.data(), syn.size());
        uint32_t srv_iss = read_be32(tx_pkts[0].data() + 20 + 4);
        // Complete handshake advertising window = 0!
        auto ack0 = stack::build_tcp_ip_packet(
            v4_src, 31000, v4_dst, 9000, 101, srv_iss + 1, 0x10, 0, {}, nullptr, 0, 2);
        zw_stack.receive_ip_packet(1, ack0.data(), ack0.size());
        assert(srv_stream != nullptr);

        std::vector<uint8_t> out_data(100, 0x42);
        std::atomic<bool> write_done{false};
        std::atomic<bool> write_failed{false};
        std::thread writer([&]() {
            try {
                size_t w = srv_stream->write(out_data.data(), out_data.size());
                assert(w == out_data.size());
                write_done.store(true);
            } catch (...) {
                write_failed.store(true);
            }
        });

        // Wait for initial 1-byte probe packet.
        for (int i = 0; i < 100; ++i) {
            {
                std::lock_guard<std::mutex> lk(pkt_mu);
                if (tx_pkts.size() >= 2) break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }

        // Advance synthetic clock across 12 persist intervals (~55 seconds, well past 15.8s).
        auto t = std::chrono::steady_clock::now();
        for (int step = 0; step < 12; ++step) {
            t += std::chrono::milliseconds(5100);
            zw_stack.tick_at(t);
        }
        assert(!write_failed.load());
        assert(!write_done.load());
        assert(zw_stack.active_tcp_count() == 1);
        {
            std::lock_guard<std::mutex> lk(pkt_mu);
            size_t probe_count = 0;
            for (size_t i = 1; i < tx_pkts.size(); ++i) {
                const uint8_t* tcp = tx_pkts[i].data() + 20;
                assert((tcp[13] & 0x04) == 0);  // No RST!
                size_t tcp_hdr = static_cast<size_t>(tcp[12] >> 4) * 4;
                size_t plen = tx_pkts[i].size() - 20 - tcp_hdr;
                if (plen == 1) ++probe_count;
            }
            assert(probe_count >= 10);
        }

        // Peer opens window back up and ACKs the 1 probe byte.
        auto open_ack = stack::build_tcp_ip_packet(
            v4_src, 31000, v4_dst, 9000, 101, srv_iss + 2, 0x10, 65535, {}, nullptr, 0, 3);
        zw_stack.receive_ip_packet(1, open_ack.data(), open_ack.size());
        writer.join();
        assert(write_done.load() && !write_failed.load());
    }

    // 4. Stale ACK must not shrink peer_wnd_ (SND.WL1 / SND.WL2) & initial RTO >= 1000ms.
    {
        std::vector<std::vector<uint8_t>> tx_pkts;
        std::shared_ptr<stack::TunnelStream> srv_stream;
        stack::UserSpaceStack wl_stack(
            1420,
            [&](uint64_t, std::vector<uint8_t> pkt) { tx_pkts.push_back(std::move(pkt)); },
            [&](uint64_t, kerlico::Destination, std::shared_ptr<stack::TunnelStream> s) {
                srv_stream = std::move(s);
            });

        auto syn = stack::build_tcp_ip_packet(
            v4_src, 32000, v4_dst, 9001, 500, 0, 0x02, 65535, {}, nullptr, 0, 1);
        wl_stack.receive_ip_packet(1, syn.data(), syn.size());
        assert(tx_pkts.size() == 1);
        uint32_t srv_iss = read_be32(tx_pkts[0].data() + 20 + 4);

        // Verify RFC 6298 initial RTO = 1000ms: no spurious SYN+ACK retransmit at +300ms,
        // and retransmits cleanly after +1050ms.
        auto t0 = std::chrono::steady_clock::now();
        wl_stack.tick_at(t0 + std::chrono::milliseconds(300));
        assert(tx_pkts.size() == 1);  // No spurious retransmit at 300ms!
        wl_stack.tick_at(t0 + std::chrono::milliseconds(1050));
        assert(tx_pkts.size() == 2);  // Retransmitted after 1000ms initial RTO.

        auto ack = stack::build_tcp_ip_packet(
            v4_src, 32000, v4_dst, 9001, 501, srv_iss + 1, 0x10, 65535, {}, nullptr, 0, 2);
        wl_stack.receive_ip_packet(1, ack.data(), ack.size());
        assert(srv_stream != nullptr);

        // Send 100 bytes.
        std::vector<uint8_t> b1(100, 0x11);
        size_t before_data = tx_pkts.size();
        assert(srv_stream->write(b1.data(), b1.size()) == 100);
        assert(tx_pkts.size() == before_data + 1);

        // Newer ACK acknowledging all 100 bytes with full window.
        auto newer_ack = stack::build_tcp_ip_packet(
            v4_src, 32000, v4_dst, 9001, 501, srv_iss + 101, 0x10, 65535, {}, nullptr, 0, 3);
        wl_stack.receive_ip_packet(1, newer_ack.data(), newer_ack.size());

        // Stale out-of-order ACK with older ack number (srv_iss + 51) and window = 0!
        auto stale_ack = stack::build_tcp_ip_packet(
            v4_src, 32000, v4_dst, 9001, 501, srv_iss + 51, 0x10, 0, {}, nullptr, 0, 4);
        wl_stack.receive_ip_packet(1, stale_ack.data(), stale_ack.size());

        // Next 100-byte write must succeed immediately (window NOT overwritten with 0!).
        size_t before_b2 = tx_pkts.size();
        assert(srv_stream->write(b1.data(), b1.size()) == 100);
        assert(tx_pkts.size() == before_b2 + 1);
    }

    std::printf("wireguard noise core tests ok\n");
    return 0;
}
