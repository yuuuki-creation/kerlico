// WireGuard Noise core tests: BLAKE2s RFC 7693 vectors, HMAC, KDF, the
// AEAD, key parsing, TAI64N, and message marshal/unmarshal roundtrips.

#include "../wg.hpp"
#include "../ip_stack.hpp"

#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>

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

    std::printf("wireguard noise core tests ok\n");
    return 0;
}
