#include "wg.hpp"

#include <openssl/aead.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <mutex>

namespace kerlico::wg {

// ------------------------------------------------------------- X25519 -----

PublicKey public_of(const PrivateKey& private_key) {
    PrivateKey clamped = private_key;
    clamped.bytes[0] &= 248;
    clamped.bytes[31] &= 127;
    clamped.bytes[31] |= 64;
    PublicKey out;
    X25519_public_from_private(out.bytes.data(), clamped.bytes.data());
    return out;
}

std::optional<std::array<uint8_t, kKeySize>> x25519(
    const PrivateKey& private_key, const PublicKey& peer_public) {
    PrivateKey clamped = private_key;
    clamped.bytes[0] &= 248;
    clamped.bytes[31] &= 127;
    clamped.bytes[31] |= 64;
    std::array<uint8_t, 32> out{};
    if (X25519(out.data(), clamped.bytes.data(), peer_public.bytes.data()) != 1) {
        return std::nullopt;
    }
    return out;
}

namespace {

int b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

std::optional<std::array<uint8_t, kKeySize>> parse_key_b64(const std::string& text) {
    std::string trimmed;
    trimmed.reserve(text.size());
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        trimmed.push_back(c);
    }
    if (trimmed.size() == 64) {
        std::array<uint8_t, kKeySize> hex_key{};
        bool ok = true;
        for (size_t i = 0; i < 32; ++i) {
            int hi = hex_nibble(trimmed[i * 2]);
            int lo = hex_nibble(trimmed[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                ok = false;
                break;
            }
            hex_key[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        if (ok) return hex_key;
    }

    std::vector<uint8_t> out;
    int buffer = 0, bits = 0;
    for (char c : trimmed) {
        if (c == '=') continue;
        int value = b64_value(c);
        if (value < 0) return std::nullopt;
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t(buffer >> bits));
        }
    }
    if (out.size() != 32) return std::nullopt;
    std::array<uint8_t, kKeySize> key{};
    std::memcpy(key.data(), out.data(), 32);
    return key;
}

std::string encode_key_b64(const std::array<uint8_t, kKeySize>& key) {
    static const char* alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(44);
    int buffer = 0, bits = 0;
    for (uint8_t byte : key) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(alphabet[(buffer >> bits) & 0x3F]);
        }
    }
    if (bits > 0) out.push_back(alphabet[(buffer << (6 - bits)) & 0x3F]);
    while (out.size() % 4 != 0) out.push_back('=');
    return out;
}

// ------------------------------------------------------------ BLAKE2s -----

namespace {

// BLAKE2s (RFC 7693). IV constants.
const uint32_t kBlake2sIV[8] = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
};

const uint8_t kBlake2sSigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};

inline uint32_t rotr32(uint32_t value, int bits) {
    return (value >> bits) | (value << (32 - bits));
}

void blake2s_compress(uint32_t h[8], const uint8_t block[64], uint64_t counter,
                      bool is_last) {
    uint32_t m[16];
    for (int i = 0; i < 16; ++i) {
        m[i] = uint32_t(block[i * 4]) | (uint32_t(block[i * 4 + 1]) << 8) |
               (uint32_t(block[i * 4 + 2]) << 16) |
               (uint32_t(block[i * 4 + 3]) << 24);
    }
    uint32_t v[16];
    for (int i = 0; i < 8; ++i) v[i] = h[i];
    for (int i = 0; i < 8; ++i) v[8 + i] = kBlake2sIV[i];
    v[12] ^= uint32_t(counter);
    v[13] ^= uint32_t(counter >> 32);
    if (is_last) v[14] = ~v[14];

    for (int round = 0; round < 10; ++round) {
        const uint8_t* s = kBlake2sSigma[round];
#define G(a, b, c, d, x, y)                       \
    do {                                          \
        v[a] = v[a] + v[b] + m[x];                \
        v[d] = rotr32(v[d] ^ v[a], 16);           \
        v[c] = v[c] + v[d];                       \
        v[b] = rotr32(v[b] ^ v[c], 12);           \
        v[a] = v[a] + v[b] + m[y];                \
        v[d] = rotr32(v[d] ^ v[a], 8);            \
        v[c] = v[c] + v[d];                       \
        v[b] = rotr32(v[b] ^ v[c], 7);            \
    } while (0)
        G(0, 4, 8, 12, s[0], s[1]);
        G(1, 5, 9, 13, s[2], s[3]);
        G(2, 6, 10, 14, s[4], s[5]);
        G(3, 7, 11, 15, s[6], s[7]);
        G(0, 5, 10, 15, s[8], s[9]);
        G(1, 6, 11, 12, s[10], s[11]);
        G(2, 7, 8, 13, s[12], s[13]);
        G(3, 4, 9, 14, s[14], s[15]);
#undef G
    }
    for (int i = 0; i < 8; ++i) h[i] ^= v[i] ^ v[i + 8];
}

void blake2s_raw(const uint8_t* data, size_t length,
                 const uint8_t* key, size_t key_length,
                 uint8_t* out, size_t out_len) {
    // Parameter block: digest length `out_len` (1..32), key length in bits 8-15,
    // fanout 1, depth 1 — XORed into IV0 (RFC 7693 §2.5).
    size_t klen = std::min<size_t>(key ? key_length : 0, 32);
    size_t dlen = std::clamp<size_t>(out_len, 1, 32);
    uint32_t h[8];
    for (int i = 0; i < 8; ++i) h[i] = kBlake2sIV[i];
    h[0] ^= 0x01010000u ^ (uint32_t(klen) << 8) ^ uint32_t(dlen);

    uint64_t counter = 0;
    if (klen > 0) {
        uint8_t key_block[64] = {0};
        std::memcpy(key_block, key, klen);
        counter = 64;
        if (length == 0) {
            blake2s_compress(h, key_block, counter, true);
            uint8_t full[32];
            for (int i = 0; i < 8; ++i) {
                full[i * 4] = uint8_t(h[i]);
                full[i * 4 + 1] = uint8_t(h[i] >> 8);
                full[i * 4 + 2] = uint8_t(h[i] >> 16);
                full[i * 4 + 3] = uint8_t(h[i] >> 24);
            }
            std::memcpy(out, full, dlen);
            return;
        }
        blake2s_compress(h, key_block, counter, false);
    }

    size_t at = 0;
    while (length - at > 64) {
        counter += 64;
        blake2s_compress(h, data + at, counter, false);
        at += 64;
    }
    uint8_t last[64] = {0};
    size_t remaining = length - at;
    if (remaining > 0 && data != nullptr) {
        std::memcpy(last, data + at, remaining);
    }
    counter += remaining;
    blake2s_compress(h, last, counter, true);

    uint8_t full[32];
    for (int i = 0; i < 8; ++i) {
        full[i * 4] = uint8_t(h[i]);
        full[i * 4 + 1] = uint8_t(h[i] >> 8);
        full[i * 4 + 2] = uint8_t(h[i] >> 16);
        full[i * 4 + 3] = uint8_t(h[i] >> 24);
    }
    std::memcpy(out, full, dlen);
}

std::array<uint8_t, 32> blake2s_concat(const uint8_t* a, size_t a_len,
                                       const uint8_t* b, size_t b_len) {
    const size_t len0 = (a != nullptr) ? a_len : 0;
    const size_t len1 = (b != nullptr) ? b_len : 0;
    const size_t total = len0 + len1;
    if (total <= 128) {
        uint8_t stack_buf[128];
        if (len0 > 0) std::memcpy(stack_buf, a, len0);
        if (len1 > 0) std::memcpy(stack_buf + len0, b, len1);
        return blake2s(stack_buf, total);
    }
    std::vector<uint8_t> buf(total);
    if (len0 > 0) std::memcpy(buf.data(), a, len0);
    if (len1 > 0) std::memcpy(buf.data() + len0, b, len1);
    return blake2s(buf.data(), total);
}

}  // namespace

std::array<uint8_t, 32> blake2s(const uint8_t* data, size_t length,
                                const uint8_t* key, size_t key_length) {
    std::array<uint8_t, 32> out{};
    blake2s_raw(data, length, key, key_length, out.data(), 32);
    return out;
}

std::array<uint8_t, 16> blake2s_128(const uint8_t* data, size_t length,
                                    const uint8_t* key, size_t key_length) {
    std::array<uint8_t, 16> out{};
    blake2s_raw(data, length, key, key_length, out.data(), 16);
    return out;
}

std::array<uint8_t, 32> hmac_blake2s(const uint8_t* key, size_t key_length,
                                     const uint8_t* in0, size_t in0_length,
                                     const uint8_t* in1, size_t in1_length) {
    // HMAC with BLAKE2s-256: block size 64.
    std::array<uint8_t, 64> block_key{};
    if (key != nullptr && key_length > 64) {
        auto hashed = blake2s(key, key_length);
        std::memcpy(block_key.data(), hashed.data(), 32);
    } else if (key != nullptr && key_length > 0) {
        std::memcpy(block_key.data(), key, key_length);
    }
    std::array<uint8_t, 64> inner_key{}, outer_key{};
    for (size_t i = 0; i < 64; ++i) {
        inner_key[i] = block_key[i] ^ 0x36;
        outer_key[i] = block_key[i] ^ 0x5C;
    }
    const size_t len0 = (in0 != nullptr) ? in0_length : 0;
    const size_t len1 = (in1 != nullptr) ? in1_length : 0;
    const size_t inner_total = 64 + len0 + len1;
    std::array<uint8_t, 32> inner_hash{};
    if (inner_total <= 160) {
        uint8_t inner_stack[160];
        std::memcpy(inner_stack, inner_key.data(), 64);
        if (len0 > 0) std::memcpy(inner_stack + 64, in0, len0);
        if (len1 > 0) std::memcpy(inner_stack + 64 + len0, in1, len1);
        inner_hash = blake2s(inner_stack, inner_total);
    } else {
        std::vector<uint8_t> inner(inner_total);
        std::memcpy(inner.data(), inner_key.data(), 64);
        if (len0 > 0) std::memcpy(inner.data() + 64, in0, len0);
        if (len1 > 0) std::memcpy(inner.data() + 64 + len0, in1, len1);
        inner_hash = blake2s(inner.data(), inner.size());
    }

    uint8_t outer[96];
    std::memcpy(outer, outer_key.data(), 64);
    std::memcpy(outer + 64, inner_hash.data(), 32);
    return blake2s(outer, sizeof(outer));
}

std::array<uint8_t, 32> kdf1(const std::array<uint8_t, 32>& key,
                             const uint8_t* input, size_t input_length) {
    auto prk = hmac_blake2s(key.data(), key.size(), input, input_length);
    return hmac_blake2s(prk.data(), prk.size(),
                        reinterpret_cast<const uint8_t*>("\x01"), 1);
}

void kdf2(std::array<uint8_t, 32>& t0, std::array<uint8_t, 32>& t1,
          const std::array<uint8_t, 32>& key, const uint8_t* input,
          size_t input_length) {
    auto prk = hmac_blake2s(key.data(), key.size(), input, input_length);
    auto out0 = hmac_blake2s(prk.data(), prk.size(),
                             reinterpret_cast<const uint8_t*>("\x01"), 1);
    uint8_t t01[33];
    std::memcpy(t01, out0.data(), 32);
    t01[32] = 2;
    auto out1 = hmac_blake2s(prk.data(), prk.size(), t01, 33);
    t0 = out0;
    t1 = out1;
}

void kdf3(std::array<uint8_t, 32>& t0, std::array<uint8_t, 32>& t1,
          std::array<uint8_t, 32>& t2, const std::array<uint8_t, 32>& key,
          const uint8_t* input, size_t input_length) {
    auto prk = hmac_blake2s(key.data(), key.size(), input, input_length);
    auto out0 = hmac_blake2s(prk.data(), prk.size(),
                             reinterpret_cast<const uint8_t*>("\x01"), 1);
    uint8_t t01[33];
    std::memcpy(t01, out0.data(), 32);
    t01[32] = 2;
    auto out1 = hmac_blake2s(prk.data(), prk.size(), t01, 33);
    uint8_t t12[33];
    std::memcpy(t12, out1.data(), 32);
    t12[32] = 3;
    auto out2 = hmac_blake2s(prk.data(), prk.size(), t12, 33);
    t0 = out0;
    t1 = out1;
    t2 = out2;
}

// --------------------------------------------------------------- AEAD -----

struct TransportAead {
    std::array<uint8_t, 32> send_key_bound{};
    std::array<uint8_t, 32> recv_key_bound{};
    EVP_AEAD_CTX send_ctx{};
    EVP_AEAD_CTX recv_ctx{};

    TransportAead() {
        EVP_AEAD_CTX_zero(&send_ctx);
        EVP_AEAD_CTX_zero(&recv_ctx);
    }

    ~TransportAead() {
        EVP_AEAD_CTX_cleanup(&send_ctx);
        EVP_AEAD_CTX_cleanup(&recv_ctx);
        OPENSSL_cleanse(send_key_bound.data(), send_key_bound.size());
        OPENSSL_cleanse(recv_key_bound.data(), recv_key_bound.size());
    }

    TransportAead(const TransportAead&) = delete;
    TransportAead& operator=(const TransportAead&) = delete;
};

bool TransportKeys::init_aead() {
    auto cache = std::make_shared<TransportAead>();
    if (EVP_AEAD_CTX_init(&cache->send_ctx, EVP_aead_chacha20_poly1305(),
                          send_key.data(), send_key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    if (EVP_AEAD_CTX_init(&cache->recv_ctx, EVP_aead_chacha20_poly1305(),
                          recv_key.data(), recv_key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    cache->send_key_bound = send_key;
    cache->recv_key_bound = recv_key;
    aead = std::move(cache);
    return true;
}

void TransportKeys::cleanse() {
    aead.reset();
    OPENSSL_cleanse(send_key.data(), send_key.size());
    OPENSSL_cleanse(recv_key.data(), recv_key.size());
    send_counter = 0;
    recv_counter = 0;
}

bool aead_seal_counter(const std::array<uint8_t, 32>& key, uint64_t counter,
                       const uint8_t* plaintext, size_t plaintext_len,
                       const uint8_t* ad, size_t ad_len,
                       std::vector<uint8_t>& out) {
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; ++i) {
        nonce[4 + i] = static_cast<uint8_t>((counter >> (i * 8)) & 0xFFu);
    }
    out.resize(plaintext_len + kTagSize);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_chacha20_poly1305(), key.data(), key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx, out.data(), &out_length, out.size(),
                               nonce, sizeof(nonce), plaintext, plaintext_len,
                               ad, ad_len);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) return false;
    out.resize(out_length);
    return true;
}

bool aead_open_counter(const std::array<uint8_t, 32>& key, uint64_t counter,
                       const uint8_t* ciphertext, size_t ciphertext_len,
                       const uint8_t* ad, size_t ad_len,
                       std::vector<uint8_t>& out) {
    if (ciphertext_len < kTagSize) return false;
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; ++i) {
        nonce[4 + i] = static_cast<uint8_t>((counter >> (i * 8)) & 0xFFu);
    }
    out.resize(ciphertext_len - kTagSize);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_chacha20_poly1305(), key.data(), key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, out.data(), &out_length, out.size(),
                               nonce, sizeof(nonce), ciphertext, ciphertext_len,
                               ad, ad_len);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) return false;
    out.resize(out_length);
    return true;
}

bool aead_seal(const std::array<uint8_t, 32>& key,
               const std::vector<uint8_t>& plaintext,
               const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out) {
    return aead_seal_counter(key, 0, plaintext.data(), plaintext.size(),
                             associated_data.data(), associated_data.size(), out);
}

bool aead_open(const std::array<uint8_t, 32>& key, const uint8_t* ciphertext,
               size_t length, const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out) {
    return aead_open_counter(key, 0, ciphertext, length,
                             associated_data.data(), associated_data.size(), out);
}

// ------------------------------------------------------------ TAI64N ------

std::array<uint8_t, 12> tai64n_now() {
    static std::mutex ts_mutex;
    static std::array<uint8_t, 12> last_stamp{};
    constexpr uint32_t kWhitenStep = 1u << 24;
    constexpr uint32_t kWhitenMask = ~(kWhitenStep - 1u);

    auto now = std::chrono::system_clock::now();
    auto total_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        now.time_since_epoch())
                        .count();
    if (total_ns < 0) total_ns = 0;
    uint64_t seconds = static_cast<uint64_t>(total_ns / 1'000'000'000LL);
    // WireGuard whitepaper §5.4.2: whiten nanoseconds to ~16.7ms granularity.
    uint32_t nanos = static_cast<uint32_t>(total_ns % 1'000'000'000LL) & kWhitenMask;

    std::array<uint8_t, 12> out{};
    // TAI64 base offset (2^62 + 10 leap-second convention matching wireguard-go).
    uint64_t stamp = seconds + 0x400000000000000aULL;
    for (int i = 0; i < 8; ++i) out[i] = uint8_t(stamp >> (56 - i * 8));
    for (int i = 0; i < 4; ++i) out[8 + i] = uint8_t(nanos >> (24 - i * 8));

    std::lock_guard<std::mutex> lock(ts_mutex);
    if (std::memcmp(out.data(), last_stamp.data(), 12) <= 0) {
        out = last_stamp;
        // Increment by one whitened tick (~16.7ms) to preserve whitening & monotonicity.
        uint32_t n = (uint32_t(out[8]) << 24) | (uint32_t(out[9]) << 16) |
                     (uint32_t(out[10]) << 8) | uint32_t(out[11]);
        uint64_t s = 0;
        for (int i = 0; i < 8; ++i) s = (s << 8) | out[i];
        n = (n & kWhitenMask) + kWhitenStep;
        if (n >= 1'000'000'000u) {
            n = 0;
            s += 1;
        }
        for (int i = 0; i < 8; ++i) out[i] = uint8_t(s >> (56 - i * 8));
        for (int i = 0; i < 4; ++i) out[8 + i] = uint8_t(n >> (24 - i * 8));
    }
    last_stamp = out;
    return out;
}

// ------------------------------------------------------- MAC1 / Cookie ----

std::array<uint8_t, 32> mac1_key_for(const PublicKey& peer_static_public) {
    static constexpr uint8_t kLabelMac1[8] = {'m', 'a', 'c', '1', '-', '-', '-', '-'};
    return blake2s_concat(kLabelMac1, sizeof(kLabelMac1),
                          peer_static_public.bytes.data(), peer_static_public.bytes.size());
}

std::array<uint8_t, 16> mac1(const std::array<uint8_t, 32>& mac1_key,
                             const uint8_t* message, size_t length) {
    // WireGuard spec: MAC(key, input) = Keyed-BLAKE2s-128 (digest_length = 16).
    return blake2s_128(message, length, mac1_key.data(), mac1_key.size());
}

std::array<uint8_t, 32> cookie_key_for(const PublicKey& peer_static_public) {
    static constexpr uint8_t kLabelCookie[8] = {'c', 'o', 'o', 'k', 'i', 'e', '-', '-'};
    return blake2s_concat(kLabelCookie, sizeof(kLabelCookie),
                          peer_static_public.bytes.data(), peer_static_public.bytes.size());
}

std::array<uint8_t, 16> mac2(const std::array<uint8_t, 16>& cookie,
                             const uint8_t* message, size_t length) {
    return blake2s_128(message, length, cookie.data(), cookie.size());
}

void apply_mac2(std::vector<uint8_t>& handshake_wire,
                const std::array<uint8_t, 16>& cookie) {
    if (handshake_wire.size() != kInitiationSize && handshake_wire.size() != kResponseSize) {
        return;
    }
    auto m2 = mac2(cookie, handshake_wire.data(), handshake_wire.size() - 16);
    std::memcpy(handshake_wire.data() + handshake_wire.size() - 16, m2.data(), 16);
}

bool verify_mac2(const uint8_t* handshake_wire, size_t wire_len,
                 const std::array<uint8_t, 16>& cookie) {
    if (handshake_wire == nullptr ||
        (wire_len != kInitiationSize && wire_len != kResponseSize)) {
        return false;
    }
    auto expected = mac2(cookie, handshake_wire, wire_len - 16);
    return CRYPTO_memcmp(expected.data(), handshake_wire + wire_len - 16, 16) == 0;
}

std::array<uint8_t, 16> compute_peer_cookie(const std::array<uint8_t, 32>& secret,
                                            const uint8_t* addr_bytes,
                                            size_t addr_len,
                                            uint16_t port) {
    uint8_t input[32];
    size_t copy_len = std::min<size_t>(addr_len, 16);
    if (copy_len > 0 && addr_bytes != nullptr) {
        std::memcpy(input, addr_bytes, copy_len);
    }
    input[copy_len] = static_cast<uint8_t>((port >> 8) & 0xFFu);
    input[copy_len + 1] = static_cast<uint8_t>(port & 0xFFu);
    return blake2s_128(input, copy_len + 2, secret.data(), secret.size());
}

std::array<uint8_t, 32> initial_chain_key() {
    static const std::array<uint8_t, 32> kCached = []() {
        const char* kConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
        return blake2s(reinterpret_cast<const uint8_t*>(kConstruction),
                       std::strlen(kConstruction));
    }();
    return kCached;
}

std::array<uint8_t, 32> initial_chain_hash() {
    static const std::array<uint8_t, 32> kCached = []() {
        const char* kIdentifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";
        auto ck = initial_chain_key();
        return blake2s_concat(ck.data(), ck.size(),
                              reinterpret_cast<const uint8_t*>(kIdentifier),
                              std::strlen(kIdentifier));
    }();
    return kCached;
}

// ----------------------------------------------------------- Messages ----

std::vector<uint8_t> MessageInitiation::marshal() const {
    std::vector<uint8_t> out;
    out.reserve(kInitiationSize);
    out.push_back(1);
    out.push_back(0);  // 3 reserved zero bytes after the type
    out.push_back(0);
    out.push_back(0);
    out.push_back(uint8_t(sender_index));
    out.push_back(uint8_t(sender_index >> 8));
    out.push_back(uint8_t(sender_index >> 16));
    out.push_back(uint8_t(sender_index >> 24));
    out.insert(out.end(), ephemeral.bytes.begin(), ephemeral.bytes.end());
    out.insert(out.end(), enc_static.begin(), enc_static.end());
    out.insert(out.end(), enc_timestamp.begin(), enc_timestamp.end());
    out.insert(out.end(), mac1_bytes.begin(), mac1_bytes.end());
    out.insert(out.end(), mac2_bytes.begin(), mac2_bytes.end());
    return out;
}

std::optional<MessageInitiation> MessageInitiation::unmarshal(const uint8_t* data,
                                                              size_t length) {
    if (length != kInitiationSize || data == nullptr || data[0] != 1) return std::nullopt;
    if (data[1] != 0 || data[2] != 0 || data[3] != 0) return std::nullopt;
    MessageInitiation msg;
    msg.sender_index = uint32_t(data[4]) | (uint32_t(data[5]) << 8) |
                       (uint32_t(data[6]) << 16) | (uint32_t(data[7]) << 24);
    std::memcpy(msg.ephemeral.bytes.data(), data + 8, 32);
    std::memcpy(msg.enc_static.data(), data + 40, 48);
    std::memcpy(msg.enc_timestamp.data(), data + 88, 28);
    std::memcpy(msg.mac1_bytes.data(), data + 116, 16);
    std::memcpy(msg.mac2_bytes.data(), data + 132, 16);
    return msg;
}

std::vector<uint8_t> MessageResponse::marshal() const {
    std::vector<uint8_t> out;
    out.reserve(kResponseSize);
    out.push_back(2);
    out.push_back(0);  // 3 reserved zero bytes after the type
    out.push_back(0);
    out.push_back(0);
    out.push_back(uint8_t(sender_index));
    out.push_back(uint8_t(sender_index >> 8));
    out.push_back(uint8_t(sender_index >> 16));
    out.push_back(uint8_t(sender_index >> 24));
    out.push_back(uint8_t(receiver_index));
    out.push_back(uint8_t(receiver_index >> 8));
    out.push_back(uint8_t(receiver_index >> 16));
    out.push_back(uint8_t(receiver_index >> 24));
    out.insert(out.end(), ephemeral.bytes.begin(), ephemeral.bytes.end());
    out.insert(out.end(), enc_empty.begin(), enc_empty.end());
    out.insert(out.end(), mac1_bytes.begin(), mac1_bytes.end());
    out.insert(out.end(), mac2_bytes.begin(), mac2_bytes.end());
    return out;
}

std::optional<MessageResponse> MessageResponse::unmarshal(const uint8_t* data,
                                                          size_t length) {
    if (length != kResponseSize || data == nullptr || data[0] != 2) return std::nullopt;
    if (data[1] != 0 || data[2] != 0 || data[3] != 0) return std::nullopt;
    MessageResponse msg;
    msg.sender_index = uint32_t(data[4]) | (uint32_t(data[5]) << 8) |
                       (uint32_t(data[6]) << 16) | (uint32_t(data[7]) << 24);
    msg.receiver_index = uint32_t(data[8]) | (uint32_t(data[9]) << 8) |
                         (uint32_t(data[10]) << 16) | (uint32_t(data[11]) << 24);
    std::memcpy(msg.ephemeral.bytes.data(), data + 12, 32);
    std::memcpy(msg.enc_empty.data(), data + 44, 16);
    std::memcpy(msg.mac1_bytes.data(), data + 60, 16);
    std::memcpy(msg.mac2_bytes.data(), data + 76, 16);
    return msg;
}

std::vector<uint8_t> MessageCookieReply::marshal() const {
    std::vector<uint8_t> out;
    out.reserve(kCookieReplySize);
    out.push_back(3);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    out.push_back(uint8_t(receiver_index));
    out.push_back(uint8_t(receiver_index >> 8));
    out.push_back(uint8_t(receiver_index >> 16));
    out.push_back(uint8_t(receiver_index >> 24));
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), encrypted_cookie.begin(), encrypted_cookie.end());
    return out;
}

std::optional<MessageCookieReply> MessageCookieReply::unmarshal(const uint8_t* data,
                                                                size_t length) {
    if (length != kCookieReplySize || data == nullptr || data[0] != 3) return std::nullopt;
    if (data[1] != 0 || data[2] != 0 || data[3] != 0) return std::nullopt;
    MessageCookieReply msg;
    msg.receiver_index = uint32_t(data[4]) | (uint32_t(data[5]) << 8) |
                         (uint32_t(data[6]) << 16) | (uint32_t(data[7]) << 24);
    std::memcpy(msg.nonce.data(), data + 8, 24);
    std::memcpy(msg.encrypted_cookie.data(), data + 32, 32);
    return msg;
}

std::optional<std::vector<uint8_t>> create_cookie_reply(
    const PublicKey& responder_public,
    uint32_t receiver_index,
    const std::array<uint8_t, 16>& last_mac1,
    const std::array<uint8_t, 16>& cookie) {
    MessageCookieReply reply;
    reply.receiver_index = receiver_index;
    if (RAND_bytes(reply.nonce.data(), reply.nonce.size()) != 1) {
        return std::nullopt;
    }
    auto key = cookie_key_for(responder_public);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_xchacha20_poly1305(),
                          key.data(), key.size(), kTagSize, nullptr) != 1) {
        return std::nullopt;
    }
    size_t out_len = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx,
                               reply.encrypted_cookie.data(), &out_len,
                               reply.encrypted_cookie.size(),
                               reply.nonce.data(), reply.nonce.size(),
                               cookie.data(), cookie.size(),
                               last_mac1.data(), last_mac1.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (ok != 1 || out_len != reply.encrypted_cookie.size()) {
        return std::nullopt;
    }
    return reply.marshal();
}

std::optional<std::array<uint8_t, 16>> consume_cookie_reply(
    const PublicKey& responder_public,
    const std::array<uint8_t, 16>& last_mac1,
    const uint8_t* reply_wire,
    size_t reply_len,
    uint32_t* out_receiver_index) {
    auto msg = MessageCookieReply::unmarshal(reply_wire, reply_len);
    if (!msg.has_value()) return std::nullopt;
    if (out_receiver_index != nullptr) {
        *out_receiver_index = msg->receiver_index;
    }
    auto key = cookie_key_for(responder_public);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_xchacha20_poly1305(),
                          key.data(), key.size(), kTagSize, nullptr) != 1) {
        return std::nullopt;
    }
    std::array<uint8_t, 16> cookie{};
    size_t out_len = 0;
    int ok = EVP_AEAD_CTX_open(&ctx,
                               cookie.data(), &out_len, cookie.size(),
                               msg->nonce.data(), msg->nonce.size(),
                               msg->encrypted_cookie.data(), msg->encrypted_cookie.size(),
                               last_mac1.data(), last_mac1.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (ok != 1 || out_len != cookie.size()) {
        return std::nullopt;
    }
    return cookie;
}

bool verify_initiation_mac1(const PublicKey& responder_public,
                            const uint8_t* init_wire,
                            size_t init_len,
                            uint32_t* out_sender_index,
                            std::array<uint8_t, 16>* out_mac1) {
    if (init_wire == nullptr || init_len != kInitiationSize ||
        init_wire[0] != 1 || init_wire[1] != 0 || init_wire[2] != 0 || init_wire[3] != 0) {
        return false;
    }
    auto my_m1_key = mac1_key_for(responder_public);
    auto expected_m1 = mac1(my_m1_key, init_wire, kInitiationSize - 32);
    if (CRYPTO_memcmp(expected_m1.data(), init_wire + kInitiationSize - 32, 16) != 0) {
        return false;
    }
    if (out_sender_index != nullptr) {
        *out_sender_index = uint32_t(init_wire[4]) | (uint32_t(init_wire[5]) << 8) |
                            (uint32_t(init_wire[6]) << 16) | (uint32_t(init_wire[7]) << 24);
    }
    if (out_mac1 != nullptr) {
        *out_mac1 = expected_m1;
    }
    return true;
}

// -------------------------------------------------------- ReplayWindow ---

void ReplayWindow::reset() {
    next_ = 0;
    bitmap_.fill(0);
}

bool ReplayWindow::will_accept(uint64_t counter) const {
    if (counter >= kRejectAfterMessages) return false;
    if (counter >= next_) return true;
    if (next_ - 1 - counter > kWindowSize) return false;
    uint64_t bit_idx = counter % kTotalBits;
    size_t word = static_cast<size_t>(bit_idx / kWordBits);
    uint64_t bit = bit_idx % kWordBits;
    return ((bitmap_[word] >> bit) & 1ULL) == 0;
}

void ReplayWindow::mark_accepted(uint64_t counter) {
    if (counter >= next_) {
        uint64_t old_word = (next_ > 0 ? (next_ - 1) : 0) / kWordBits;
        uint64_t new_word = counter / kWordBits;
        if (next_ == 0) {
            bitmap_.fill(0);
        } else if (new_word - old_word >= kWords) {
            bitmap_.fill(0);
        } else {
            for (uint64_t w = old_word + 1; w <= new_word; ++w) {
                bitmap_[static_cast<size_t>(w % kWords)] = 0;
            }
        }
        next_ = counter + 1;
    }
    uint64_t bit_idx = counter % kTotalBits;
    size_t word = static_cast<size_t>(bit_idx / kWordBits);
    uint64_t bit = bit_idx % kWordBits;
    bitmap_[word] |= (1ULL << bit);
}

// ---------------------------------------------------- Full Handshake -----

std::optional<std::vector<uint8_t>> initiate_handshake(
    const PrivateKey& local_private,
    const PublicKey& peer_public,
    const std::array<uint8_t, 32>& preshared_key,
    uint32_t local_index,
    InitiatorHandshake& out_state) {
    PrivateKey eph_priv{};
    if (RAND_bytes(eph_priv.bytes.data(), eph_priv.bytes.size()) != 1) {
        return std::nullopt;
    }
    PublicKey local_public = public_of(local_private);
    PublicKey eph_pub = public_of(eph_priv);

    auto ck = initial_chain_key();
    auto init_h = initial_chain_hash();
    auto h = blake2s_concat(init_h.data(), init_h.size(),
                            peer_public.bytes.data(), peer_public.bytes.size());

    // e -> mixHash & mixKey
    h = blake2s_concat(h.data(), h.size(), eph_pub.bytes.data(), eph_pub.bytes.size());
    ck = kdf1(ck, eph_pub.bytes.data(), eph_pub.bytes.size());

    // es -> mixKey & encrypt static public
    auto ss_er = x25519(eph_priv, peer_public);
    if (!ss_er.has_value()) return std::nullopt;
    std::array<uint8_t, 32> key{};
    kdf2(ck, key, ck, ss_er->data(), ss_er->size());

    std::vector<uint8_t> enc_static_vec;
    if (!aead_seal_counter(key, 0, local_public.bytes.data(), local_public.bytes.size(),
                           h.data(), h.size(), enc_static_vec) ||
        enc_static_vec.size() != 48) {
        return std::nullopt;
    }
    h = blake2s_concat(h.data(), h.size(), enc_static_vec.data(), enc_static_vec.size());

    // ss -> mixKey & encrypt TAI64N timestamp
    auto ss_sr = x25519(local_private, peer_public);
    if (!ss_sr.has_value()) return std::nullopt;
    kdf2(ck, key, ck, ss_sr->data(), ss_sr->size());

    auto ts = tai64n_now();
    std::vector<uint8_t> enc_ts_vec;
    if (!aead_seal_counter(key, 0, ts.data(), ts.size(),
                           h.data(), h.size(), enc_ts_vec) ||
        enc_ts_vec.size() != 28) {
        return std::nullopt;
    }
    h = blake2s_concat(h.data(), h.size(), enc_ts_vec.data(), enc_ts_vec.size());

    MessageInitiation msg;
    msg.sender_index = local_index;
    msg.ephemeral = eph_pub;
    std::memcpy(msg.enc_static.data(), enc_static_vec.data(), 48);
    std::memcpy(msg.enc_timestamp.data(), enc_ts_vec.data(), 28);

    auto wire = msg.marshal();
    auto m1_key = mac1_key_for(peer_public);
    auto m1 = mac1(m1_key, wire.data(), kInitiationSize - 32);
    std::memcpy(wire.data() + kInitiationSize - 32, m1.data(), 16);
    std::memset(wire.data() + kInitiationSize - 16, 0, 16);

    out_state.local_index = local_index;
    out_state.static_private = local_private;
    out_state.static_public = local_public;
    out_state.peer_public = peer_public;
    out_state.psk = preshared_key;
    out_state.ephemeral_private = eph_priv;
    out_state.chaining_key = ck;
    out_state.hash = h;
    out_state.last_mac1 = m1;
    return wire;
}

std::optional<CompletedSession> complete_handshake(
    const InitiatorHandshake& state,
    const uint8_t* response_wire,
    size_t response_len) {
    auto resp = MessageResponse::unmarshal(response_wire, response_len);
    if (!resp.has_value()) return std::nullopt;
    if (resp->receiver_index != state.local_index) return std::nullopt;

    // Verify MAC1 using our own static public key: HASH("mac1----" || S_i_pub)
    auto my_m1_key = mac1_key_for(state.static_public);
    auto expected_m1 = mac1(my_m1_key, response_wire, kResponseSize - 32);
    if (CRYPTO_memcmp(expected_m1.data(), resp->mac1_bytes.data(), 16) != 0) {
        return std::nullopt;
    }

    // e
    auto h = blake2s_concat(state.hash.data(), state.hash.size(),
                            resp->ephemeral.bytes.data(), resp->ephemeral.bytes.size());
    auto ck = kdf1(state.chaining_key,
                   resp->ephemeral.bytes.data(), resp->ephemeral.bytes.size());

    // ee
    auto ss_ee = x25519(state.ephemeral_private, resp->ephemeral);
    if (!ss_ee.has_value()) return std::nullopt;
    ck = kdf1(ck, ss_ee->data(), ss_ee->size());

    // se
    auto ss_se = x25519(state.static_private, resp->ephemeral);
    if (!ss_se.has_value()) return std::nullopt;
    ck = kdf1(ck, ss_se->data(), ss_se->size());

    // psk
    std::array<uint8_t, 32> tau{}, key{};
    kdf3(ck, tau, key, ck, state.psk.data(), state.psk.size());
    h = blake2s_concat(h.data(), h.size(), tau.data(), tau.size());

    std::vector<uint8_t> empty_plain;
    if (!aead_open_counter(key, 0, resp->enc_empty.data(), resp->enc_empty.size(),
                           h.data(), h.size(), empty_plain) ||
        !empty_plain.empty()) {
        return std::nullopt;
    }

    // Transport keys: KDF2(ck, "") -> (send_key, recv_key) for Initiator.
    CompletedSession out;
    out.local_index = state.local_index;
    out.peer_index = resp->sender_index;
    kdf2(out.keys.send_key, out.keys.recv_key, ck, nullptr, 0);
    out.keys.send_counter = 0;
    out.keys.recv_counter = 0;
    if (!out.keys.init_aead()) return std::nullopt;
    return out;
}

std::optional<ParsedInitiation> verify_and_extract_peer(
    const PrivateKey& responder_private,
    const PublicKey& responder_public,
    const uint8_t* init_wire,
    size_t init_len) {
    auto msg = MessageInitiation::unmarshal(init_wire, init_len);
    if (!msg.has_value()) return std::nullopt;

    // Verify MAC1 before doing X25519 DH!
    auto my_m1_key = mac1_key_for(responder_public);
    auto expected_m1 = mac1(my_m1_key, init_wire, kInitiationSize - 32);
    if (CRYPTO_memcmp(expected_m1.data(), msg->mac1_bytes.data(), 16) != 0) {
        return std::nullopt;
    }

    auto ck = initial_chain_key();
    auto init_h = initial_chain_hash();
    auto h = blake2s_concat(init_h.data(), init_h.size(),
                            responder_public.bytes.data(), responder_public.bytes.size());

    // e
    h = blake2s_concat(h.data(), h.size(),
                       msg->ephemeral.bytes.data(), msg->ephemeral.bytes.size());
    ck = kdf1(ck, msg->ephemeral.bytes.data(), msg->ephemeral.bytes.size());

    // es
    auto ss_er = x25519(responder_private, msg->ephemeral);
    if (!ss_er.has_value()) return std::nullopt;
    std::array<uint8_t, 32> key{};
    kdf2(ck, key, ck, ss_er->data(), ss_er->size());

    std::vector<uint8_t> peer_pub_vec;
    if (!aead_open_counter(key, 0, msg->enc_static.data(), msg->enc_static.size(),
                           h.data(), h.size(), peer_pub_vec) ||
        peer_pub_vec.size() != 32) {
        return std::nullopt;
    }
    h = blake2s_concat(h.data(), h.size(),
                       msg->enc_static.data(), msg->enc_static.size());

    ParsedInitiation parsed;
    parsed.msg = *msg;
    std::memcpy(parsed.initiator_static.bytes.data(), peer_pub_vec.data(), 32);
    parsed.chaining_key = ck;
    parsed.hash = h;
    return parsed;
}

std::optional<ResponderAccepted> respond_handshake(
    const PrivateKey& responder_private,
    const ParsedInitiation& parsed,
    const std::array<uint8_t, 32>& preshared_key,
    const std::optional<std::array<uint8_t, 12>>& last_tai64n,
    uint32_t responder_index) {
    auto ck = parsed.chaining_key;
    auto h = parsed.hash;

    // ss -> decrypt timestamp
    auto ss_sr = x25519(responder_private, parsed.initiator_static);
    if (!ss_sr.has_value()) return std::nullopt;
    std::array<uint8_t, 32> key{};
    kdf2(ck, key, ck, ss_sr->data(), ss_sr->size());

    std::vector<uint8_t> ts_vec;
    if (!aead_open_counter(key, 0, parsed.msg.enc_timestamp.data(),
                           parsed.msg.enc_timestamp.size(),
                           h.data(), h.size(), ts_vec) ||
        ts_vec.size() != 12) {
        return std::nullopt;
    }
    std::array<uint8_t, 12> ts{};
    std::memcpy(ts.data(), ts_vec.data(), 12);
    if (last_tai64n.has_value() &&
        std::memcmp(ts.data(), last_tai64n->data(), 12) <= 0) {
        return std::nullopt;
    }
    h = blake2s_concat(h.data(), h.size(),
                       parsed.msg.enc_timestamp.data(), parsed.msg.enc_timestamp.size());

    // Now build Type 2 Handshake Response
    PrivateKey eph_priv{};
    if (RAND_bytes(eph_priv.bytes.data(), eph_priv.bytes.size()) != 1) {
        return std::nullopt;
    }
    PublicKey eph_pub = public_of(eph_priv);

    // e
    h = blake2s_concat(h.data(), h.size(), eph_pub.bytes.data(), eph_pub.bytes.size());
    ck = kdf1(ck, eph_pub.bytes.data(), eph_pub.bytes.size());

    // ee
    auto ss_ee = x25519(eph_priv, parsed.msg.ephemeral);
    if (!ss_ee.has_value()) return std::nullopt;
    ck = kdf1(ck, ss_ee->data(), ss_ee->size());

    // se
    auto ss_se = x25519(eph_priv, parsed.initiator_static);
    if (!ss_se.has_value()) return std::nullopt;
    ck = kdf1(ck, ss_se->data(), ss_se->size());

    // psk
    std::array<uint8_t, 32> tau{};
    kdf3(ck, tau, key, ck, preshared_key.data(), preshared_key.size());
    h = blake2s_concat(h.data(), h.size(), tau.data(), tau.size());

    std::vector<uint8_t> enc_empty_vec;
    if (!aead_seal_counter(key, 0, nullptr, 0, h.data(), h.size(), enc_empty_vec) ||
        enc_empty_vec.size() != 16) {
        return std::nullopt;
    }

    MessageResponse resp;
    resp.sender_index = responder_index;
    resp.receiver_index = parsed.msg.sender_index;
    resp.ephemeral = eph_pub;
    std::memcpy(resp.enc_empty.data(), enc_empty_vec.data(), 16);

    auto wire = resp.marshal();
    auto resp_m1_key = mac1_key_for(parsed.initiator_static);
    auto m1 = mac1(resp_m1_key, wire.data(), kResponseSize - 32);
    std::memcpy(wire.data() + kResponseSize - 32, m1.data(), 16);
    std::memset(wire.data() + kResponseSize - 16, 0, 16);

    // Transport keys: KDF2(ck, "") -> (t_i_to_r, t_r_to_i); Responder receives t0, sends t1!
    ResponderAccepted out;
    out.response_wire = std::move(wire);
    out.tai64n = ts;
    out.session.local_index = responder_index;
    out.session.peer_index = parsed.msg.sender_index;
    kdf2(out.session.keys.recv_key, out.session.keys.send_key, ck, nullptr, 0);
    out.session.keys.send_counter = 0;
    out.session.keys.recv_counter = 0;
    if (!out.session.keys.init_aead()) return std::nullopt;
    return out;
}

// -------------------------------------------------- Transport Data (4) ---

bool seal_transport_packet_into(
    uint32_t peer_index,
    TransportKeys& keys,
    const uint8_t* ip_packet,
    size_t ip_len,
    size_t mtu,
    std::vector<uint8_t>& out_wire) {
    if (ip_len > 65'472 || (ip_len > 0 && ip_len > mtu)) return false;
    if (keys.send_counter >= ReplayWindow::kRejectAfterMessages) return false;
    if (!keys.aead || keys.aead->send_key_bound != keys.send_key) {
        if (!keys.init_aead()) return false;
    }

    size_t padded_len = 0;
    if (ip_len > 0) {
        size_t rem = ip_len & 15u;
        padded_len = (rem == 0) ? ip_len : (ip_len + (16u - rem));
        if (padded_len > mtu && mtu >= ip_len) {
            padded_len = mtu;
        }
    }

    const uint64_t counter = keys.send_counter++;
    const size_t total_len = kTransportHeaderSize + padded_len + kTagSize;
    out_wire.resize(total_len);
    uint8_t* dst = out_wire.data();

    dst[0] = 4;
    dst[1] = 0;
    dst[2] = 0;
    dst[3] = 0;
    dst[4] = static_cast<uint8_t>(peer_index & 0xFFu);
    dst[5] = static_cast<uint8_t>((peer_index >> 8) & 0xFFu);
    dst[6] = static_cast<uint8_t>((peer_index >> 16) & 0xFFu);
    dst[7] = static_cast<uint8_t>((peer_index >> 24) & 0xFFu);
    for (int i = 0; i < 8; ++i) {
        dst[8 + i] = static_cast<uint8_t>((counter >> (i * 8)) & 0xFFu);
    }

    uint8_t* body = dst + kTransportHeaderSize;
    if (ip_len > 0 && ip_packet != nullptr) {
        std::memcpy(body, ip_packet, ip_len);
    }
    if (padded_len > ip_len) {
        std::memset(body + ip_len, 0, padded_len - ip_len);
    }

    uint8_t nonce[12] = {0};
    std::memcpy(nonce + 4, dst + 8, 8);

    size_t sealed_len = 0;
    if (EVP_AEAD_CTX_seal(&keys.aead->send_ctx,
                          body, &sealed_len, padded_len + kTagSize,
                          nonce, sizeof(nonce),
                          body, padded_len,
                          nullptr, 0) != 1 ||
        sealed_len != padded_len + kTagSize) {
        return false;
    }
    return true;
}

std::optional<std::vector<uint8_t>> seal_transport_packet(
    uint32_t peer_index,
    TransportKeys& keys,
    const uint8_t* ip_packet,
    size_t ip_len,
    size_t mtu) {
    std::vector<uint8_t> wire;
    if (!seal_transport_packet_into(peer_index, keys, ip_packet, ip_len, mtu, wire)) {
        return std::nullopt;
    }
    return wire;
}

bool open_transport_packet(
    uint32_t expected_local_index,
    const TransportKeys& keys,
    ReplayWindow& replay,
    const uint8_t* wire,
    size_t wire_len,
    std::vector<uint8_t>& out_plaintext) {
    if (wire == nullptr || wire_len < kMinTransportSize) return false;
    if (wire[0] != 4 || wire[1] != 0 || wire[2] != 0 || wire[3] != 0) return false;

    uint32_t receiver_idx = uint32_t(wire[4]) | (uint32_t(wire[5]) << 8) |
                            (uint32_t(wire[6]) << 16) | (uint32_t(wire[7]) << 24);
    if (receiver_idx != expected_local_index) return false;

    uint64_t counter = 0;
    for (int i = 0; i < 8; ++i) {
        counter |= (uint64_t(wire[8 + i]) << (i * 8));
    }
    if (!replay.will_accept(counter)) return false;

    const size_t ct_len = wire_len - kTransportHeaderSize;
    if (keys.aead && keys.aead->recv_key_bound == keys.recv_key) {
        const size_t pt_len = ct_len - kTagSize;
        out_plaintext.resize(pt_len);
        uint8_t nonce[12] = {0};
        std::memcpy(nonce + 4, wire + 8, 8);
        uint8_t dummy = 0;
        uint8_t* out_ptr = pt_len > 0 ? out_plaintext.data() : &dummy;
        size_t actual_len = 0;
        if (EVP_AEAD_CTX_open(&keys.aead->recv_ctx,
                              out_ptr, &actual_len, pt_len,
                              nonce, sizeof(nonce),
                              wire + kTransportHeaderSize, ct_len,
                              nullptr, 0) != 1 ||
            actual_len != pt_len) {
            return false;
        }
    } else {
        if (!aead_open_counter(keys.recv_key, counter,
                               wire + kTransportHeaderSize, ct_len,
                               nullptr, 0, out_plaintext)) {
            return false;
        }
    }
    replay.mark_accepted(counter);
    return true;
}

}  // namespace kerlico::wg
