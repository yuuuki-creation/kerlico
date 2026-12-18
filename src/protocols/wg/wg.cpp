#include "wg.hpp"

#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/sha.h>

#include <chrono>
#include <cstring>

namespace kerlico::wg {

// ------------------------------------------------------------- X25519 -----

PublicKey public_of(const PrivateKey& private_key) {
    PublicKey out;
    X25519_public_from_private(out.bytes.data(), private_key.bytes.data());
    return out;
}

std::optional<std::array<uint8_t, kKeySize>> x25519(
    const PrivateKey& private_key, const PublicKey& peer_public) {
    // wireguard-go clamps the private key before use.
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

}  // namespace

std::optional<std::array<uint8_t, kKeySize>> parse_key_b64(const std::string& text) {
    std::vector<uint8_t> out;
    int buffer = 0, bits = 0;
    for (char c : text) {
        if (c == '=' || c == '\n' || c == '\r') continue;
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

// BLAKE2s-256 (RFC 7693). IV constants.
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

}  // namespace

std::array<uint8_t, 32> blake2s(const uint8_t* data, size_t length,
                                const uint8_t* key, size_t key_length) {
    // Parameter block: digest length 32, key length in bits 8-15, fanout 1,
    // depth 1 — XORed into IV0 (RFC 7693).
    uint32_t h[8];
    for (int i = 0; i < 8; ++i) h[i] = kBlake2sIV[i];
    h[0] ^= 0x01010000u ^ (uint32_t(key_length) << 8) ^ 32;

    uint64_t counter = 0;  // bytes compressed so far
    size_t at = 0;
    if (key_length > 0) {
        // The key occupies one padded block first.
        uint8_t key_block[64] = {0};
        std::memcpy(key_block, key, key_length);
        counter = 64;
        blake2s_compress(h, key_block, counter, false);
    }
    while (length - at > 64) {
        counter += 64;
        blake2s_compress(h, data + at, counter, false);
        at += 64;
    }
    // Final block (padded); the counter includes its real byte count.
    uint8_t last[64] = {0};
    size_t remaining = length - at;
    std::memcpy(last, data + at, remaining);
    counter += remaining;
    blake2s_compress(h, last, counter, true);

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = uint8_t(h[i]);
        out[i * 4 + 1] = uint8_t(h[i] >> 8);
        out[i * 4 + 2] = uint8_t(h[i] >> 16);
        out[i * 4 + 3] = uint8_t(h[i] >> 24);
    }
    return out;
}

std::array<uint8_t, 32> hmac_blake2s(const uint8_t* key, size_t key_length,
                                     const uint8_t* in0, size_t in0_length,
                                     const uint8_t* in1, size_t in1_length) {
    // HMAC with BLAKE2s-256: block size 64.
    std::array<uint8_t, 64> block_key{};
    std::memcpy(block_key.data(), key, std::min(key_length, size_t(64)));
    std::array<uint8_t, 64> inner_key{}, outer_key{};
    for (size_t i = 0; i < 64; ++i) {
        inner_key[i] = block_key[i] ^ 0x36;
        outer_key[i] = block_key[i] ^ 0x5C;
    }
    std::vector<uint8_t> inner;
    inner.reserve(64 + in0_length + in1_length);
    inner.insert(inner.end(), inner_key.begin(), inner_key.end());
    inner.insert(inner.end(), in0, in0 + in0_length);
    if (in1) inner.insert(inner.end(), in1, in1 + in1_length);
    auto inner_hash = blake2s(inner.data(), inner.size());

    std::vector<uint8_t> outer;
    outer.reserve(64 + 32);
    outer.insert(outer.end(), outer_key.begin(), outer_key.end());
    outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
    return blake2s(outer.data(), outer.size());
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
    t0 = hmac_blake2s(prk.data(), prk.size(),
                      reinterpret_cast<const uint8_t*>("\x01"), 1);
    uint8_t t01[33];
    std::memcpy(t01, t0.data(), 32);
    t01[32] = 2;
    t1 = hmac_blake2s(prk.data(), prk.size(), t01, 33);
}

void kdf3(std::array<uint8_t, 32>& t0, std::array<uint8_t, 32>& t1,
          std::array<uint8_t, 32>& t2, const std::array<uint8_t, 32>& key,
          const uint8_t* input, size_t input_length) {
    auto prk = hmac_blake2s(key.data(), key.size(), input, input_length);
    t0 = hmac_blake2s(prk.data(), prk.size(),
                      reinterpret_cast<const uint8_t*>("\x01"), 1);
    uint8_t t01[33];
    std::memcpy(t01, t0.data(), 32);
    t01[32] = 2;
    t1 = hmac_blake2s(prk.data(), prk.size(), t01, 33);
    uint8_t t12[33];
    std::memcpy(t12, t1.data(), 32);
    t12[32] = 3;
    t2 = hmac_blake2s(prk.data(), prk.size(), t12, 33);
}

// --------------------------------------------------------------- AEAD -----

bool aead_seal(const std::array<uint8_t, 32>& key,
               const std::vector<uint8_t>& plaintext,
               const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out) {
    static const uint8_t kZeroNonce[12] = {0};
    out.resize(plaintext.size() + kTagSize);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_chacha20_poly1305(), key.data(), key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx, out.data(), &out_length, out.size(), kZeroNonce,
                              sizeof kZeroNonce, plaintext.data(), plaintext.size(),
                              associated_data.data(), associated_data.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) return false;
    out.resize(out_length);
    return true;
}

bool aead_open(const std::array<uint8_t, 32>& key, const uint8_t* ciphertext,
               size_t length, const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out) {
    if (length < kTagSize) return false;
    static const uint8_t kZeroNonce[12] = {0};
    out.resize(length - kTagSize);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_chacha20_poly1305(), key.data(), key.size(),
                          kTagSize, nullptr) != 1) {
        return false;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, out.data(), &out_length, out.size(), kZeroNonce,
                               sizeof kZeroNonce, ciphertext, length,
                               associated_data.data(), associated_data.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) return false;
    out.resize(out_length);
    return true;
}

// ------------------------------------------------------------ TAI64N ------

std::array<uint8_t, 12> tai64n_now() {
    auto now = std::chrono::system_clock::now();
    auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                       now.time_since_epoch())
                       .count();
    auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(
                     now.time_since_epoch())
                     .count() %
                 1'000'000'000;
    std::array<uint8_t, 12> out{};
    // TAI64: 0x40 offset from Unix epoch (the wireguard-go constant).
    uint64_t stamp = uint64_t(seconds) + 0x400000000000000aULL - 10ULL;
    for (int i = 0; i < 8; ++i) out[i] = uint8_t(stamp >> (56 - i * 8));
    uint32_t nano_part = uint32_t(nanos);
    for (int i = 0; i < 4; ++i) out[8 + i] = uint8_t(nano_part >> (24 - i * 8));
    return out;
}

// --------------------------------------------------------------- MAC1 -----

std::array<uint8_t, 16> mac1(const std::array<uint8_t, 32>& chaining_key,
                             const uint8_t* message, size_t length) {
    // Keyed BLAKE2s-128 truncated from 256: the spec uses BLAKE2s(key, data)
    // with a 16-byte output. BoringSSL's blake2s doesn't support shorter
    // digests, so hash 32 bytes and truncate.
    auto full = blake2s(message, length, chaining_key.data(), chaining_key.size());
    std::array<uint8_t, 16> out{};
    std::memcpy(out.data(), full.data(), 16);
    return out;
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
    if (length != kInitiationSize || data[0] != 1) return std::nullopt;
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
    if (length != kResponseSize || data[0] != 2) return std::nullopt;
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

}  // namespace kerlico::wg
