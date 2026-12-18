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

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::wg {

constexpr size_t kKeySize = 32;
constexpr size_t kTagSize = 16;
constexpr size_t kIndexSize = 4;

struct PublicKey {
    std::array<uint8_t, kKeySize> bytes{};
};

struct PrivateKey {
    std::array<uint8_t, kKeySize> bytes{};
};

// X25519 helpers.
PublicKey public_of(const PrivateKey& private_key);
std::optional<std::array<uint8_t, kKeySize>> x25519(
    const PrivateKey& private_key, const PublicKey& peer_public);
// Parses a base64 32-byte key (the .conf format).
std::optional<std::array<uint8_t, kKeySize>> parse_key_b64(const std::string& text);
std::string encode_key_b64(const std::array<uint8_t, kKeySize>& key);

// ---------------------------------------------------------------- Noise ---

// BLAKE2s-256 with a key (RFC 7693). key may be empty (plain hash).
std::array<uint8_t, 32> blake2s(const uint8_t* data, size_t length,
                                const uint8_t* key = nullptr, size_t key_length = 0);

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

// ChaCha20-Poly1305 AEAD with the WireGuard zero nonce.
bool aead_seal(const std::array<uint8_t, 32>& key,
               const std::vector<uint8_t>& plaintext,
               const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out);  // ciphertext || tag
bool aead_open(const std::array<uint8_t, 32>& key, const uint8_t* ciphertext,
               size_t length, const std::vector<uint8_t>& associated_data,
               std::vector<uint8_t>& out);

// TAI64N timestamp: 8-byte seconds + 4-byte nanoseconds.
std::array<uint8_t, 12> tai64n_now();

// MAC1 over a message (all bytes before the two trailing MACs).
std::array<uint8_t, 16> mac1(const std::array<uint8_t, 32>& chaining_key,
                             const uint8_t* message, size_t length);

// ------------------------------------------------------------ Messages ----

constexpr size_t kInitiationSize = 148;
constexpr size_t kResponseSize = 92;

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

// The transport keys derived at the end of the handshake.
struct TransportKeys {
    std::array<uint8_t, 32> send_key{};   // our direction's ChaCha key
    std::array<uint8_t, 32> recv_key{};   // the peer's direction
    uint64_t send_counter{0};
    uint64_t recv_counter{0};
};

}  // namespace kerlico::wg
