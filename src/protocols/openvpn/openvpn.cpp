#include "openvpn.hpp"

#include <openssl/aead.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <cstring>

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

// TLS 1.0 P_hash expansion used by OpenVPN's `tls1_P_hash` (`src/openvpn/ssl.c`).
void tls1_p_hash(const EVP_MD* md,
                 const uint8_t* secret, size_t secret_len,
                 const uint8_t* seed, size_t seed_len,
                 uint8_t* out, size_t out_len) {
    uint8_t a[EVP_MAX_MD_SIZE];
    unsigned int a_len = 0;
    HMAC(md, secret, secret_len, seed, seed_len, a, &a_len);

    size_t produced = 0;
    while (produced < out_len) {
        uint8_t chunk[EVP_MAX_MD_SIZE];
        unsigned int chunk_len = 0;

        HMAC_CTX ctx;
        HMAC_CTX_init(&ctx);
        HMAC_Init_ex(&ctx, secret, secret_len, md, nullptr);
        HMAC_Update(&ctx, a, a_len);
        HMAC_Update(&ctx, seed, seed_len);
        HMAC_Final(&ctx, chunk, &chunk_len);
        HMAC_CTX_cleanup(&ctx);

        size_t take = std::min<size_t>(chunk_len, out_len - produced);
        for (size_t i = 0; i < take; ++i) {
            out[produced + i] ^= chunk[i];
        }
        produced += take;

        if (produced < out_len) {
            HMAC(md, secret, secret_len, a, a_len, a, &a_len);
        }
    }
}

void tls1_prf(const uint8_t* secret, size_t secret_len,
              const uint8_t* seed, size_t seed_len,
              uint8_t* out, size_t out_len) {
    std::memset(out, 0, out_len);
    size_t half = (secret_len + 1) / 2;
    const uint8_t* s1 = secret;
    const uint8_t* s2 = secret + (secret_len - half);
    tls1_p_hash(EVP_md5(), s1, half, seed, seed_len, out, out_len);
    tls1_p_hash(EVP_sha1(), s2, half, seed, seed_len, out, out_len);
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
    if (data == nullptr || length < 2) return std::nullopt;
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
        if (frame_length == 0 || frame_length > kMaxTcpFrameSize) return std::nullopt;
        if (offset + 2 + frame_length > length) break;
        frames.emplace_back(data + offset + 2, data + offset + 2 + frame_length);
        offset += 2 + frame_length;
    }
    return frames;
}

std::vector<uint8_t> frame_tcp_packet(const uint8_t* data, size_t length) {
    std::vector<uint8_t> out;
    out.reserve(2 + length);
    out.push_back(static_cast<uint8_t>((length >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(length & 0xFFu));
    if (length > 0 && data != nullptr) {
        out.insert(out.end(), data, data + length);
    }
    return out;
}

// ------------------------------------------------------ WireControlPacket ---

std::vector<uint8_t> WireControlPacket::marshal() const {
    std::vector<uint8_t> out;
    out.reserve(1 + kSessionIdSize + 1 + acks.size() * 4 + kSessionIdSize + 4 + payload.size());
    out.push_back(uint8_t((opcode << kOpcodeShift) | (key_id & kKeyIdMask)));
    out.insert(out.end(), local_sid.begin(), local_sid.end());
    out.push_back(uint8_t(acks.size()));
    for (uint32_t ack : acks) {
        write_u32(out, ack);
    }
    if (!acks.empty()) {
        out.insert(out.end(), ack_remote_sid.begin(), ack_remote_sid.end());
    }
    if (opcode != AckV1) {
        write_u32(out, message_id.value_or(0));
        out.insert(out.end(), payload.begin(), payload.end());
    }
    return out;
}

std::optional<WireControlPacket> WireControlPacket::unmarshal(const uint8_t* data,
                                                              size_t length) {
    if (data == nullptr || length < 1 + kSessionIdSize + 1) return std::nullopt;
    WireControlPacket pkt;
    pkt.opcode = data[0] >> kOpcodeShift;
    pkt.key_id = data[0] & kKeyIdMask;
    std::memcpy(pkt.local_sid.data(), data + 1, kSessionIdSize);
    size_t at = 1 + kSessionIdSize;
    uint8_t ack_count = data[at++];
    if (ack_count > kReliableAckSize) return std::nullopt;
    for (uint8_t i = 0; i < ack_count; ++i) {
        auto ack = read_u32(data, length, at);
        if (!ack.has_value()) return std::nullopt;
        pkt.acks.push_back(*ack);
    }
    if (ack_count > 0) {
        if (at + kSessionIdSize > length) return std::nullopt;
        std::memcpy(pkt.ack_remote_sid.data(), data + at, kSessionIdSize);
        at += kSessionIdSize;
    }
    if (pkt.opcode == AckV1) {
        if (at != length) return std::nullopt;
        return pkt;
    }
    auto mid = read_u32(data, length, at);
    if (!mid.has_value()) return std::nullopt;
    pkt.message_id = *mid;
    pkt.payload.assign(data + at, data + length);
    return pkt;
}

// ------------------------------------------------------------ OpenVPN PRF ---

std::array<uint8_t, 256> derive_keys_openvpn_prf(
    const std::array<uint8_t, 48>& client_pre_master,
    const std::array<uint8_t, 32>& client_random1,
    const std::array<uint8_t, 32>& server_random1,
    const std::array<uint8_t, 32>& client_random2,
    const std::array<uint8_t, 32>& server_random2,
    const std::array<uint8_t, kSessionIdSize>& client_sid,
    const std::array<uint8_t, kSessionIdSize>& server_sid) {
    static const char* kMasterLabel = "OpenVPN master secret";
    static const char* kExpandLabel = "OpenVPN key expansion";

    std::vector<uint8_t> master_seed;
    size_t ml_len = std::strlen(kMasterLabel);
    master_seed.reserve(ml_len + 64);
    master_seed.insert(master_seed.end(), kMasterLabel, kMasterLabel + ml_len);
    master_seed.insert(master_seed.end(), client_random1.begin(), client_random1.end());
    master_seed.insert(master_seed.end(), server_random1.begin(), server_random1.end());

    std::array<uint8_t, 48> master{};
    tls1_prf(client_pre_master.data(), client_pre_master.size(),
             master_seed.data(), master_seed.size(),
             master.data(), master.size());

    std::vector<uint8_t> expand_seed;
    size_t el_len = std::strlen(kExpandLabel);
    expand_seed.reserve(el_len + 64 + 16);
    expand_seed.insert(expand_seed.end(), kExpandLabel, kExpandLabel + el_len);
    expand_seed.insert(expand_seed.end(), client_random2.begin(), client_random2.end());
    expand_seed.insert(expand_seed.end(), server_random2.begin(), server_random2.end());
    expand_seed.insert(expand_seed.end(), client_sid.begin(), client_sid.end());
    expand_seed.insert(expand_seed.end(), server_sid.begin(), server_sid.end());

    std::array<uint8_t, 256> out{};
    tls1_prf(master.data(), master.size(),
             expand_seed.data(), expand_seed.size(),
             out.data(), out.size());
    return out;
}

const char* cipher_name(DataCipherKind kind) {
    switch (kind) {
        case DataCipherKind::Aes256Gcm: return "AES-256-GCM";
        case DataCipherKind::Aes128Gcm: return "AES-128-GCM";
        case DataCipherKind::ChaCha20Poly1305: return "CHACHA20-POLY1305";
    }
    return "AES-256-GCM";
}

// ------------------------------------------------------ DataChannelCipher ---

struct DataChannelCipher::Impl {
    bool initialized{false};
    std::array<uint8_t, 4> peer_header{};
    EVP_AEAD_CTX send_ctx{};
    EVP_AEAD_CTX recv_ctx{};
    std::array<uint8_t, 8> send_salt{};
    std::array<uint8_t, 8> recv_salt{};

    uint32_t next_tx_id{0};
    uint32_t highest_rx_id{0};
    uint64_t window_lo{0};  // bits 0..63
    uint64_t window_hi{0};  // bits 64..127

    Impl() {
        EVP_AEAD_CTX_zero(&send_ctx);
        EVP_AEAD_CTX_zero(&recv_ctx);
    }

    ~Impl() {
        EVP_AEAD_CTX_cleanup(&send_ctx);
        EVP_AEAD_CTX_cleanup(&recv_ctx);
    }

    bool window_test(uint32_t delta) const {
        if (delta < 64) return ((window_lo >> delta) & 1ULL) != 0;
        if (delta < 128) return ((window_hi >> (delta - 64)) & 1ULL) != 0;
        return true;
    }

    void window_set(uint32_t delta) {
        if (delta < 64) {
            window_lo |= (1ULL << delta);
        } else if (delta < 128) {
            window_hi |= (1ULL << (delta - 64));
        }
    }

    void window_shift(uint32_t shift) {
        if (shift >= 128) {
            window_lo = 0;
            window_hi = 0;
        } else if (shift >= 64) {
            window_hi = window_lo << (shift - 64);
            window_lo = 0;
        } else if (shift > 0) {
            window_hi = (window_hi << shift) | (window_lo >> (64 - shift));
            window_lo <<= shift;
        }
    }

    bool seal_body(const uint8_t* plaintext, size_t len, uint8_t* frame) {
        const uint32_t seq = ++next_tx_id;
        std::memcpy(frame, peer_header.data(), 4);
        frame[4] = static_cast<uint8_t>((seq >> 24) & 0xFFu);
        frame[5] = static_cast<uint8_t>((seq >> 16) & 0xFFu);
        frame[6] = static_cast<uint8_t>((seq >> 8) & 0xFFu);
        frame[7] = static_cast<uint8_t>(seq & 0xFFu);

        uint8_t nonce[12];
        std::memcpy(nonce, frame + 4, 4);
        std::memcpy(nonce + 4, send_salt.data(), 8);

        uint8_t dummy = 0;
        const uint8_t* pt_ptr = (len > 0 && plaintext != nullptr) ? plaintext : &dummy;
        uint8_t* ct_out = len > 0 ? (frame + kDataV2HeaderSize + kAeadTagSize) : &dummy;
        size_t tag_len = 0;
        int ok = EVP_AEAD_CTX_seal_scatter(&send_ctx,
                                           ct_out,
                                           frame + kDataV2HeaderSize,
                                           &tag_len, kAeadTagSize,
                                           nonce, sizeof(nonce),
                                           pt_ptr, len,
                                           nullptr, 0,
                                           frame, kDataV2HeaderSize);
        return ok == 1 && tag_len == kAeadTagSize;
    }
};

DataChannelCipher::DataChannelCipher() : impl_(std::make_unique<Impl>()) {}
DataChannelCipher::~DataChannelCipher() = default;

bool DataChannelCipher::init(DataCipherKind kind,
                             const std::array<uint8_t, 256>& material,
                             bool is_server,
                             uint8_t key_id,
                             uint32_t peer_id) {
    if (peer_id > 0xFFFFFFu || key_id > 7) return false;

    const EVP_AEAD* aead = EVP_aead_aes_256_gcm();
    size_t key_len = 32;
    switch (kind) {
        case DataCipherKind::Aes256Gcm:
            aead = EVP_aead_aes_256_gcm();
            key_len = 32;
            break;
        case DataCipherKind::Aes128Gcm:
            aead = EVP_aead_aes_128_gcm();
            key_len = 16;
            break;
        case DataCipherKind::ChaCha20Poly1305:
            aead = EVP_aead_chacha20_poly1305();
            key_len = 32;
            break;
    }

    const uint8_t* client_block = material.data();
    const uint8_t* server_block = material.data() + 128;
    const uint8_t* send_block = is_server ? server_block : client_block;
    const uint8_t* recv_block = is_server ? client_block : server_block;

    EVP_AEAD_CTX_cleanup(&impl_->send_ctx);
    EVP_AEAD_CTX_cleanup(&impl_->recv_ctx);
    if (EVP_AEAD_CTX_init(&impl_->send_ctx, aead, send_block, key_len,
                          kAeadTagSize, nullptr) != 1) {
        return false;
    }
    if (EVP_AEAD_CTX_init(&impl_->recv_ctx, aead, recv_block, key_len,
                          kAeadTagSize, nullptr) != 1) {
        return false;
    }

    // OpenVPN AEAD implicit IV: first 8 bytes of the 64-byte HMAC slot (offset 64..72).
    std::memcpy(impl_->send_salt.data(), send_block + 64, 8);
    std::memcpy(impl_->recv_salt.data(), recv_block + 64, 8);

    uint32_t op_peer = (uint32_t((DataV2 << kOpcodeShift) | (key_id & kKeyIdMask)) << 24) |
                       (peer_id & 0xFFFFFFu);
    impl_->peer_header[0] = static_cast<uint8_t>((op_peer >> 24) & 0xFFu);
    impl_->peer_header[1] = static_cast<uint8_t>((op_peer >> 16) & 0xFFu);
    impl_->peer_header[2] = static_cast<uint8_t>((op_peer >> 8) & 0xFFu);
    impl_->peer_header[3] = static_cast<uint8_t>(op_peer & 0xFFu);

    impl_->next_tx_id = 0;
    impl_->highest_rx_id = 0;
    impl_->window_lo = 0;
    impl_->window_hi = 0;
    impl_->initialized = true;
    return true;
}

bool DataChannelCipher::seal_into(const uint8_t* plaintext, size_t len,
                                  std::vector<uint8_t>& out_frame) {
    if (!impl_->initialized || impl_->next_tx_id == UINT32_MAX) return false;
    const size_t frame_len = kDataV2HeaderSize + kAeadTagSize + len;
    if (frame_len > kMaxTcpFrameSize) return false;
    out_frame.resize(frame_len);
    return impl_->seal_body(plaintext, len, out_frame.data());
}

std::optional<std::vector<uint8_t>> DataChannelCipher::seal(const uint8_t* plaintext,
                                                            size_t len) {
    std::vector<uint8_t> frame;
    if (!seal_into(plaintext, len, frame)) return std::nullopt;
    return frame;
}

bool DataChannelCipher::seal_tcp_frame(const uint8_t* plaintext, size_t len,
                                       std::vector<uint8_t>& out_wire) {
    if (!impl_->initialized || impl_->next_tx_id == UINT32_MAX) return false;
    const size_t frame_len = kDataV2HeaderSize + kAeadTagSize + len;
    if (frame_len > kMaxTcpFrameSize) return false;
    out_wire.resize(2 + frame_len);
    uint8_t* dst = out_wire.data();
    dst[0] = static_cast<uint8_t>((frame_len >> 8) & 0xFFu);
    dst[1] = static_cast<uint8_t>(frame_len & 0xFFu);
    return impl_->seal_body(plaintext, len, dst + 2);
}

bool DataChannelCipher::open(const uint8_t* frame, size_t frame_len,
                             std::vector<uint8_t>& out_plain) {
    if (!impl_->initialized || frame == nullptr ||
        frame_len < kDataV2HeaderSize + kAeadTagSize) {
        return false;
    }
    if (std::memcmp(frame, impl_->peer_header.data(), 4) != 0) {
        return false;
    }
    uint32_t seq = (uint32_t(frame[4]) << 24) | (uint32_t(frame[5]) << 16) |
                   (uint32_t(frame[6]) << 8) | uint32_t(frame[7]);
    if (seq == 0) return false;

    if (seq <= impl_->highest_rx_id) {
        uint32_t delta = impl_->highest_rx_id - seq;
        if (delta >= 128 || impl_->window_test(delta)) {
            return false;
        }
    }

    uint8_t nonce[12];
    std::memcpy(nonce, frame + 4, 4);
    std::memcpy(nonce + 4, impl_->recv_salt.data(), 8);

    const size_t ct_len = frame_len - (kDataV2HeaderSize + kAeadTagSize);
    out_plain.resize(ct_len);
    uint8_t dummy = 0;
    uint8_t* out_ptr = ct_len > 0 ? out_plain.data() : &dummy;
    const uint8_t* ct_ptr = ct_len > 0 ? (frame + kDataV2HeaderSize + kAeadTagSize) : &dummy;
    int ok = EVP_AEAD_CTX_open_gather(&impl_->recv_ctx,
                                      out_ptr,
                                      nonce, sizeof(nonce),
                                      ct_ptr, ct_len,
                                      frame + kDataV2HeaderSize, kAeadTagSize,
                                      frame, kDataV2HeaderSize);
    if (ok != 1) {
        return false;
    }

    // Advance replay window only after AEAD authentication succeeds!
    if (seq > impl_->highest_rx_id) {
        impl_->window_shift(seq - impl_->highest_rx_id);
        impl_->highest_rx_id = seq;
        impl_->window_set(0);
    } else {
        impl_->window_set(impl_->highest_rx_id - seq);
    }
    return true;
}

std::optional<std::vector<uint8_t>> DataChannelCipher::open(const uint8_t* frame,
                                                            size_t frame_len) {
    std::vector<uint8_t> plain;
    if (!open(frame, frame_len, plain)) return std::nullopt;
    return plain;
}

}  // namespace kerlico::openvpn
