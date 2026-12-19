#include "ip_stack.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <bit>
#include <cmath>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>

namespace kerlico::ip_stack {

namespace {

constexpr uint8_t kProtoIcmpV4 = 1;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;
constexpr uint8_t kProtoIcmpV6 = 58;

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

constexpr size_t kMaxRcvBuffer = 256 * 1024;
constexpr size_t kMaxSndBuffer = 256 * 1024;
constexpr size_t kMaxOooSegments = 64;
constexpr int kMaxTcpRetries = 8;
constexpr int kMaxSynReceivedRetries = 3;
constexpr int kSynReceivedTimeoutSec = 10;
constexpr int kTcpIdleSeconds = 300;
constexpr int kUdpIdleSeconds = 60;

// RFC 6298 initial RTO = 1000ms, clamped to [200ms, 60000ms].
constexpr uint32_t kInitialRtoMs = 1000;
constexpr uint32_t kMinRtoMs = 200;
constexpr uint32_t kMaxRtoMs = 60000;

// RFC 9293 §3.8.6.1 zero-window persist probe backoff: 500ms -> 5000ms cap.
constexpr uint32_t kInitialPersistMs = 500;
constexpr uint32_t kMaxPersistMs = 5000;

inline bool seq_lt(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) < 0;
}
inline bool seq_le(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) <= 0;
}
inline bool seq_gt(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) > 0;
}
inline bool seq_ge(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) >= 0;
}

uint16_t compute_max_mss(uint16_t mtu, bool is_v4) {
    const size_t hdr = (is_v4 ? 20u : 40u) + 20u;
    const uint16_t raw = (mtu > hdr) ? static_cast<uint16_t>(mtu - hdr) : uint16_t(1200);
    return std::max<uint16_t>(128u, raw);
}

uint16_t clamp_peer_mss(uint16_t peer_mss, uint16_t max_mss) {
    const uint16_t safe_max = std::max<uint16_t>(128u, max_mss);
    const uint16_t min_mss = std::min<uint16_t>(536u, safe_max);
    return std::clamp<uint16_t>(peer_mss, min_mss, safe_max);
}

uint32_t random_u32() {
    uint32_t v = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v)) != 1) {
        v = 0x12345678u;
    }
    return v;
}

uint32_t ones_complement_add(const uint8_t* data, size_t len, uint32_t sum = 0) {
    if (data == nullptr || len == 0) return sum;
    uint64_t acc = 0;
    while (len >= 32) {
        uint64_t w0, w1, w2, w3;
        std::memcpy(&w0, data, 8);
        std::memcpy(&w1, data + 8, 8);
        std::memcpy(&w2, data + 16, 8);
        std::memcpy(&w3, data + 24, 8);
        acc += (w0 & 0xFFFFFFFFULL) + (w0 >> 32);
        acc += (w1 & 0xFFFFFFFFULL) + (w1 >> 32);
        acc += (w2 & 0xFFFFFFFFULL) + (w2 >> 32);
        acc += (w3 & 0xFFFFFFFFULL) + (w3 >> 32);
        data += 32;
        len -= 32;
    }
    while (len >= 8) {
        uint64_t w;
        std::memcpy(&w, data, 8);
        acc += (w & 0xFFFFFFFFULL) + (w >> 32);
        data += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        std::memcpy(&w, data, 4);
        acc += w;
        data += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        std::memcpy(&w, data, 2);
        acc += w;
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        if constexpr (std::endian::native == std::endian::little) {
            acc += uint64_t(data[0]);
        } else {
            acc += uint64_t(data[0]) << 8;
        }
    }
    acc = (acc & 0xFFFFFFFFULL) + (acc >> 32);
    acc = (acc & 0xFFFFFFFFULL) + (acc >> 32);
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    acc = (acc & 0xFFFFULL) + (acc >> 16);
    if constexpr (std::endian::native == std::endian::little) {
        acc = ((acc & 0xFFULL) << 8) | ((acc >> 8) & 0xFFULL);
    }
    return sum + static_cast<uint32_t>(acc);
}

uint16_t fold_and_complement(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint16_t pseudo_header_checksum(const IpAddr& src, const IpAddr& dst,
                                uint8_t proto, const uint8_t* l4, size_t l4_len) {
    uint32_t sum = 0;
    if (src.is_v4()) {
        sum = ones_complement_add(src.bytes.data(), 4, sum);
        sum = ones_complement_add(dst.bytes.data(), 4, sum);
        sum += uint32_t(proto);
        sum += static_cast<uint32_t>(l4_len & 0xFFFFu);
    } else {
        sum = ones_complement_add(src.bytes.data(), 16, sum);
        sum = ones_complement_add(dst.bytes.data(), 16, sum);
        sum += static_cast<uint32_t>((l4_len >> 16) & 0xFFFFu);
        sum += static_cast<uint32_t>(l4_len & 0xFFFFu);
        sum += uint32_t(proto);
    }
    sum = ones_complement_add(l4, l4_len, sum);
    return fold_and_complement(sum);
}

void write_ip_header_in_place(uint8_t* pkt, const IpAddr& src, const IpAddr& dst,
                              uint8_t proto, size_t l4_len, uint16_t ip_id) {
    if (src.is_v4()) {
        size_t total_len = 20 + l4_len;
        pkt[0] = 0x45;
        pkt[1] = 0x00;
        pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
        pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFFu);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFFu);
        pkt[6] = 0x40;  // DF
        pkt[7] = 0x00;
        pkt[8] = 64;    // TTL
        pkt[9] = proto;
        pkt[10] = 0;
        pkt[11] = 0;
        std::memcpy(pkt + 12, src.bytes.data(), 4);
        std::memcpy(pkt + 16, dst.bytes.data(), 4);
        uint16_t csum = fold_and_complement(ones_complement_add(pkt, 20));
        pkt[10] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        pkt[11] = static_cast<uint8_t>(csum & 0xFFu);
    } else {
        pkt[0] = 0x60;
        pkt[1] = 0x00;
        pkt[2] = 0x00;
        pkt[3] = 0x00;
        pkt[4] = static_cast<uint8_t>((l4_len >> 8) & 0xFFu);
        pkt[5] = static_cast<uint8_t>(l4_len & 0xFFu);
        pkt[6] = proto;
        pkt[7] = 64;  // Hop Limit
        std::memcpy(pkt + 8, src.bytes.data(), 16);
        std::memcpy(pkt + 24, dst.bytes.data(), 16);
    }
}

std::vector<uint8_t> build_tcp_ip_packet_raw(const IpAddr& src_ip, uint16_t src_port,
                                             const IpAddr& dst_ip, uint16_t dst_port,
                                             uint32_t seq, uint32_t ack,
                                             uint8_t flags, uint16_t window,
                                             const uint8_t* opt_data, size_t opt_len,
                                             const uint8_t* payload, size_t payload_len,
                                             uint16_t ip_id) {
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_opt_len = (opt_data != nullptr) ? opt_len : 0;
    const size_t padded_opts = (actual_opt_len + 3) & ~size_t(3);
    const size_t tcp_hdr_len = 20 + padded_opts;
    const size_t actual_payload_len = (payload != nullptr) ? payload_len : 0;
    const size_t tcp_total = tcp_hdr_len + actual_payload_len;

    std::vector<uint8_t> pkt;
    pkt.reserve(ip_hdr_len + tcp_total);
    pkt.resize(ip_hdr_len + tcp_hdr_len);

    write_ip_header_in_place(pkt.data(), src_ip, dst_ip, kProtoTcp, tcp_total, ip_id);

    uint8_t* tcp = pkt.data() + ip_hdr_len;
    tcp[0] = static_cast<uint8_t>((src_port >> 8) & 0xFFu);
    tcp[1] = static_cast<uint8_t>(src_port & 0xFFu);
    tcp[2] = static_cast<uint8_t>((dst_port >> 8) & 0xFFu);
    tcp[3] = static_cast<uint8_t>(dst_port & 0xFFu);
    tcp[4] = static_cast<uint8_t>((seq >> 24) & 0xFFu);
    tcp[5] = static_cast<uint8_t>((seq >> 16) & 0xFFu);
    tcp[6] = static_cast<uint8_t>((seq >> 8) & 0xFFu);
    tcp[7] = static_cast<uint8_t>(seq & 0xFFu);
    tcp[8] = static_cast<uint8_t>((ack >> 24) & 0xFFu);
    tcp[9] = static_cast<uint8_t>((ack >> 16) & 0xFFu);
    tcp[10] = static_cast<uint8_t>((ack >> 8) & 0xFFu);
    tcp[11] = static_cast<uint8_t>(ack & 0xFFu);
    tcp[12] = static_cast<uint8_t>((tcp_hdr_len / 4) << 4);
    tcp[13] = flags;
    tcp[14] = static_cast<uint8_t>((window >> 8) & 0xFFu);
    tcp[15] = static_cast<uint8_t>(window & 0xFFu);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;

    if (actual_opt_len > 0) {
        std::memcpy(tcp + 20, opt_data, actual_opt_len);
        for (size_t i = actual_opt_len; i < padded_opts; ++i) {
            tcp[20 + i] = 1;  // NOP padding
        }
    }
    if (actual_payload_len > 0) {
        pkt.insert(pkt.end(), payload, payload + actual_payload_len);
        tcp = pkt.data() + ip_hdr_len;
    }

    uint16_t csum = pseudo_header_checksum(src_ip, dst_ip, kProtoTcp, tcp, tcp_total);
    tcp[16] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
    tcp[17] = static_cast<uint8_t>(csum & 0xFFu);
    return pkt;
}

class ByteRingBuffer {
public:
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }

    void append(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        ensure_capacity(size_ + len);
        const size_t cap = buf_.size();
        const size_t tail = (head_ + size_) & (cap - 1);
        const size_t first = std::min(len, cap - tail);
        std::memcpy(buf_.data() + tail, src, first);
        if (len > first) {
            std::memcpy(buf_.data(), src + first, len - first);
        }
        size_ += len;
    }

    size_t pop(uint8_t* dst, size_t len) {
        const size_t n = std::min(len, size_);
        if (n == 0) return 0;
        const size_t cap = buf_.size();
        if (dst != nullptr) {
            const size_t first = std::min(n, cap - head_);
            std::memcpy(dst, buf_.data() + head_, first);
            if (n > first) {
                std::memcpy(dst + first, buf_.data(), n - first);
            }
        }
        head_ = (head_ + n) & (cap - 1);
        size_ -= n;
        if (size_ == 0) head_ = 0;
        return n;
    }

    void release() {
        std::vector<uint8_t>().swap(buf_);
        head_ = 0;
        size_ = 0;
    }

private:
    void ensure_capacity(size_t needed) {
        if (needed <= buf_.size()) return;
        size_t new_cap = buf_.empty() ? 16'384 : buf_.size();
        while (new_cap < needed) {
            new_cap <<= 1;
        }
        std::vector<uint8_t> next(new_cap);
        if (size_ > 0) {
            const size_t cap = buf_.size();
            const size_t first = std::min(size_, cap - head_);
            std::memcpy(next.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(next.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_ = std::move(next);
        head_ = 0;
    }

    std::vector<uint8_t> buf_;
    size_t head_{0};
    size_t size_{0};
};

struct ParsedIpPacket {
    IpAddr src{};
    IpAddr dst{};
    uint8_t proto{0};
    const uint8_t* l4{nullptr};
    size_t l4_len{0};
};

std::optional<ParsedIpPacket> parse_ip_packet(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 20) return std::nullopt;
    uint8_t version = data[0] >> 4;
    if (version == 4) {
        size_t ihl = static_cast<size_t>(data[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > len) return std::nullopt;
        uint16_t total_len = static_cast<uint16_t>((uint16_t(data[2]) << 8) | data[3]);
        if (total_len < ihl || total_len > len) return std::nullopt;
        // Reject fragmented IPv4 packets (MF=0x2000 or offset != 0).
        uint16_t frag = static_cast<uint16_t>((uint16_t(data[6]) << 8) | data[7]);
        if ((frag & 0x3FFFu) != 0) return std::nullopt;
        if (fold_and_complement(ones_complement_add(data, ihl)) != 0) {
            return std::nullopt;
        }
        ParsedIpPacket out;
        out.src.family = 4;
        out.dst.family = 4;
        std::memcpy(out.src.bytes.data(), data + 12, 4);
        std::memcpy(out.dst.bytes.data(), data + 16, 4);
        out.proto = data[9];
        out.l4 = data + ihl;
        out.l4_len = total_len - ihl;
        return out;
    }
    if (version == 6) {
        if (len < 40) return std::nullopt;
        uint16_t pay_len = static_cast<uint16_t>((uint16_t(data[4]) << 8) | data[5]);
        if (40 + static_cast<size_t>(pay_len) > len) return std::nullopt;
        ParsedIpPacket out;
        out.src.family = 6;
        out.dst.family = 6;
        std::memcpy(out.src.bytes.data(), data + 8, 16);
        std::memcpy(out.dst.bytes.data(), data + 24, 16);

        uint8_t next_hdr = data[6];
        size_t offset = 40;
        size_t total = 40 + static_cast<size_t>(pay_len);
        for (int ext = 0; ext < 6; ++ext) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                if (offset + 8 > total) return std::nullopt;
                size_t ext_len = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
                if (offset + ext_len > total) return std::nullopt;
                next_hdr = data[offset];
                offset += ext_len;
            } else {
                break;
            }
        }
        out.proto = next_hdr;
        out.l4 = data + offset;
        out.l4_len = total - offset;
        return out;
    }
    return std::nullopt;
}

struct ParsedTcpSegment {
    uint16_t src_port{0};
    uint16_t dst_port{0};
    uint32_t seq{0};
    uint32_t ack{0};
    uint8_t flags{0};
    uint16_t window{0};
    std::optional<uint16_t> mss;
    std::optional<uint8_t> ws_shift;
    const uint8_t* payload{nullptr};
    size_t payload_len{0};
};

std::optional<ParsedTcpSegment> parse_tcp_segment(const IpAddr& src_ip,
                                                  const IpAddr& dst_ip,
                                                  const uint8_t* l4,
                                                  size_t l4_len) {
    if (l4 == nullptr || l4_len < 20) return std::nullopt;
    size_t hdr_len = static_cast<size_t>(l4[12] >> 4) * 4;
    if (hdr_len < 20 || hdr_len > l4_len) return std::nullopt;
    if (pseudo_header_checksum(src_ip, dst_ip, kProtoTcp, l4, l4_len) != 0) {
        return std::nullopt;
    }
    ParsedTcpSegment seg;
    seg.src_port = static_cast<uint16_t>((uint16_t(l4[0]) << 8) | l4[1]);
    seg.dst_port = static_cast<uint16_t>((uint16_t(l4[2]) << 8) | l4[3]);
    if (seg.src_port == 0 || seg.dst_port == 0) return std::nullopt;
    seg.seq = (uint32_t(l4[4]) << 24) | (uint32_t(l4[5]) << 16) |
              (uint32_t(l4[6]) << 8) | uint32_t(l4[7]);
    seg.ack = (uint32_t(l4[8]) << 24) | (uint32_t(l4[9]) << 16) |
              (uint32_t(l4[10]) << 8) | uint32_t(l4[11]);
    seg.flags = l4[13];
    seg.window = static_cast<uint16_t>((uint16_t(l4[14]) << 8) | l4[15]);
    seg.payload = l4 + hdr_len;
    seg.payload_len = l4_len - hdr_len;

    // Parse TCP options (MSS=2, WS=3).
    size_t opt_pos = 20;
    while (opt_pos < hdr_len) {
        uint8_t kind = l4[opt_pos];
        if (kind == 0) break;  // EOL
        if (kind == 1) {       // NOP
            ++opt_pos;
            continue;
        }
        if (opt_pos + 1 >= hdr_len) break;
        uint8_t olen = l4[opt_pos + 1];
        if (olen < 2 || opt_pos + olen > hdr_len) break;
        if (kind == 2 && olen == 4) {
            seg.mss = static_cast<uint16_t>((uint16_t(l4[opt_pos + 2]) << 8) |
                                            l4[opt_pos + 3]);
        } else if (kind == 3 && olen == 3) {
            seg.ws_shift = std::min<uint8_t>(l4[opt_pos + 2], 14);
        }
        opt_pos += olen;
    }
    return seg;
}

}  // namespace

// ---------------------------------------------------------------- IpAddr ---

std::optional<IpAddr> IpAddr::parse(const std::string& text) {
    IpAddr addr;
    in_addr v4{};
    if (::inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        addr.family = 4;
        std::memcpy(addr.bytes.data(), &v4, 4);
        return addr;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        addr.family = 6;
        std::memcpy(addr.bytes.data(), &v6, 16);
        return addr;
    }
    return std::nullopt;
}

IpAddr IpAddr::from_v4_host_u32(uint32_t host_order_ip) {
    IpAddr addr;
    addr.family = 4;
    addr.bytes[0] = static_cast<uint8_t>((host_order_ip >> 24) & 0xFFu);
    addr.bytes[1] = static_cast<uint8_t>((host_order_ip >> 16) & 0xFFu);
    addr.bytes[2] = static_cast<uint8_t>((host_order_ip >> 8) & 0xFFu);
    addr.bytes[3] = static_cast<uint8_t>(host_order_ip & 0xFFu);
    return addr;
}

uint32_t IpAddr::to_v4_host_u32() const {
    return (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) |
           (uint32_t(bytes[2]) << 8) | uint32_t(bytes[3]);
}

std::string IpAddr::to_string() const {
    if (family == 4) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (family == 6) {
        char buf[INET6_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }
    return {};
}

std::optional<IpCidr> IpCidr::parse(const std::string& text) {
    auto slash = text.find('/');
    std::string ip_part = (slash == std::string::npos) ? text : text.substr(0, slash);
    auto ip = IpAddr::parse(ip_part);
    if (!ip.has_value()) return std::nullopt;

    int max_prefix = ip->is_v4() ? 32 : 128;
    int prefix = max_prefix;
    if (slash != std::string::npos) {
        std::string pstr = text.substr(slash + 1);
        if (pstr.empty()) return std::nullopt;
        for (char c : pstr) {
            if (c < '0' || c > '9') return std::nullopt;
        }
        try {
            prefix = std::stoi(pstr);
        } catch (...) {
            return std::nullopt;
        }
        if (prefix < 0 || prefix > max_prefix) return std::nullopt;
    }

    IpCidr cidr;
    cidr.network.family = ip->family;
    cidr.prefix = prefix;
    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0) {
        std::memcpy(cidr.network.bytes.data(), ip->bytes.data(), static_cast<size_t>(full_bytes));
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        cidr.network.bytes[static_cast<size_t>(full_bytes)] =
            static_cast<uint8_t>(ip->bytes[static_cast<size_t>(full_bytes)] & mask);
    }
    return cidr;
}

bool IpCidr::contains(const IpAddr& addr) const {
    if (addr.family != network.family || !addr.valid()) return false;
    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0 &&
        std::memcmp(addr.bytes.data(), network.bytes.data(), static_cast<size_t>(full_bytes)) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        if ((addr.bytes[static_cast<size_t>(full_bytes)] & mask) !=
            network.bytes[static_cast<size_t>(full_bytes)]) {
            return false;
        }
    }
    return true;
}

bool trim_and_extract_ips(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip) {
    if (packet.size() < 20) return false;
    uint8_t ver = packet[0] >> 4;
    if (ver == 4) {
        size_t ihl = static_cast<size_t>(packet[0] & 0x0Fu) * 4;
        uint16_t tot = static_cast<uint16_t>((uint16_t(packet[2]) << 8) | packet[3]);
        if (ihl < 20 || tot < ihl || tot > packet.size()) return false;
        packet.resize(tot);
        src_ip.family = 4;
        src_ip.bytes.fill(0);
        dst_ip.family = 4;
        dst_ip.bytes.fill(0);
        std::memcpy(src_ip.bytes.data(), packet.data() + 12, 4);
        std::memcpy(dst_ip.bytes.data(), packet.data() + 16, 4);
        return true;
    }
    if (ver == 6) {
        if (packet.size() < 40) return false;
        uint16_t pay = static_cast<uint16_t>((uint16_t(packet[4]) << 8) | packet[5]);
        size_t tot = 40 + static_cast<size_t>(pay);
        if (tot > packet.size()) return false;
        packet.resize(tot);
        src_ip.family = 6;
        dst_ip.family = 6;
        std::memcpy(src_ip.bytes.data(), packet.data() + 8, 16);
        std::memcpy(dst_ip.bytes.data(), packet.data() + 24, 16);
        return true;
    }
    return false;
}

std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id) {
    const size_t ip_hdr_len = src_ip.is_v4() ? 20 : 40;
    const size_t actual_payload_len = (payload != nullptr) ? payload_len : 0;
    const size_t udp_len = 8 + actual_payload_len;

    std::vector<uint8_t> pkt;
    pkt.reserve(ip_hdr_len + udp_len);
    pkt.resize(ip_hdr_len + 8);

    write_ip_header_in_place(pkt.data(), src_ip, dst_ip, kProtoUdp, udp_len, ip_id);

    uint8_t* udp = pkt.data() + ip_hdr_len;
    udp[0] = static_cast<uint8_t>((src_port >> 8) & 0xFFu);
    udp[1] = static_cast<uint8_t>(src_port & 0xFFu);
    udp[2] = static_cast<uint8_t>((dst_port >> 8) & 0xFFu);
    udp[3] = static_cast<uint8_t>(dst_port & 0xFFu);
    udp[4] = static_cast<uint8_t>((udp_len >> 8) & 0xFFu);
    udp[5] = static_cast<uint8_t>(udp_len & 0xFFu);
    udp[6] = 0;
    udp[7] = 0;

    if (actual_payload_len > 0) {
        pkt.insert(pkt.end(), payload, payload + actual_payload_len);
        udp = pkt.data() + ip_hdr_len;
    }

    uint16_t csum = pseudo_header_checksum(src_ip, dst_ip, kProtoUdp, udp, udp_len);
    if (csum == 0) csum = 0xFFFFu;
    udp[6] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
    udp[7] = static_cast<uint8_t>(csum & 0xFFu);
    return pkt;
}

std::vector<uint8_t> build_tcp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint32_t ack,
                                         uint8_t flags, uint16_t window,
                                         const std::vector<uint8_t>& options,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id) {
    return build_tcp_ip_packet_raw(src_ip, src_port, dst_ip, dst_port, seq, ack, flags, window,
                                   options.empty() ? nullptr : options.data(), options.size(),
                                   payload, payload_len, ip_id);
}

// ------------------------------------------------------------ WorkerReaper ---

void WorkerReaper::begin_shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    shutdown_ = true;
}

bool WorkerReaper::spawn(std::function<void()> fn) {
    reap_finished();
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutdown_) return false;
    auto entry = std::make_shared<Entry>();
    entry->thread = std::thread([entry, task = std::move(fn)]() mutable {
        task();
        entry->done.store(true, std::memory_order_release);
    });
    workers_.push_back(std::move(entry));
    return true;
}

void WorkerReaper::reap_finished() {
    std::vector<std::shared_ptr<Entry>> finished;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = workers_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& e : finished) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

void WorkerReaper::join_all() {
    std::vector<std::shared_ptr<Entry>> remaining;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_ = true;
        remaining.swap(workers_);
    }
    for (auto& e : remaining) {
        if (e->thread.joinable()) {
            e->thread.join();
        }
    }
}

// --------------------------------------------------------------- UdpFlow ---

class UserSpaceStack::UdpFlow {
public:
    UdpFlow(UserSpaceStack& owner, FlowTuple tuple)
        : owner_(owner), tuple_(tuple),
          last_active_(std::chrono::steady_clock::now()) {}

    void enqueue(std::vector<uint8_t> datagram) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            if (rx_queue_.size() < 512) {
                rx_queue_.push_back(std::move(datagram));
            }
            last_active_ = std::chrono::steady_clock::now();
        }
        cv_.notify_one();
    }

    size_t read(uint8_t* buffer, size_t capacity) {
        std::unique_lock<std::mutex> lock(mutex_);
        bool ready = cv_.wait_for(lock, std::chrono::seconds(kUdpIdleSeconds), [&] {
            return !rx_queue_.empty() || closed_;
        });
        if (!rx_queue_.empty()) {
            auto& front = rx_queue_.front();
            size_t n = std::min(capacity, front.size());
            if (n > 0 && buffer != nullptr) {
                std::memcpy(buffer, front.data(), n);
            }
            rx_queue_.pop_front();
            if (rx_queue_.empty() && closed_) {
                std::deque<std::vector<uint8_t>>().swap(rx_queue_);
            }
            last_active_ = std::chrono::steady_clock::now();
            return n;
        }
        if (!ready) {
            closed_ = true;
            return 0;
        }
        if (aborted_) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return 0;
    }

    size_t write(const uint8_t* data, size_t length) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) throw OpenError(OpenError::Kind::Transport);
            last_active_ = std::chrono::steady_clock::now();
        }
        size_t ip_overhead = (tuple_.dst_ip.is_v4() ? 20 : 40) + 8;
        size_t max_payload = owner_.mtu() > ip_overhead ? (owner_.mtu() - ip_overhead) : 1200;
        if (length > max_payload) {
            // Oversized UDP datagram beyond tunnel MTU: drop silently.
            return length;
        }
        uint16_t ip_id = owner_.next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        auto pkt = build_udp_ip_packet(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       data, length, ip_id);
        owner_.send_fn_(tuple_.peer_id, std::move(pkt));
        return length;
    }

    void close(bool abort_flag) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            if (abort_flag) {
                aborted_ = true;
                std::deque<std::vector<uint8_t>>().swap(rx_queue_);
            } else if (rx_queue_.empty()) {
                std::deque<std::vector<uint8_t>>().swap(rx_queue_);
            }
        }
        cv_.notify_all();
    }

    bool should_prune(std::chrono::steady_clock::time_point now) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_) return true;
        if (now - last_active_ > std::chrono::seconds(kUdpIdleSeconds + 5)) {
            closed_ = true;
            cv_.notify_all();
            return true;
        }
        return false;
    }

private:
    UserSpaceStack& owner_;
    FlowTuple tuple_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::vector<uint8_t>> rx_queue_;
    std::chrono::steady_clock::time_point last_active_;
    bool closed_{false};
    bool aborted_{false};
};

class UserSpaceStack::UdpFlowStream : public TunnelStream {
public:
    UdpFlowStream(std::shared_ptr<UdpFlow> flow, bool close_on_destroy)
        : flow_(std::move(flow)), close_on_destroy_(close_on_destroy) {}

    ~UdpFlowStream() override {
        if (close_on_destroy_) flow_->close(false);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return flow_->read(buffer, capacity);
    }
    size_t write(const uint8_t* data, size_t length) override {
        return flow_->write(data, length);
    }
    void report_connect(bool ok) override {
        if (!ok) flow_->close(true);
    }
    void finish_downlink() override {
        flow_->close(false);
    }
    void abort() override {
        flow_->close(true);
    }

private:
    std::shared_ptr<UdpFlow> flow_;
    bool close_on_destroy_{false};
};

// --------------------------------------------------------------- TcpConn ---

class UserSpaceStack::TcpConn {
public:
    enum class State {
        SynReceived,
        SynSent,
        Established,
        CloseWait,
        FinWait,
        LastAck,
        TimeWait,
        Closed,
    };

    struct TxSeg {
        uint32_t seq{0};
        uint8_t flags{0};
        std::vector<uint8_t> payload;
        size_t offset{0};
        std::chrono::steady_clock::time_point sent_at{};
        uint32_t rto_ms{kInitialRtoMs};
        int retries{0};

        const uint8_t* payload_data() const { return payload.data() + offset; }
        size_t payload_len() const { return payload.size() - offset; }
        size_t seq_len() const {
            return payload_len() + ((flags & kTcpFin) ? 1u : 0u);
        }
    };

    struct OooSeg {
        uint32_t seq{0};
        std::vector<uint8_t> payload;
        bool has_fin{false};
    };

    // Server-side constructor (from incoming SYN): sends SYN|ACK immediately
    // and waits in `SynReceived` until the peer's ACK completes the 3-way
    // handshake before spawning an Outbound flow (prevents SYN flood thread exhaustion).
    static std::shared_ptr<TcpConn> create_server(UserSpaceStack& owner,
                                                  const FlowTuple& tuple,
                                                  const ParsedTcpSegment& syn,
                                                  std::vector<uint8_t>& out_syn_ack_pkt) {
        auto conn = std::shared_ptr<TcpConn>(new TcpConn(owner, tuple));
        const uint16_t max_mss = compute_max_mss(owner.mtu(), tuple.dst_ip.is_v4());
        conn->local_mss_ = max_mss;
        conn->peer_mss_ = syn.mss.has_value()
                              ? clamp_peer_mss(*syn.mss, max_mss)
                              : max_mss;
        if (syn.ws_shift.has_value()) {
            conn->use_ws_ = true;
            conn->snd_ws_ = *syn.ws_shift;
            conn->rcv_ws_ = 2;
        }
        conn->irs_ = syn.seq;
        conn->rcv_nxt_ = syn.seq + 1;
        conn->iss_ = random_u32();
        conn->snd_una_ = conn->iss_;
        conn->snd_nxt_ = conn->iss_ + 1;
        conn->snd_wl1_ = syn.seq;
        conn->snd_wl2_ = conn->iss_;
        conn->has_snd_wl_ = false;
        conn->peer_wnd_ = std::max<uint32_t>(syn.window, conn->peer_mss_);
        conn->state_ = State::SynReceived;
        conn->dispatched_ = false;
        auto now = std::chrono::steady_clock::now();
        conn->syn_created_at_ = now;
        conn->syn_sent_at_ = now;
        conn->syn_rto_ms_ = kInitialRtoMs;
        conn->syn_retries_ = 0;
        out_syn_ack_pkt = conn->build_syn_packet_locked(true);
        return conn;
    }

    // Client-side constructor (active open).
    static std::shared_ptr<TcpConn> create_client(UserSpaceStack& owner,
                                                  const FlowTuple& tuple,
                                                  std::vector<uint8_t>& out_syn_pkt) {
        auto conn = std::shared_ptr<TcpConn>(new TcpConn(owner, tuple));
        const uint16_t max_mss = compute_max_mss(owner.mtu(), tuple.dst_ip.is_v4());
        conn->local_mss_ = max_mss;
        conn->peer_mss_ = max_mss;
        conn->use_ws_ = true;
        conn->rcv_ws_ = 2;
        conn->snd_ws_ = 0;
        conn->iss_ = random_u32();
        conn->snd_una_ = conn->iss_;
        conn->snd_nxt_ = conn->iss_ + 1;
        conn->state_ = State::SynSent;
        conn->dispatched_ = true;
        auto now = std::chrono::steady_clock::now();
        conn->syn_created_at_ = now;
        conn->syn_sent_at_ = now;
        conn->syn_rto_ms_ = 250;
        conn->syn_retries_ = 0;
        out_syn_pkt = conn->build_syn_packet_locked(false);
        return conn;
    }

    bool is_closed_or_timewait() {
        std::lock_guard<std::mutex> lock(mutex_);
        return state_ == State::Closed || state_ == State::TimeWait;
    }

    bool wait_client_connected(int timeout_ms) {
        std::unique_lock<std::mutex> lock(mutex_);
        connect_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [&] {
            return state_ == State::Established || state_ == State::CloseWait ||
                   state_ == State::Closed || aborted_;
        });
        if (state_ == State::Established || state_ == State::CloseWait) {
            return !aborted_;
        }
        state_ = State::Closed;
        aborted_ = true;
        closed_at_ = std::chrono::steady_clock::now();
        return false;
    }

    void report_connect(bool ok) {
        if (ok) return;  // 3-way handshake already completed before Outbound dispatch.
        std::vector<uint8_t> pkt;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (aborted_ || state_ == State::Closed) return;
            pkt = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck);
            mark_aborted_locked();
        }
        if (!pkt.empty()) {
            owner_.send_fn_(tuple_.peer_id, std::move(pkt));
        }
    }

    void on_segment(const ParsedTcpSegment& seg,
                    std::vector<std::vector<uint8_t>>& out_pkts,
                    bool& became_established) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        last_active_ = now;
        if (state_ == State::Closed) return;

        // 1. Handle SYN_SENT (Client Landing mode).
        if (state_ == State::SynSent) {
            if (seg.flags & kTcpRst) {
                if (!(seg.flags & kTcpAck) || seg.ack == snd_nxt_) {
                    mark_aborted_locked();
                }
                return;
            }
            if ((seg.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) &&
                seg.ack == snd_nxt_) {
                irs_ = seg.seq;
                rcv_nxt_ = seg.seq + 1;
                snd_una_ = seg.ack;
                if (seg.mss.has_value()) {
                    peer_mss_ = clamp_peer_mss(*seg.mss, local_mss_);
                }
                if (seg.ws_shift.has_value()) {
                    snd_ws_ = *seg.ws_shift;
                } else {
                    // Per RFC 7323 §2.2: both sides must send WS in SYN to enable scaling.
                    use_ws_ = false;
                    snd_ws_ = 0;
                    rcv_ws_ = 0;
                }
                peer_wnd_ = std::max<uint32_t>(seg.window, peer_mss_);
                snd_wl1_ = seg.seq;
                snd_wl2_ = seg.ack;
                has_snd_wl_ = true;
                if (syn_retries_ == 0) {
                    auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      now - syn_sent_at_)
                                      .count();
                    update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                }
                state_ = State::Established;
                out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
                connect_cv_.notify_all();
                write_cv_.notify_all();
            }
            return;
        }

        // 2. Retransmitted SYN while server is waiting for handshake ACK.
        if ((seg.flags & kTcpSyn) && !(seg.flags & kTcpAck) && !(seg.flags & kTcpRst)) {
            if (seg.seq == irs_ && state_ == State::SynReceived) {
                out_pkts.push_back(build_syn_packet_locked(true));
            }
            return;
        }

        // 3. Handle RST.
        if (seg.flags & kTcpRst) {
            uint32_t wnd = static_cast<uint32_t>(available_rcv_window_locked());
            if (seq_ge(seg.seq, rcv_nxt_ - 1) && seq_le(seg.seq, rcv_nxt_ + wnd + 1)) {
                mark_aborted_locked();
            }
            return;
        }

        if (!(seg.flags & kTcpAck)) return;

        // 4. Transition SYN_RECEIVED -> ESTABLISHED on valid ACK.
        if (state_ == State::SynReceived) {
            if (seq_gt(seg.ack, iss_) && seq_le(seg.ack, snd_nxt_)) {
                snd_una_ = seg.ack;
                peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
                snd_wl1_ = seg.seq;
                snd_wl2_ = seg.ack;
                has_snd_wl_ = true;
                if (peer_wnd_ == 0) {
                    persist_sent_at_ = now;
                    persist_rto_ms_ = kInitialPersistMs;
                }
                if (syn_retries_ == 0) {
                    auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      now - syn_sent_at_)
                                      .count();
                    update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                }
                state_ = State::Established;
                if (!dispatched_) {
                    dispatched_ = true;
                    became_established = true;
                }
                connect_cv_.notify_all();
                write_cv_.notify_all();
            } else {
                out_pkts.push_back(build_ctrl_packet_locked(seg.ack, 0, kTcpRst));
                return;
            }
        }

        // 5. Process ACK & RFC 9293 §3.10.7.4 SND.WL1/SND.WL2 window update ordering.
        if (seq_gt(seg.ack, snd_nxt_)) {
            // ACK for unsent data: reply with current ACK per RFC 9293.
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            return;
        }

        const bool ack_in_range = seq_le(snd_una_, seg.ack) && seq_le(seg.ack, snd_nxt_);
        const bool window_newer = !has_snd_wl_ ||
                                  seq_lt(snd_wl1_, seg.seq) ||
                                  (snd_wl1_ == seg.seq && seq_le(snd_wl2_, seg.ack));
        const uint32_t prev_wnd = peer_wnd_;
        if (ack_in_range && window_newer) {
            peer_wnd_ = static_cast<uint32_t>(seg.window) << snd_ws_;
            snd_wl1_ = seg.seq;
            snd_wl2_ = seg.ack;
            has_snd_wl_ = true;
            if (prev_wnd > 0 && peer_wnd_ == 0) {
                persist_sent_at_ = now;
                persist_rto_ms_ = kInitialPersistMs;
            } else if (prev_wnd == 0 && peer_wnd_ > 0) {
                persist_rto_ms_ = kInitialPersistMs;
                for (auto& seg_tx : tx_unacked_) {
                    seg_tx.retries = 0;
                    seg_tx.sent_at = now;
                }
                write_cv_.notify_all();
            }
        }

        if (seq_gt(seg.ack, snd_una_)) {
            snd_una_ = seg.ack;
            bool sampled_rtt = false;
            while (!tx_unacked_.empty()) {
                auto& front = tx_unacked_.front();
                uint32_t end_seq = front.seq + static_cast<uint32_t>(front.seq_len());
                if (seq_le(end_seq, snd_una_)) {
                    // Karn's algorithm: update SRTT/RTTVAR only from non-retransmitted segments.
                    if (!sampled_rtt && front.retries == 0) {
                        auto sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                          now - front.sent_at)
                                          .count();
                        update_rtt_locked(static_cast<double>(std::max<int64_t>(1, sample)));
                        sampled_rtt = true;
                    }
                    size_t plen = front.payload_len();
                    in_flight_bytes_ = (in_flight_bytes_ >= plen) ? (in_flight_bytes_ - plen) : 0;
                    tx_unacked_.pop_front();
                } else if (seq_gt(snd_una_, front.seq) && front.payload_len() > 0) {
                    size_t acked = static_cast<size_t>(snd_una_ - front.seq);
                    if (acked < front.payload_len()) {
                        front.offset += acked;
                        front.seq = snd_una_;
                        in_flight_bytes_ =
                            (in_flight_bytes_ >= acked) ? (in_flight_bytes_ - acked) : 0;
                    }
                    break;
                } else {
                    break;
                }
            }
            if (fin_queued_ && tx_unacked_.empty()) {
                std::deque<TxSeg>().swap(tx_unacked_);
            }
            write_cv_.notify_all();
        } else if (peer_wnd_ > 0 && ack_in_range && window_newer) {
            // Window opened up on duplicate ACK.
            write_cv_.notify_all();
        }

        // Check if our FIN was just acknowledged.
        if (fin_queued_ && tx_unacked_.empty()) {
            if (state_ == State::LastAck || (state_ == State::FinWait && peer_eof_)) {
                state_ = State::TimeWait;
                closed_at_ = now;
            }
        }

        // 6. Process payload bytes and/or FIN.
        bool has_fin = (seg.flags & kTcpFin) != 0;
        if (seg.payload_len == 0 && !has_fin) {
            return;
        }
        if (peer_eof_) {
            // Already received FIN; re-ACK in case previous ACK was lost.
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            return;
        }

        uint32_t seg_seq = seg.seq;
        const uint8_t* pay = seg.payload;
        size_t pay_len = seg.payload_len;

        // Trim any bytes already before `rcv_nxt_`.
        if (seq_lt(seg_seq, rcv_nxt_)) {
            uint32_t overlap = rcv_nxt_ - seg_seq;
            if (overlap >= pay_len) {
                if (has_fin && seg_seq + static_cast<uint32_t>(pay_len) == rcv_nxt_) {
                    pay_len = 0;
                    seg_seq = rcv_nxt_;
                } else {
                    // Pure duplicate segment: immediately ACK current `rcv_nxt_`.
                    out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
                    return;
                }
            } else {
                pay += overlap;
                pay_len -= overlap;
                seg_seq = rcv_nxt_;
            }
        }

        size_t avail_wnd = available_rcv_window_locked();
        if (seg_seq == rcv_nxt_) {
            size_t accept_len = std::min(pay_len, avail_wnd);
            if (accept_len < pay_len) {
                // Truncated by receive window: cannot accept trailing FIN yet.
                has_fin = false;
            }
            if (accept_len > 0) {
                rcv_buf_.append(pay, accept_len);
                rcv_nxt_ += static_cast<uint32_t>(accept_len);
            }
            if (has_fin) {
                accept_peer_fin_locked();
            } else {
                drain_ooo_locked();
            }
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
            read_cv_.notify_all();
        } else if (seq_gt(seg_seq, rcv_nxt_)) {
            uint32_t distance = seg_seq - rcv_nxt_;
            if (distance < avail_wnd && ooo_segs_.size() < kMaxOooSegments) {
                size_t keep = std::min(pay_len, avail_wnd - distance);
                bool keep_fin = has_fin && (keep == pay_len);
                bool dup = false;
                for (const auto& existing : ooo_segs_) {
                    if (existing.seq == seg_seq && existing.payload.size() >= keep) {
                        dup = true;
                        break;
                    }
                }
                if (!dup && (keep > 0 || keep_fin)) {
                    OooSeg ooo;
                    ooo.seq = seg_seq;
                    ooo.payload.assign(pay, pay + keep);
                    ooo.has_fin = keep_fin;
                    ooo_segs_.push_back(std::move(ooo));
                }
            }
            // Send duplicate ACK so sender knows `rcv_nxt_`.
            out_pkts.push_back(build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck));
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) {
        std::vector<uint8_t> wnd_update_ack;
        size_t n = 0;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            read_cv_.wait(lock, [&] {
                return unread_bytes_locked() > 0 || peer_eof_ || aborted_ ||
                       state_ == State::Closed;
            });
            size_t unread = unread_bytes_locked();
            if (unread > 0) {
                size_t prev_wnd = available_rcv_window_locked();
                n = rcv_buf_.pop(buffer, std::min(capacity, unread));
                if (rcv_buf_.empty() && (peer_eof_ || aborted_ || state_ == State::Closed)) {
                    rcv_buf_.release();
                }
                size_t new_wnd = available_rcv_window_locked();
                if (prev_wnd < static_cast<size_t>(2 * local_mss_) &&
                    new_wnd >= static_cast<size_t>(2 * local_mss_) &&
                    !aborted_ && state_ != State::Closed) {
                    wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
                }
            } else if (aborted_ || state_ == State::Closed) {
                rcv_buf_.release();
                throw OpenError(OpenError::Kind::Transport);
            } else {
                rcv_buf_.release();
                return 0;  // Clean TCP EOF
            }
        }
        if (!wnd_update_ack.empty()) {
            owner_.send_fn_(tuple_.peer_id, std::move(wnd_update_ack));
        }
        return n;
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
        std::vector<uint8_t> wnd_update_ack;
        int64_t result = -1;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            auto pred = [&] {
                return unread_bytes_locked() > 0 || peer_eof_ || aborted_ ||
                       state_ == State::Closed;
            };
            bool ready = (timeout_ms <= 0)
                             ? pred()
                             : read_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred);
            size_t unread = unread_bytes_locked();
            if (unread > 0) {
                size_t prev_wnd = available_rcv_window_locked();
                size_t n = rcv_buf_.pop(buffer, std::min(capacity, unread));
                if (rcv_buf_.empty() && (peer_eof_ || aborted_ || state_ == State::Closed)) {
                    rcv_buf_.release();
                }
                size_t new_wnd = available_rcv_window_locked();
                if (prev_wnd < static_cast<size_t>(2 * local_mss_) &&
                    new_wnd >= static_cast<size_t>(2 * local_mss_) &&
                    !aborted_ && state_ != State::Closed) {
                    wnd_update_ack = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpAck);
                }
                result = static_cast<int64_t>(n);
            } else if (!ready) {
                return -1;
            } else if (aborted_ || state_ == State::Closed) {
                rcv_buf_.release();
                throw OpenError(OpenError::Kind::Transport);
            } else {
                rcv_buf_.release();
                return 0;
            }
        }
        if (!wnd_update_ack.empty()) {
            owner_.send_fn_(tuple_.peer_id, std::move(wnd_update_ack));
        }
        return result;
    }

    size_t write(const uint8_t* data, size_t length) {
        if (length == 0) return 0;
        size_t sent = 0;
        while (sent < length) {
            std::vector<std::vector<uint8_t>> batch;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                write_cv_.wait(lock, [&] {
                    if (aborted_ || fin_queued_ || state_ == State::Closed) return true;
                    if (state_ != State::Established && state_ != State::CloseWait) return false;
                    return in_flight_bytes_ < send_budget_locked();
                });
                if (aborted_ || fin_queued_ || state_ == State::Closed) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                auto now = std::chrono::steady_clock::now();
                last_active_ = now;
                if (peer_wnd_ == 0 && tx_unacked_.empty()) {
                    persist_sent_at_ = now;
                    persist_rto_ms_ = kInitialPersistMs;
                }
                batch.reserve((length - sent) / std::max<size_t>(1, peer_mss_) + 1);
                while (sent < length && in_flight_bytes_ < send_budget_locked()) {
                    size_t budget = send_budget_locked() - in_flight_bytes_;
                    size_t chunk = std::min({length - sent,
                                             static_cast<size_t>(peer_mss_),
                                             budget});
                    if (chunk == 0) break;

                    TxSeg seg;
                    seg.seq = snd_nxt_;
                    seg.flags = kTcpPsh | kTcpAck;
                    seg.payload.assign(data + sent, data + sent + chunk);
                    seg.sent_at = now;
                    seg.rto_ms = rto_ms_;
                    seg.retries = 0;

                    snd_nxt_ += static_cast<uint32_t>(chunk);
                    in_flight_bytes_ += chunk;
                    sent += chunk;

                    batch.push_back(build_data_packet_locked(seg));
                    tx_unacked_.push_back(std::move(seg));
                }
            }
            for (auto& pkt : batch) {
                owner_.send_fn_(tuple_.peer_id, std::move(pkt));
            }
        }
        return length;
    }

    void finish_downlink() {
        std::vector<uint8_t> fin_pkt;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (aborted_ || fin_queued_ || state_ == State::Closed) return;
            if (state_ != State::Established && state_ != State::CloseWait) {
                mark_aborted_locked();
                return;
            }
            fin_queued_ = true;
            auto now = std::chrono::steady_clock::now();
            TxSeg fin_seg;
            fin_seg.seq = snd_nxt_;
            fin_seg.flags = kTcpFin | kTcpAck;
            fin_seg.sent_at = now;
            fin_seg.rto_ms = rto_ms_;
            fin_seg.retries = 0;
            snd_nxt_ += 1;

            fin_pkt = build_data_packet_locked(fin_seg);
            tx_unacked_.push_back(std::move(fin_seg));

            if (state_ == State::CloseWait) {
                state_ = State::LastAck;
            } else {
                state_ = State::FinWait;
            }
            write_cv_.notify_all();
        }
        if (!fin_pkt.empty()) {
            owner_.send_fn_(tuple_.peer_id, std::move(fin_pkt));
        }
    }

    void abort(bool send_rst) {
        std::vector<uint8_t> rst_pkt;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (state_ == State::Closed) return;
            if (send_rst && state_ != State::SynReceived && state_ != State::TimeWait) {
                rst_pkt = build_ctrl_packet_locked(snd_nxt_, rcv_nxt_, kTcpRst | kTcpAck);
            }
            mark_aborted_locked();
        }
        if (!rst_pkt.empty()) {
            owner_.send_fn_(tuple_.peer_id, std::move(rst_pkt));
        }
    }

    // Returns true if this connection should be removed from the stack table.
    bool on_tick(std::chrono::steady_clock::time_point now,
                 std::vector<std::vector<uint8_t>>& out_pkts) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ == State::Closed) {
            return true;
        }
        if (state_ == State::TimeWait) {
            if ((now - closed_at_) >= std::chrono::milliseconds(500)) {
                if (rcv_buf_.empty()) rcv_buf_.release();
                std::vector<OooSeg>().swap(ooo_segs_);
                std::deque<TxSeg>().swap(tx_unacked_);
                return true;
            }
            return false;
        }
        if (now - last_active_ > std::chrono::seconds(kTcpIdleSeconds)) {
            mark_aborted_locked();
            return true;
        }

        // Retransmit SYN or SYN|ACK if unacknowledged.
        if (state_ == State::SynReceived) {
            if ((now - syn_created_at_) >= std::chrono::seconds(kSynReceivedTimeoutSec)) {
                mark_aborted_locked();
                return true;
            }
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - syn_sent_at_)
                               .count();
            if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
                if (syn_retries_ >= kMaxSynReceivedRetries) {
                    mark_aborted_locked();
                    return true;
                }
                ++syn_retries_;
                syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 4000u);
                syn_sent_at_ = now;
                out_pkts.push_back(build_syn_packet_locked(true));
            }
            return false;
        }
        if (state_ == State::SynSent) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - syn_sent_at_)
                               .count();
            if (elapsed >= static_cast<int64_t>(syn_rto_ms_)) {
                if (syn_retries_ >= kMaxTcpRetries) {
                    mark_aborted_locked();
                    return true;
                }
                ++syn_retries_;
                syn_rto_ms_ = std::min<uint32_t>(syn_rto_ms_ * 2, 3000u);
                syn_sent_at_ = now;
                out_pkts.push_back(build_syn_packet_locked(false));
            }
            return false;
        }

        // RFC 9293 §3.8.6.1: Zero-window persist probing.
        // Do NOT increment the fatal retransmission abort counter while peer_wnd_ == 0.
        if (peer_wnd_ == 0 && !tx_unacked_.empty()) {
            auto persist_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       now - persist_sent_at_)
                                       .count();
            if (persist_elapsed >= static_cast<int64_t>(persist_rto_ms_)) {
                persist_rto_ms_ = std::min<uint32_t>(persist_rto_ms_ * 2, kMaxPersistMs);
                persist_sent_at_ = now;
                const auto& front = tx_unacked_.front();
                if (front.payload_len() > 0) {
                    out_pkts.push_back(build_probe_packet_locked(front.seq, front.payload_data()));
                } else {
                    out_pkts.push_back(build_data_packet_locked(front));
                }
            }
            return false;
        }

        // Retransmit unacknowledged data / FIN segments.
        size_t resent = 0;
        for (auto& seg : tx_unacked_) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - seg.sent_at)
                               .count();
            if (elapsed >= static_cast<int64_t>(seg.rto_ms)) {
                if (seg.retries >= kMaxTcpRetries) {
                    mark_aborted_locked();
                    return true;
                }
                ++seg.retries;
                seg.rto_ms = std::min<uint32_t>(seg.rto_ms * 2, kMaxRtoMs);
                seg.sent_at = now;
                out_pkts.push_back(build_data_packet_locked(seg));
                if (++resent >= 8) break;
            }
        }
        return false;
    }

private:
    TcpConn(UserSpaceStack& owner, FlowTuple tuple)
        : owner_(owner), tuple_(tuple),
          last_active_(std::chrono::steady_clock::now()),
          persist_sent_at_(last_active_) {}

    void update_rtt_locked(double rtt_ms) {
        if (rtt_ms < 1.0) rtt_ms = 1.0;
        if (!has_rtt_) {
            has_rtt_ = true;
            srtt_ms_ = rtt_ms;
            rttvar_ms_ = rtt_ms / 2.0;
        } else {
            rttvar_ms_ = 0.75 * rttvar_ms_ + 0.25 * std::abs(srtt_ms_ - rtt_ms);
            srtt_ms_ = 0.875 * srtt_ms_ + 0.125 * rtt_ms;
        }
        double computed = srtt_ms_ + std::max(50.0, 4.0 * rttvar_ms_);
        rto_ms_ = static_cast<uint32_t>(
            std::clamp(computed, static_cast<double>(kMinRtoMs), static_cast<double>(kMaxRtoMs)));
    }

    size_t unread_bytes_locked() const {
        return rcv_buf_.size();
    }

    size_t available_rcv_window_locked() const {
        size_t used = unread_bytes_locked();
        return used < kMaxRcvBuffer ? (kMaxRcvBuffer - used) : 0;
    }

    uint16_t scaled_rcv_window_locked() const {
        size_t avail = available_rcv_window_locked();
        size_t scaled = avail >> rcv_ws_;
        return static_cast<uint16_t>(std::min<size_t>(scaled, 65535));
    }

    size_t send_budget_locked() const {
        // Permit 1 byte (zero-window probe) when peer_wnd_ == 0, else peer_wnd_ up to kMaxSndBuffer.
        size_t wnd = peer_wnd_ > 0 ? static_cast<size_t>(peer_wnd_) : 1u;
        return std::min<size_t>(kMaxSndBuffer, wnd);
    }

    void accept_peer_fin_locked() {
        if (peer_eof_) return;
        peer_eof_ = true;
        rcv_nxt_ += 1;
        std::vector<OooSeg>().swap(ooo_segs_);
        if (rcv_buf_.empty()) {
            rcv_buf_.release();
        }
        if (state_ == State::Established) {
            state_ = State::CloseWait;
        } else if (state_ == State::FinWait) {
            if (tx_unacked_.empty()) {
                std::deque<TxSeg>().swap(tx_unacked_);
                state_ = State::TimeWait;
                closed_at_ = std::chrono::steady_clock::now();
            } else {
                state_ = State::LastAck;
            }
        }
    }

    void drain_ooo_locked() {
        bool progress = true;
        while (progress && !peer_eof_ && !ooo_segs_.empty()) {
            progress = false;
            for (auto it = ooo_segs_.begin(); it != ooo_segs_.end(); ++it) {
                if (seq_le(it->seq, rcv_nxt_)) {
                    uint32_t overlap = rcv_nxt_ - it->seq;
                    if (overlap < it->payload.size()) {
                        size_t rem = it->payload.size() - overlap;
                        rcv_buf_.append(it->payload.data() + overlap, rem);
                        rcv_nxt_ += static_cast<uint32_t>(rem);
                    }
                    bool fin = it->has_fin &&
                               (it->seq + static_cast<uint32_t>(it->payload.size()) == rcv_nxt_);
                    ooo_segs_.erase(it);
                    if (fin) {
                        accept_peer_fin_locked();
                    }
                    progress = true;
                    break;
                }
            }
        }
    }

    void mark_aborted_locked() {
        aborted_ = true;
        state_ = State::Closed;
        closed_at_ = std::chrono::steady_clock::now();
        rcv_buf_.release();
        std::deque<TxSeg>().swap(tx_unacked_);
        std::vector<OooSeg>().swap(ooo_segs_);
        in_flight_bytes_ = 0;
        connect_cv_.notify_all();
        read_cv_.notify_all();
        write_cv_.notify_all();
    }

    std::vector<uint8_t> build_syn_packet_locked(bool is_ack) {
        // Note per RFC 7323 §2.2: SYN / SYN-ACK window field is never scaled.
        uint16_t syn_wnd = static_cast<uint16_t>(
            std::min<size_t>(available_rcv_window_locked(), 65535));
        uint8_t opts[8] = {
            2, 4,
            static_cast<uint8_t>((local_mss_ >> 8) & 0xFFu),
            static_cast<uint8_t>(local_mss_ & 0xFFu),
            1, 3, 3, rcv_ws_,
        };
        size_t opts_len = use_ws_ ? 8 : 4;
        uint16_t ip_id = owner_.next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        uint8_t flags = is_ack ? (kTcpSyn | kTcpAck) : kTcpSyn;
        uint32_t ack = is_ack ? rcv_nxt_ : 0;
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       iss_, ack, flags, syn_wnd,
                                       opts, opts_len, nullptr, 0, ip_id);
    }

    std::vector<uint8_t> build_ctrl_packet_locked(uint32_t seq, uint32_t ack, uint8_t flags) {
        uint16_t wnd = (flags & kTcpRst) ? 0 : scaled_rcv_window_locked();
        uint16_t ip_id = owner_.next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seq, ack, flags, wnd,
                                       nullptr, 0, nullptr, 0, ip_id);
    }

    std::vector<uint8_t> build_data_packet_locked(const TxSeg& seg) {
        uint16_t wnd = scaled_rcv_window_locked();
        uint16_t ip_id = owner_.next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seg.seq, rcv_nxt_, seg.flags, wnd,
                                       nullptr, 0, seg.payload_data(), seg.payload_len(), ip_id);
    }

    std::vector<uint8_t> build_probe_packet_locked(uint32_t seq, const uint8_t* one_byte) {
        uint16_t wnd = scaled_rcv_window_locked();
        uint16_t ip_id = owner_.next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        return build_tcp_ip_packet_raw(tuple_.dst_ip, tuple_.dst_port,
                                       tuple_.src_ip, tuple_.src_port,
                                       seq, rcv_nxt_, kTcpAck, wnd,
                                       nullptr, 0, one_byte, 1, ip_id);
    }

    UserSpaceStack& owner_;
    FlowTuple tuple_;

    std::mutex mutex_;
    std::condition_variable connect_cv_;
    std::condition_variable read_cv_;
    std::condition_variable write_cv_;

    State state_{State::Closed};
    bool dispatched_{false};
    uint16_t local_mss_{1380};
    uint16_t peer_mss_{1380};
    bool use_ws_{false};
    uint8_t rcv_ws_{0};
    uint8_t snd_ws_{0};

    uint32_t iss_{0};
    uint32_t irs_{0};
    uint32_t snd_una_{0};
    uint32_t snd_nxt_{0};
    uint32_t rcv_nxt_{0};
    uint32_t peer_wnd_{65535};
    uint32_t snd_wl1_{0};
    uint32_t snd_wl2_{0};
    bool has_snd_wl_{false};

    bool has_rtt_{false};
    double srtt_ms_{0.0};
    double rttvar_ms_{0.0};
    uint32_t rto_ms_{kInitialRtoMs};

    std::chrono::steady_clock::time_point syn_created_at_{};
    std::chrono::steady_clock::time_point syn_sent_at_{};
    uint32_t syn_rto_ms_{kInitialRtoMs};
    int syn_retries_{0};

    ByteRingBuffer rcv_buf_;
    std::vector<OooSeg> ooo_segs_;
    std::deque<TxSeg> tx_unacked_;
    size_t in_flight_bytes_{0};

    bool peer_eof_{false};
    bool fin_queued_{false};
    bool aborted_{false};
    std::chrono::steady_clock::time_point last_active_{};
    std::chrono::steady_clock::time_point persist_sent_at_{};
    uint32_t persist_rto_ms_{kInitialPersistMs};
    std::chrono::steady_clock::time_point closed_at_{};
};

class UserSpaceStack::TcpFlowStream : public TunnelStream {
public:
    TcpFlowStream(std::shared_ptr<TcpConn> conn, bool finish_on_destroy)
        : conn_(std::move(conn)), finish_on_destroy_(finish_on_destroy) {}

    ~TcpFlowStream() override {
        if (finish_on_destroy_) {
            conn_->finish_downlink();
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return conn_->read(buffer, capacity);
    }
    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        return conn_->read_sniff(buffer, capacity, timeout_ms);
    }
    size_t write(const uint8_t* data, size_t length) override {
        return conn_->write(data, length);
    }
    void report_connect(bool ok) override {
        conn_->report_connect(ok);
    }
    void finish_downlink() override {
        conn_->finish_downlink();
    }
    void abort() override {
        conn_->abort(true);
    }

private:
    std::shared_ptr<TcpConn> conn_;
    bool finish_on_destroy_{false};
};

// --------------------------------------------------------- UserSpaceStack ---

UserSpaceStack::UserSpaceStack(uint16_t mtu, SendPacketFn send_fn, NewFlowFn new_flow_fn)
    : mtu_(mtu), send_fn_(std::move(send_fn)), new_flow_fn_(std::move(new_flow_fn)) {}

UserSpaceStack::~UserSpaceStack() {
    close_all();
}

size_t UserSpaceStack::active_tcp_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tcp_conns_.size();
}

size_t UserSpaceStack::active_udp_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return udp_flows_.size();
}

void UserSpaceStack::erase_tcp_locked(
    std::map<FlowTuple, std::shared_ptr<TcpConn>>::iterator it) {
    uint64_t pid = it->first.peer_id;
    tcp_conns_.erase(it);
    auto cit = tcp_count_by_peer_.find(pid);
    if (cit != tcp_count_by_peer_.end()) {
        if (cit->second <= 1) {
            tcp_count_by_peer_.erase(cit);
        } else {
            --cit->second;
        }
    }
}

void UserSpaceStack::erase_udp_locked(
    std::map<FlowTuple, std::shared_ptr<UdpFlow>>::iterator it) {
    uint64_t pid = it->first.peer_id;
    udp_flows_.erase(it);
    auto cit = udp_count_by_peer_.find(pid);
    if (cit != udp_count_by_peer_.end()) {
        if (cit->second <= 1) {
            udp_count_by_peer_.erase(cit);
        } else {
            --cit->second;
        }
    }
}

void UserSpaceStack::receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_relaxed)) return;
    auto ip = parse_ip_packet(data, len);
    if (!ip.has_value()) return;

    if (ip->proto == kProtoIcmpV4 || ip->proto == kProtoIcmpV6) {
        handle_icmp(peer_id, ip->src, ip->dst, ip->proto, ip->l4, ip->l4_len);
    } else if (ip->proto == kProtoUdp) {
        handle_udp(peer_id, ip->src, ip->dst, ip->l4, ip->l4_len);
    } else if (ip->proto == kProtoTcp) {
        handle_tcp(peer_id, ip->src, ip->dst, ip->l4, ip->l4_len);
    }
}

void UserSpaceStack::handle_icmp(uint64_t peer_id, const IpAddr& src_ip,
                                 const IpAddr& dst_ip, uint8_t proto,
                                 const uint8_t* l4, size_t l4_len) {
    if (l4 == nullptr || l4_len < 8) return;
    if (proto == kProtoIcmpV4 && src_ip.is_v4()) {
        if (l4[0] != 8 || l4[1] != 0) return;
        if (fold_and_complement(ones_complement_add(l4, l4_len)) != 0) return;
        uint16_t ip_id = next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> pkt;
        pkt.reserve(20 + l4_len);
        pkt.resize(20);
        pkt.insert(pkt.end(), l4, l4 + l4_len);
        write_ip_header_in_place(pkt.data(), dst_ip, src_ip, kProtoIcmpV4, l4_len, ip_id);
        uint8_t* reply = pkt.data() + 20;
        reply[0] = 0;  // Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        uint16_t csum = fold_and_complement(ones_complement_add(reply, l4_len));
        reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        reply[3] = static_cast<uint8_t>(csum & 0xFFu);
        send_fn_(peer_id, std::move(pkt));
    } else if (proto == kProtoIcmpV6 && src_ip.is_v6()) {
        if (l4[0] != 128 || l4[1] != 0) return;
        if (pseudo_header_checksum(src_ip, dst_ip, kProtoIcmpV6, l4, l4_len) != 0) return;
        uint16_t ip_id = next_ip_id_.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> pkt;
        pkt.reserve(40 + l4_len);
        pkt.resize(40);
        pkt.insert(pkt.end(), l4, l4 + l4_len);
        write_ip_header_in_place(pkt.data(), dst_ip, src_ip, kProtoIcmpV6, l4_len, ip_id);
        uint8_t* reply = pkt.data() + 40;
        reply[0] = 129;  // ICMPv6 Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        uint16_t csum = pseudo_header_checksum(dst_ip, src_ip, kProtoIcmpV6, reply, l4_len);
        reply[2] = static_cast<uint8_t>((csum >> 8) & 0xFFu);
        reply[3] = static_cast<uint8_t>(csum & 0xFFu);
        send_fn_(peer_id, std::move(pkt));
    }
}

void UserSpaceStack::handle_udp(uint64_t peer_id, const IpAddr& src_ip,
                                const IpAddr& dst_ip, const uint8_t* l4,
                                size_t l4_len) {
    if (l4 == nullptr || l4_len < 8) return;
    uint16_t src_port = static_cast<uint16_t>((uint16_t(l4[0]) << 8) | l4[1]);
    uint16_t dst_port = static_cast<uint16_t>((uint16_t(l4[2]) << 8) | l4[3]);
    uint16_t udp_len = static_cast<uint16_t>((uint16_t(l4[4]) << 8) | l4[5]);
    uint16_t udp_csum = static_cast<uint16_t>((uint16_t(l4[6]) << 8) | l4[7]);
    if (src_port == 0 || dst_port == 0 || udp_len < 8 || udp_len > l4_len) return;

    if (src_ip.is_v6()) {
        // RFC 8200 §8.1: IPv6 UDP checksum 0 is invalid.
        if (udp_csum == 0) return;
        if (pseudo_header_checksum(src_ip, dst_ip, kProtoUdp, l4, udp_len) != 0) return;
    } else if (udp_csum != 0) {
        if (pseudo_header_checksum(src_ip, dst_ip, kProtoUdp, l4, udp_len) != 0) return;
    }

    FlowTuple tuple{peer_id, src_ip, src_port, dst_ip, dst_port};
    std::shared_ptr<UdpFlow> flow;
    std::shared_ptr<TunnelStream> new_stream;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_.load(std::memory_order_relaxed)) return;
        auto it = udp_flows_.find(tuple);
        if (it != udp_flows_.end() && !it->second->should_prune(std::chrono::steady_clock::now())) {
            flow = it->second;
        } else {
            if (!new_flow_fn_) {
                return;
            }
            if (it != udp_flows_.end()) erase_udp_locked(it);
            if (udp_flows_.size() >= kMaxTotalUdpFlows) return;
            size_t peer_udp = udp_count_by_peer_[peer_id];
            if (peer_udp >= kMaxPerPeerUdpFlows) return;
            flow = std::make_shared<UdpFlow>(*this, tuple);
            udp_flows_[tuple] = flow;
            udp_count_by_peer_[peer_id] = peer_udp + 1;
            new_stream = std::make_shared<UdpFlowStream>(flow, false);
        }
    }

    std::vector<uint8_t> payload(l4 + 8, l4 + udp_len);
    flow->enqueue(std::move(payload));

    if (new_stream && new_flow_fn_) {
        Destination dest{dst_ip.to_string(), dst_port, Transport::Udp};
        new_flow_fn_(peer_id, std::move(dest), std::move(new_stream));
    }
}

void UserSpaceStack::handle_tcp(uint64_t peer_id, const IpAddr& src_ip,
                                const IpAddr& dst_ip, const uint8_t* l4,
                                size_t l4_len) {
    auto seg = parse_tcp_segment(src_ip, dst_ip, l4, l4_len);
    if (!seg.has_value()) return;

    FlowTuple tuple{peer_id, src_ip, seg->src_port, dst_ip, seg->dst_port};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> immediate_pkt;
    const bool is_pure_syn = ((seg->flags & (kTcpSyn | kTcpAck | kTcpRst)) == kTcpSyn);

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_.load(std::memory_order_relaxed)) return;
        auto it = tcp_conns_.find(tuple);
        if (it != tcp_conns_.end()) {
            if (is_pure_syn && new_flow_fn_ != nullptr && it->second->is_closed_or_timewait()) {
                erase_tcp_locked(it);
                it = tcp_conns_.end();
            } else {
                conn = it->second;
            }
        }
        if (!conn) {
            if (is_pure_syn && new_flow_fn_ != nullptr) {
                if (tcp_conns_.size() >= kMaxTotalTcpConns) return;
                size_t peer_tcp = tcp_count_by_peer_[peer_id];
                if (peer_tcp >= kMaxPerPeerTcpConns) return;
                conn = TcpConn::create_server(*this, tuple, *seg, immediate_pkt);
                tcp_conns_[tuple] = conn;
                tcp_count_by_peer_[peer_id] = peer_tcp + 1;
                // Do NOT dispatch new_flow_fn_ yet: wait for the 3-way handshake ACK!
                conn.reset();
            } else if (!(seg->flags & kTcpRst)) {
                uint16_t ip_id = next_ip_id_.fetch_add(1, std::memory_order_relaxed);
                if (seg->flags & kTcpAck) {
                    immediate_pkt = build_tcp_ip_packet_raw(dst_ip, seg->dst_port,
                                                            src_ip, seg->src_port,
                                                            seg->ack, 0, kTcpRst, 0,
                                                            nullptr, 0, nullptr, 0, ip_id);
                } else {
                    uint32_t ack = seg->seq + static_cast<uint32_t>(seg->payload_len) +
                                   ((seg->flags & kTcpSyn) ? 1u : 0u) +
                                   ((seg->flags & kTcpFin) ? 1u : 0u);
                    immediate_pkt = build_tcp_ip_packet_raw(dst_ip, seg->dst_port,
                                                            src_ip, seg->src_port,
                                                            0, ack, kTcpRst | kTcpAck, 0,
                                                            nullptr, 0, nullptr, 0, ip_id);
                }
            }
        }
    }

    if (!immediate_pkt.empty()) {
        send_fn_(peer_id, std::move(immediate_pkt));
        return;
    }

    if (conn) {
        std::vector<std::vector<uint8_t>> out_pkts;
        bool became_established = false;
        conn->on_segment(*seg, out_pkts, became_established);
        for (auto& pkt : out_pkts) {
            send_fn_(peer_id, std::move(pkt));
        }
        if (became_established && new_flow_fn_) {
            auto new_stream = std::make_shared<TcpFlowStream>(conn, false);
            Destination dest{dst_ip.to_string(), seg->dst_port, Transport::Tcp};
            new_flow_fn_(peer_id, std::move(dest), std::move(new_stream));
        }
    }
}

void UserSpaceStack::tick() {
    tick_at(std::chrono::steady_clock::now());
}

void UserSpaceStack::tick_at(std::chrono::steady_clock::time_point now) {
    std::vector<std::pair<FlowTuple, std::shared_ptr<TcpConn>>> tcp_list;
    std::vector<std::pair<FlowTuple, std::shared_ptr<UdpFlow>>> udp_list;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (tcp_conns_.empty() && udp_flows_.empty()) return;
        tcp_list.reserve(tcp_conns_.size());
        for (const auto& kv : tcp_conns_) tcp_list.push_back(kv);
        udp_list.reserve(udp_flows_.size());
        for (const auto& kv : udp_flows_) udp_list.push_back(kv);
    }

    std::vector<FlowTuple> dead_tcp;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out_pkts;
    for (auto& [key, conn] : tcp_list) {
        std::vector<std::vector<uint8_t>> pkts;
        if (conn->on_tick(now, pkts)) {
            dead_tcp.push_back(key);
        }
        for (auto& p : pkts) {
            out_pkts.emplace_back(key.peer_id, std::move(p));
        }
    }

    std::vector<FlowTuple> dead_udp;
    for (auto& [key, flow] : udp_list) {
        if (flow->should_prune(now)) {
            dead_udp.push_back(key);
        }
    }

    if (!dead_tcp.empty() || !dead_udp.empty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& k : dead_tcp) {
            auto it = tcp_conns_.find(k);
            if (it != tcp_conns_.end()) erase_tcp_locked(it);
        }
        for (const auto& k : dead_udp) {
            auto it = udp_flows_.find(k);
            if (it != udp_flows_.end()) erase_udp_locked(it);
        }
    }

    for (auto& [pid, pkt] : out_pkts) {
        send_fn_(pid, std::move(pkt));
    }
}

void UserSpaceStack::remove_peer(uint64_t peer_id) {
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = tcp_conns_.begin(); it != tcp_conns_.end();) {
            if (it->first.peer_id == peer_id) {
                tcps.push_back(it->second);
                auto next_it = std::next(it);
                erase_tcp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
        for (auto it = udp_flows_.begin(); it != udp_flows_.end();) {
            if (it->first.peer_id == peer_id) {
                udps.push_back(it->second);
                auto next_it = std::next(it);
                erase_udp_locked(it);
                it = next_it;
            } else {
                ++it;
            }
        }
    }
    for (auto& c : tcps) c->abort(false);
    for (auto& u : udps) u->close(true);
}

void UserSpaceStack::close_all() {
    closed_.store(true, std::memory_order_relaxed);
    std::vector<std::shared_ptr<TcpConn>> tcps;
    std::vector<std::shared_ptr<UdpFlow>> udps;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& kv : tcp_conns_) tcps.push_back(kv.second);
        for (auto& kv : udp_flows_) udps.push_back(kv.second);
        tcp_conns_.clear();
        udp_flows_.clear();
        tcp_count_by_peer_.clear();
        udp_count_by_peer_.clear();
    }
    for (auto& c : tcps) c->abort(false);
    for (auto& u : udps) u->close(true);
}

uint16_t UserSpaceStack::allocate_ephemeral_port_locked(const IpAddr& local_ip,
                                                        const IpAddr& target_ip,
                                                        uint16_t target_port,
                                                        bool is_tcp) {
    for (uint32_t tries = 0; tries < 32768; ++tries) {
        uint16_t port = next_ephemeral_++;
        if (next_ephemeral_ < 32768 || next_ephemeral_ == 65535) {
            next_ephemeral_ = 32768;
        }
        FlowTuple tuple{0, target_ip, target_port, local_ip, port};
        if (is_tcp) {
            if (tcp_conns_.find(tuple) == tcp_conns_.end()) return port;
        } else {
            if (udp_flows_.find(tuple) == udp_flows_.end()) return port;
        }
    }
    return 0;
}

std::shared_ptr<TunnelStream> UserSpaceStack::dial_tcp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port,
                                                       int connect_timeout_ms) {
    if (closed_.load(std::memory_order_relaxed) ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    FlowTuple tuple{};
    std::shared_ptr<TcpConn> conn;
    std::vector<uint8_t> syn_pkt;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_.load(std::memory_order_relaxed)) return nullptr;
        uint16_t local_port = allocate_ephemeral_port_locked(local_ip, target_ip,
                                                             target_port, true);
        if (local_port == 0) return nullptr;
        tuple = FlowTuple{0, target_ip, target_port, local_ip, local_port};
        conn = TcpConn::create_client(*this, tuple, syn_pkt);
        tcp_conns_[tuple] = conn;
        ++tcp_count_by_peer_[0];
    }

    if (!syn_pkt.empty()) {
        send_fn_(0, std::move(syn_pkt));
    }

    if (!conn->wait_client_connected(connect_timeout_ms)) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = tcp_conns_.find(tuple);
        if (it != tcp_conns_.end()) erase_tcp_locked(it);
        return nullptr;
    }
    return std::make_shared<TcpFlowStream>(conn, true);
}

std::shared_ptr<TunnelStream> UserSpaceStack::open_udp(const IpAddr& local_ip,
                                                       const IpAddr& target_ip,
                                                       uint16_t target_port) {
    if (closed_.load(std::memory_order_relaxed) ||
        !local_ip.valid() || local_ip.family != target_ip.family || target_port == 0) {
        return nullptr;
    }

    std::shared_ptr<UdpFlow> flow;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_.load(std::memory_order_relaxed)) return nullptr;
        uint16_t local_port = allocate_ephemeral_port_locked(local_ip, target_ip,
                                                             target_port, false);
        if (local_port == 0) return nullptr;
        FlowTuple tuple{0, target_ip, target_port, local_ip, local_port};
        flow = std::make_shared<UdpFlow>(*this, tuple);
        udp_flows_[tuple] = flow;
        ++udp_count_by_peer_[0];
    }
    return std::make_shared<UdpFlowStream>(flow, true);
}

}  // namespace kerlico::ip_stack
