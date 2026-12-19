#pragma once

/// User-space IPv4/IPv6 L3/L4 (TCP, UDP, ICMP Echo) packet <-> InboundStream
/// translator supporting both:
///   1. Server Inbound mode (terminates inner client TCP/UDP flows and emits
///      `Handoff`-ready `InboundStream`s without root or kernel TUN devices).
///   2. Client Landing mode (`make_wg_landing`: originates inner TCP 3-way
///      handshakes and inner UDP associations over a WireGuard tunnel).

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::wg::stack {

struct IpAddr {
    uint8_t family{0};  // 4 or 6
    std::array<uint8_t, 16> bytes{};

    bool is_v4() const { return family == 4; }
    bool is_v6() const { return family == 6; }
    bool valid() const { return family == 4 || family == 6; }

    bool operator==(const IpAddr& o) const {
        return family == o.family && bytes == o.bytes;
    }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }
    bool operator<(const IpAddr& o) const {
        if (family != o.family) return family < o.family;
        return bytes < o.bytes;
    }

    static std::optional<IpAddr> parse(const std::string& text);
    std::string to_string() const;
};

struct IpCidr {
    IpAddr network{};
    int prefix{0};

    static std::optional<IpCidr> parse(const std::string& text);
    bool contains(const IpAddr& addr) const;
    bool operator==(const IpCidr& o) const {
        return network == o.network && prefix == o.prefix;
    }
};

struct FlowTuple {
    uint64_t peer_id{0};
    IpAddr src_ip{};
    uint16_t src_port{0};
    IpAddr dst_ip{};
    uint16_t dst_port{0};

    bool operator<(const FlowTuple& o) const {
        if (peer_id != o.peer_id) return peer_id < o.peer_id;
        if (src_ip != o.src_ip) return src_ip < o.src_ip;
        if (src_port != o.src_port) return src_port < o.src_port;
        if (dst_ip != o.dst_ip) return dst_ip < o.dst_ip;
        return dst_port < o.dst_port;
    }
    bool operator==(const FlowTuple& o) const {
        return peer_id == o.peer_id && src_ip == o.src_ip &&
               src_port == o.src_port && dst_ip == o.dst_ip &&
               dst_port == o.dst_port;
    }
};

// Inspects the IPv4/IPv6 header of a decrypted packet, strips any trailing
// WireGuard 16-byte padding using the IP header length field, and extracts
// `(src_ip, dst_ip)`. Returns false if malformed.
bool trim_and_extract_ips(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip);

// Builds a raw IPv4 or IPv6 UDP packet (useful in both stack and unit tests).
std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

class TunnelStream : public InboundStream {
public:
    // Signals graceful downlink completion (sends TCP FIN|ACK on TCP flows).
    virtual void finish_downlink() = 0;
    void close_write() override { finish_downlink(); }
    // Immediately aborts the stream (used on peer removal or node shutdown).
    virtual void abort() = 0;
};

class UserSpaceStack {
public:
    using SendPacketFn = std::function<void(uint64_t peer_id, std::vector<uint8_t> ip_packet)>;
    using NewFlowFn = std::function<void(uint64_t peer_id,
                                         Destination destination,
                                         std::shared_ptr<TunnelStream> stream)>;

    UserSpaceStack(uint16_t mtu, SendPacketFn send_fn, NewFlowFn new_flow_fn = nullptr);
    ~UserSpaceStack();

    void set_mtu(uint16_t mtu) { mtu_.store(mtu, std::memory_order_relaxed); }
    uint16_t mtu() const { return mtu_.load(std::memory_order_relaxed); }

    // Feeds a decrypted IPv4 or IPv6 packet from `peer_id`.
    void receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len);

    // Periodic timer tick (~25-50ms): handles TCP SYN/DATA/FIN retransmissions
    // and prunes closed/expired TCP and UDP sessions.
    void tick();

    // Immediately aborts and removes all TCP/UDP flows belonging to `peer_id`.
    void remove_peer(uint64_t peer_id);

    // Aborts all flows across all peers (for clean shutdown).
    void close_all();

    // --- Client Landing Mode APIs (`peer_id` = 0) ---
    std::shared_ptr<TunnelStream> dial_tcp(const IpAddr& local_ip,
                                           const IpAddr& target_ip,
                                           uint16_t target_port,
                                           int connect_timeout_ms = 5000);

    std::shared_ptr<TunnelStream> open_udp(const IpAddr& local_ip,
                                           const IpAddr& target_ip,
                                           uint16_t target_port);

private:
    class TcpConn;
    class TcpFlowStream;
    class UdpFlow;
    class UdpFlowStream;

    void handle_icmp(uint64_t peer_id, const IpAddr& src_ip, const IpAddr& dst_ip,
                     uint8_t proto, const uint8_t* l4, size_t l4_len);
    void handle_udp(uint64_t peer_id, const IpAddr& src_ip, const IpAddr& dst_ip,
                    const uint8_t* l4, size_t l4_len);
    void handle_tcp(uint64_t peer_id, const IpAddr& src_ip, const IpAddr& dst_ip,
                    const uint8_t* l4, size_t l4_len);

    uint16_t allocate_ephemeral_port_locked(const IpAddr& local_ip,
                                            const IpAddr& target_ip,
                                            uint16_t target_port,
                                            bool is_tcp);

    std::atomic<uint16_t> mtu_{1420};
    std::atomic<uint16_t> next_ip_id_{1};
    std::atomic<bool> closed_{false};
    SendPacketFn send_fn_;
    NewFlowFn new_flow_fn_;

    std::mutex mutex_;
    uint16_t next_ephemeral_{32768};
    std::map<FlowTuple, std::shared_ptr<TcpConn>> tcp_conns_;
    std::map<FlowTuple, std::shared_ptr<UdpFlow>> udp_flows_;
};

}  // namespace kerlico::wg::stack
