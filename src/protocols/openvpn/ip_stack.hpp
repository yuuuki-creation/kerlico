#pragma once

/// User-space IPv4/IPv6 L3/L4 (TCP, UDP, ICMP Echo) packet <-> InboundStream
/// translator for OpenVPN server inbound sessions (no root or kernel TUN device).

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

namespace kerlico::openvpn::stack {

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
    static IpAddr from_v4_host_u32(uint32_t host_order_ip);
    uint32_t to_v4_host_u32() const;
    std::string to_string() const;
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
};

// Inspects IPv4/IPv6 packet header, trims trailing bytes if any, and extracts `(src, dst)`.
bool inspect_ip_packet(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip);

// Packet builders exposed for both the stack and OpenVPN end-to-end tests.
std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

std::vector<uint8_t> build_tcp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint32_t ack,
                                         uint8_t flags, uint16_t window,
                                         const std::vector<uint8_t>& options,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

class TunnelStream : public InboundStream {
public:
    virtual void finish_downlink() = 0;
    void close_write() override { finish_downlink(); }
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

    void receive_ip_packet(uint64_t peer_id, const uint8_t* data, size_t len);
    void tick();
    void remove_peer(uint64_t peer_id);
    void close_all();

    // Client-side helpers (used by our OpenVPN 2.x client simulator in tests!).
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

    std::atomic<uint16_t> mtu_{1400};
    std::atomic<uint16_t> next_ip_id_{1};
    std::atomic<bool> closed_{false};
    SendPacketFn send_fn_;
    NewFlowFn new_flow_fn_;

    std::mutex mutex_;
    uint16_t next_ephemeral_{32768};
    std::map<FlowTuple, std::shared_ptr<TcpConn>> tcp_conns_;
    std::map<FlowTuple, std::shared_ptr<UdpFlow>> udp_flows_;
};

}  // namespace kerlico::openvpn::stack
