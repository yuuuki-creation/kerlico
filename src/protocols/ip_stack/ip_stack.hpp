#pragma once

/// Unified user-space IPv4/IPv6 L3/L4 (TCP, UDP, ICMP Echo) packet <-> InboundStream
/// stack shared by WireGuard (Inbound + Landing) and OpenVPN (Inbound):
///   1. Server Inbound mode: terminates inner client TCP/UDP flows without root or
///      kernel TUN devices, completing the TCP 3-way handshake before dispatching
///      `Handoff` to `Outbound`, with per-peer connection caps.
///   2. Client Landing mode: originates inner TCP 3-way handshakes and UDP
///      associations over a tunnel.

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
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico::ip_stack {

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

// Inspects the IPv4/IPv6 header of a decrypted packet, trims any trailing
// tunnel padding using the IP header length field, and extracts `(src_ip, dst_ip)`.
// Returns false if malformed.
bool trim_and_extract_ips(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip);

inline bool inspect_ip_packet(std::vector<uint8_t>& packet, IpAddr& src_ip, IpAddr& dst_ip) {
    return trim_and_extract_ips(packet, src_ip, dst_ip);
}

// Builds a raw IPv4 or IPv6 UDP packet (useful in both stack and unit tests).
std::vector<uint8_t> build_udp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         const uint8_t* payload, size_t payload_len,
                                         uint16_t ip_id = 1);

// Builds a raw IPv4 or IPv6 TCP packet (useful in both stack and unit tests).
std::vector<uint8_t> build_tcp_ip_packet(const IpAddr& src_ip, uint16_t src_port,
                                         const IpAddr& dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint32_t ack,
                                         uint8_t flags, uint16_t window,
                                         const std::vector<uint8_t>& options,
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

// Tracks spawned flow/session worker threads in a joinable list with non-blocking
// reaping of completed workers and full `join_all()` on shutdown (no `.detach()` UAF).
class WorkerReaper {
public:
    WorkerReaper() = default;
    ~WorkerReaper() { join_all(); }
    WorkerReaper(const WorkerReaper&) = delete;
    WorkerReaper& operator=(const WorkerReaper&) = delete;

    // Prevents new workers from spawning.
    void begin_shutdown();

    // Reaps finished workers and spawns `fn` if not shut down. Returns false if shut down.
    bool spawn(std::function<void()> fn);

    // Joins any workers that have already marked themselves finished.
    void reap_finished();

    // Shuts down and joins every tracked worker thread.
    void join_all();

private:
    struct Entry {
        std::thread thread;
        std::atomic<bool> done{false};
    };

    std::mutex mutex_;
    bool shutdown_{false};
    std::vector<std::shared_ptr<Entry>> workers_;
};

class UserSpaceStack {
public:
    static constexpr size_t kMaxTotalTcpConns = 2048;
    static constexpr size_t kMaxPerPeerTcpConns = 512;
    static constexpr size_t kMaxTotalUdpFlows = 2048;
    static constexpr size_t kMaxPerPeerUdpFlows = 512;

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

    // Periodic timer tick (~25-50ms): handles TCP SYN/DATA/FIN retransmissions,
    // zero-window persist probes, and prunes closed/expired TCP and UDP sessions.
    void tick();
    void tick_at(std::chrono::steady_clock::time_point now);

    // Immediately aborts and removes all TCP/UDP flows belonging to `peer_id`.
    void remove_peer(uint64_t peer_id);

    // Aborts all flows across all peers (for clean shutdown).
    void close_all();

    size_t active_tcp_count() const;
    size_t active_udp_count() const;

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

    void erase_tcp_locked(std::map<FlowTuple, std::shared_ptr<TcpConn>>::iterator it);
    void erase_udp_locked(std::map<FlowTuple, std::shared_ptr<UdpFlow>>::iterator it);

    uint16_t allocate_ephemeral_port_locked(const IpAddr& local_ip,
                                            const IpAddr& target_ip,
                                            uint16_t target_port,
                                            bool is_tcp);

    std::atomic<uint16_t> mtu_{1420};
    std::atomic<uint16_t> next_ip_id_{1};
    std::atomic<bool> closed_{false};
    SendPacketFn send_fn_;
    NewFlowFn new_flow_fn_;

    mutable std::mutex mutex_;
    uint16_t next_ephemeral_{32768};
    std::map<FlowTuple, std::shared_ptr<TcpConn>> tcp_conns_;
    std::map<FlowTuple, std::shared_ptr<UdpFlow>> udp_flows_;
    std::unordered_map<uint64_t, size_t> tcp_count_by_peer_;
    std::unordered_map<uint64_t, size_t> udp_count_by_peer_;
};

}  // namespace kerlico::ip_stack
