#include "wg.hpp"
#include "ip_stack.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/uio.h>
#endif
#include <thread>
#include <unistd.h>

namespace kerlico {

namespace {

void set_nonblocking_fd(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void set_nosigpipe_fd(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

void set_udp_socket_buffers_fd(int fd) {
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

std::optional<wg::stack::IpAddr> parse_local_ip_or_cidr(const std::string& text) {
    if (text.empty()) return std::nullopt;
    auto slash = text.find('/');
    std::string bare = (slash == std::string::npos) ? text : text.substr(0, slash);
    return wg::stack::IpAddr::parse(bare);
}

class WgLandingTunnel : public std::enable_shared_from_this<WgLandingTunnel> {
public:
    explicit WgLandingTunnel(WgLandingConfig config)
        : config_(std::move(config)) {
        uint32_t seed = 0x100;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&seed), sizeof(seed)) == 1 && seed != 0) {
            next_index_ = seed;
        }
        valid_config_ = init_static_config();
    }

    ~WgLandingTunnel() {
        stop();
    }

    std::shared_ptr<InboundStream> dial(const Destination& destination) {
        if (!valid_config_ || destination.port == 0 || destination.host.empty()) {
            return nullptr;
        }

        // Resolve target hostname via server DNS per docs/project.md §4.4:
        // "WireGuard 落地除外——它用服务端 DNS 解析为 IP".
        auto resolved_pair = resolve_target_ip(destination.host);
        if (!resolved_pair.has_value()) {
            return nullptr;
        }
        const wg::stack::IpAddr& local_ip = resolved_pair->first;
        const wg::stack::IpAddr& target_ip = resolved_pair->second;

        if (!ensure_socket_and_session(3000)) {
            return nullptr;
        }

        if (destination.transport == Transport::Tcp) {
            return stack_->dial_tcp(local_ip, target_ip, destination.port, 3000);
        }
        return stack_->open_udp(local_ip, target_ip, destination.port);
    }

private:
    struct ActiveSession {
        uint32_t local_index{0};
        uint32_t peer_index{0};
        wg::TransportKeys keys{};
        wg::ReplayWindow replay{};
        std::chrono::steady_clock::time_point established_at{};
    };

    bool init_static_config() {
        if (config_.address.empty() || config_.port == 0) return false;
        if (config_.mtu < 576 || config_.mtu > 65472) return false;

        auto priv = wg::parse_key_b64(config_.private_key);
        auto peer_pub = wg::parse_key_b64(config_.peer_public_key);
        if (!priv.has_value() || !peer_pub.has_value()) return false;

        bool priv_zero = true;
        for (uint8_t b : *priv) {
            if (b != 0) {
                priv_zero = false;
                break;
            }
        }
        if (priv_zero) return false;

        local_private_.bytes = *priv;
        local_public_ = wg::public_of(local_private_);
        peer_public_.bytes = *peer_pub;
        if (local_public_ == peer_public_) return false;
        if (!wg::x25519(local_private_, peer_public_).has_value()) return false;

        if (!config_.preshared_key.empty()) {
            auto psk = wg::parse_key_b64(config_.preshared_key);
            if (!psk.has_value()) return false;
            psk_ = *psk;
        }

        if (!config_.local_ipv4.empty()) {
            auto v4 = parse_local_ip_or_cidr(config_.local_ipv4);
            if (!v4.has_value() || !v4->is_v4()) return false;
            local_v4_ = *v4;
        }
        if (!config_.local_ipv6.empty()) {
            auto v6 = parse_local_ip_or_cidr(config_.local_ipv6);
            if (!v6.has_value() || !v6->is_v6()) return false;
            local_v6_ = *v6;
        }
        if (!local_v4_.valid() && !local_v6_.valid()) return false;

        has_reserved_ = (config_.reserved[0] != 0 ||
                         config_.reserved[1] != 0 ||
                         config_.reserved[2] != 0);

        stack_ = std::make_unique<wg::stack::UserSpaceStack>(
            config_.mtu,
            [this](uint64_t /*peer_id*/, std::vector<uint8_t> ip_pkt) {
                this->send_ip_packet(ip_pkt);
            },
            nullptr);
        return true;
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) return;
        if (wake_pipe_[1] >= 0) {
            uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
        if (io_thread_.joinable()) {
            io_thread_.join();
        }
        if (stack_) {
            stack_->close_all();
        }
        if (udp_fd_ >= 0) {
            ::close(udp_fd_);
            udp_fd_ = -1;
        }
        if (wake_pipe_[0] >= 0) {
            ::close(wake_pipe_[0]);
            wake_pipe_[0] = -1;
        }
        if (wake_pipe_[1] >= 0) {
            ::close(wake_pipe_[1]);
            wake_pipe_[1] = -1;
        }
    }

    std::optional<std::pair<wg::stack::IpAddr, wg::stack::IpAddr>> resolve_target_ip(
        const std::string& host) {
        if (auto literal = wg::stack::IpAddr::parse(host)) {
            if (literal->is_v4() && local_v4_.valid()) {
                return std::make_pair(local_v4_, *literal);
            }
            if (literal->is_v6() && local_v6_.valid()) {
                return std::make_pair(local_v6_, *literal);
            }
            return std::nullopt;
        }

        const DnsResolver& resolver = config_.dns ? *config_.dns : fallback_dns_;
        auto resolved = resolver.resolve(host);
        if (local_v4_.valid()) {
            for (const auto& ip_str : resolved.v4) {
                if (auto ip = wg::stack::IpAddr::parse(ip_str); ip && ip->is_v4()) {
                    return std::make_pair(local_v4_, *ip);
                }
            }
        }
        if (local_v6_.valid()) {
            for (const auto& ip_str : resolved.v6) {
                if (auto ip = wg::stack::IpAddr::parse(ip_str); ip && ip->is_v6()) {
                    return std::make_pair(local_v6_, *ip);
                }
            }
        }
        return std::nullopt;
    }

    bool resolve_peer_endpoint(sockaddr_storage& out_ss, socklen_t& out_len, int& out_family) {
        std::string host = config_.address;
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }

        in_addr v4{};
        if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&out_ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = htons(config_.port);
            out_len = sizeof(sockaddr_in);
            out_family = AF_INET;
            return true;
        }

        in6_addr v6{};
        if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out_ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            sin6->sin6_port = htons(config_.port);
            out_len = sizeof(sockaddr_in6);
            out_family = AF_INET6;
            return true;
        }

        const DnsResolver& resolver = config_.dns ? *config_.dns : fallback_dns_;
        auto addrs = resolver.lookup(host);
        for (const auto& ip_str : addrs) {
            if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
                auto* sin = reinterpret_cast<sockaddr_in*>(&out_ss);
                sin->sin_family = AF_INET;
                sin->sin_addr = v4;
                sin->sin_port = htons(config_.port);
                out_len = sizeof(sockaddr_in);
                out_family = AF_INET;
                return true;
            }
            if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out_ss);
                sin6->sin6_family = AF_INET6;
                sin6->sin6_addr = v6;
                sin6->sin6_port = htons(config_.port);
                out_len = sizeof(sockaddr_in6);
                out_family = AF_INET6;
                return true;
            }
        }
        return false;
    }

    bool ensure_socket_started_locked() {
        if (udp_fd_ >= 0) return true;
        if (stopping_.load(std::memory_order_relaxed)) return false;

        sockaddr_storage peer_ss{};
        socklen_t peer_len = 0;
        int family = 0;
        if (!resolve_peer_endpoint(peer_ss, peer_len, family)) {
            return false;
        }

        int fd = ::socket(family, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        set_nosigpipe_fd(fd);

        set_udp_socket_buffers_fd(fd);

        if (::connect(fd, reinterpret_cast<const sockaddr*>(&peer_ss), peer_len) != 0) {
            ::close(fd);
            return false;
        }

        if (::pipe(wake_pipe_) != 0) {
            ::close(fd);
            return false;
        }
        set_nonblocking_fd(fd);
        set_nonblocking_fd(wake_pipe_[0]);
        set_nonblocking_fd(wake_pipe_[1]);

        udp_fd_ = fd;
        io_thread_ = std::thread([this]() { io_loop(); });
        return true;
    }

    void apply_reserved_out(std::vector<uint8_t>& wire) const {
        if (has_reserved_ && wire.size() >= 4) {
            wire[1] = config_.reserved[0];
            wire[2] = config_.reserved[1];
            wire[3] = config_.reserved[2];
        }
    }

    void clear_reserved_in(uint8_t* wire, size_t len) const {
        if (has_reserved_ && len >= 4) {
            wire[1] = 0;
            wire[2] = 0;
            wire[3] = 0;
        }
    }

    bool session_valid_locked() const {
        if (!session_.has_value()) return false;
        auto age = std::chrono::steady_clock::now() - session_->established_at;
        return age < std::chrono::seconds(180);
    }

    bool ensure_socket_and_session(int timeout_ms) {
        std::unique_lock<std::mutex> lock(handshake_mutex_);
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!ensure_socket_started_locked()) return false;
            if (session_valid_locked()) return true;
        }

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline &&
               !stopping_.load(std::memory_order_relaxed)) {
            std::vector<uint8_t> init_wire;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (session_valid_locked()) return true;

                uint32_t local_idx = next_index_++;
                if (local_idx == 0) local_idx = next_index_++;
                wg::InitiatorHandshake hs{};
                auto built = wg::initiate_handshake(local_private_, peer_public_,
                                                    psk_, local_idx, hs);
                if (!built.has_value()) return false;
                pending_handshake_ = hs;
                init_wire = std::move(*built);
            }

            apply_reserved_out(init_wire);
            (void)::send(udp_fd_, init_wire.data(), init_wire.size(), 0);

            auto wait_until = std::min(
                deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(500));
            std::unique_lock<std::mutex> slock(session_mutex_);
            bool ok = handshake_cv_.wait_until(slock, wait_until, [&] {
                return session_valid_locked() || stopping_.load(std::memory_order_relaxed);
            });
            if (ok && session_valid_locked()) {
                return true;
            }
        }
        return false;
    }

    void io_loop() {
        std::vector<uint8_t> rx_plain_buf;
        rx_plain_buf.reserve(std::max<size_t>(2048, static_cast<size_t>(config_.mtu) + 64));

#ifdef __linux__
        constexpr unsigned int kBatchSize = 16;
        const size_t slot_size = std::max<size_t>(
            2048, std::min<size_t>(65'536, static_cast<size_t>(config_.mtu) + 256));
        std::vector<uint8_t> batch_buf(kBatchSize * slot_size);
        std::array<iovec, kBatchSize> iovs{};
        std::array<mmsghdr, kBatchSize> msgs{};
        for (unsigned int i = 0; i < kBatchSize; ++i) {
            iovs[i].iov_base = batch_buf.data() + i * slot_size;
            iovs[i].iov_len = slot_size;
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
#else
        std::vector<uint8_t> buffer(65'536);
#endif
        auto last_tick = std::chrono::steady_clock::now();

        while (!stopping_.load(std::memory_order_relaxed)) {
            pollfd pfds[2]{};
            pfds[0].fd = udp_fd_;
            pfds[0].events = POLLIN;
            pfds[1].fd = wake_pipe_[0];
            pfds[1].events = POLLIN;

            int rc = ::poll(pfds, 2, 25);
            if (stopping_.load(std::memory_order_relaxed)) break;

            if (rc > 0 && (pfds[1].revents & POLLIN)) {
                uint8_t drain[64];
                while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {}
                if (stopping_.load(std::memory_order_relaxed)) break;
            }

            if (rc > 0 && (pfds[0].revents & POLLIN)) {
#ifdef __linux__
                for (int round = 0; round < 4; ++round) {
                    int got = ::recvmmsg(udp_fd_, msgs.data(), kBatchSize, MSG_DONTWAIT, nullptr);
                    if (got <= 0) break;
                    for (int i = 0; i < got; ++i) {
                        const size_t idx = static_cast<size_t>(i);
                        const size_t len = msgs[idx].msg_len;
                        if (len > 0 && !(msgs[idx].msg_hdr.msg_flags & MSG_TRUNC)) {
                            uint8_t* pkt = batch_buf.data() + idx * slot_size;
                            clear_reserved_in(pkt, len);
                            handle_incoming_packet(pkt, len, rx_plain_buf);
                        }
                        msgs[idx].msg_hdr.msg_flags = 0;
                    }
                    if (static_cast<unsigned int>(got) < kBatchSize) break;
                }
#else
                for (int batch = 0; batch < 64; ++batch) {
                    ssize_t n = ::recvfrom(udp_fd_, buffer.data(), buffer.size(), 0,
                                           nullptr, nullptr);
                    if (n <= 0) break;
                    size_t len = static_cast<size_t>(n);
                    clear_reserved_in(buffer.data(), len);
                    handle_incoming_packet(buffer.data(), len, rx_plain_buf);
                }
#endif
            }

            auto now = std::chrono::steady_clock::now();
            if (now - last_tick >= std::chrono::milliseconds(25)) {
                last_tick = now;
                stack_->tick();
            }
        }
    }

    void handle_incoming_packet(const uint8_t* data, size_t len,
                                std::vector<uint8_t>& rx_plain_buf) {
        if (len < 4) return;
        uint8_t type = data[0];
        if (type == 2 && len == wg::kResponseSize) {
            std::vector<uint8_t> keepalive;
            bool has_keepalive = false;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (!pending_handshake_.has_value()) return;
                auto completed = wg::complete_handshake(*pending_handshake_, data, len);
                if (!completed.has_value()) return;

                ActiveSession active;
                active.local_index = completed->local_index;
                active.peer_index = completed->peer_index;
                active.keys = std::move(completed->keys);
                active.established_at = std::chrono::steady_clock::now();

                // Immediately confirm session to responder with an empty Type 4 keepalive.
                has_keepalive = wg::seal_transport_packet_into(
                    active.peer_index, active.keys, nullptr, 0, config_.mtu, keepalive);
                session_ = std::move(active);
                pending_handshake_.reset();
            }
            if (has_keepalive && udp_fd_ >= 0) {
                apply_reserved_out(keepalive);
                (void)::send(udp_fd_, keepalive.data(), keepalive.size(), 0);
            }
            handshake_cv_.notify_all();
        } else if (type == 4 && len >= wg::kMinTransportSize) {
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (!session_.has_value()) return;
                if (!wg::open_transport_packet(session_->local_index,
                                               session_->keys,
                                               session_->replay,
                                               data, len, rx_plain_buf)) {
                    return;
                }
            }
            if (rx_plain_buf.empty()) return;  // keepalive
            wg::stack::IpAddr src_ip, dst_ip;
            if (!wg::stack::trim_and_extract_ips(rx_plain_buf, src_ip, dst_ip)) return;
            stack_->receive_ip_packet(0, rx_plain_buf.data(), rx_plain_buf.size());
        }
    }

    void send_ip_packet(const std::vector<uint8_t>& ip_pkt) {
        if (stopping_.load(std::memory_order_relaxed) || udp_fd_ < 0) return;
        static thread_local std::vector<uint8_t> tx_wire_buf;
        if (tx_wire_buf.capacity() < 2048) {
            tx_wire_buf.reserve(2048);
        }
        bool ok = false;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!session_.has_value()) return;
            ok = wg::seal_transport_packet_into(session_->peer_index, session_->keys,
                                                ip_pkt.data(), ip_pkt.size(),
                                                config_.mtu, tx_wire_buf);
        }
        if (ok && udp_fd_ >= 0) {
            apply_reserved_out(tx_wire_buf);
            (void)::send(udp_fd_, tx_wire_buf.data(), tx_wire_buf.size(), 0);
        }
    }

    WgLandingConfig config_;
    DnsResolver fallback_dns_{};
    bool valid_config_{false};
    bool has_reserved_{false};

    wg::PrivateKey local_private_{};
    wg::PublicKey local_public_{};
    wg::PublicKey peer_public_{};
    std::array<uint8_t, 32> psk_{};
    wg::stack::IpAddr local_v4_{};
    wg::stack::IpAddr local_v6_{};

    int udp_fd_{-1};
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> stopping_{false};
    std::thread io_thread_;
    std::unique_ptr<wg::stack::UserSpaceStack> stack_;

    std::mutex handshake_mutex_;
    std::mutex session_mutex_;
    std::condition_variable handshake_cv_;
    uint32_t next_index_{1};
    std::optional<wg::InitiatorHandshake> pending_handshake_;
    std::optional<ActiveSession> session_;
};

}  // namespace

LandFn make_wg_landing(WgLandingConfig config) {
    auto tunnel = std::make_shared<WgLandingTunnel>(std::move(config));
    return [tunnel](const Destination& destination) -> std::shared_ptr<InboundStream> {
        return tunnel->dial(destination);
    };
}

}  // namespace kerlico
