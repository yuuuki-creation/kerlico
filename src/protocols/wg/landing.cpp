#include "wg.hpp"
#include "ip_stack.hpp"

#include <openssl/crypto.h>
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

void clear_connected_udp_error(int fd) {
    int so_err = 0;
    socklen_t err_len = sizeof(so_err);
    (void)::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len);
#ifdef __linux__
    uint8_t err_buf[256];
    while (::recv(fd, err_buf, sizeof(err_buf), MSG_ERRQUEUE | MSG_DONTWAIT) > 0) {}
#endif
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

        bool is_valid(std::chrono::steady_clock::time_point now) const {
            return (now - established_at) < std::chrono::seconds(wg::kRejectAfterTimeSec) &&
                   keys.send_counter < wg::ReplayWindow::kRejectAfterMessages;
        }

        void cleanse() {
            keys.cleanse();
        }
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
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (active_session_) active_session_->cleanse();
            if (previous_session_) previous_session_->cleanse();
            if (pending_responder_session_) pending_responder_session_->cleanse();
            active_session_.reset();
            previous_session_.reset();
            pending_responder_session_.reset();
            pending_handshake_.reset();
        }
        OPENSSL_cleanse(local_private_.bytes.data(), local_private_.bytes.size());
        OPENSSL_cleanse(psk_.data(), psk_.size());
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

    uint32_t allocate_local_index_locked() {
        for (;;) {
            uint32_t idx = next_index_++;
            if (idx == 0) idx = next_index_++;
            if (active_session_ && active_session_->local_index == idx) continue;
            if (previous_session_ && previous_session_->local_index == idx) continue;
            if (pending_responder_session_ && pending_responder_session_->local_index == idx) {
                continue;
            }
            if (pending_handshake_ && pending_handshake_->local_index == idx) continue;
            return idx;
        }
    }

    bool session_valid_locked(std::chrono::steady_clock::time_point now) const {
        return active_session_.has_value() && active_session_->is_valid(now);
    }

    // Builds a Type 1 Handshake Initiation (attaching MAC2 if we have a valid cookie)
    // and records `pending_handshake_` & `last_sent_mac1_`.
    std::optional<std::vector<uint8_t>> build_initiation_locked(
        std::chrono::steady_clock::time_point now) {
        uint32_t local_idx = allocate_local_index_locked();
        wg::InitiatorHandshake hs{};
        auto built = wg::initiate_handshake(local_private_, peer_public_, psk_, local_idx, hs);
        if (!built.has_value()) return std::nullopt;
        if (cookie_.has_value() &&
            (now - cookie_received_at_) < std::chrono::seconds(wg::kCookieLifetimeSec)) {
            wg::apply_mac2(*built, *cookie_);
        }
        last_sent_mac1_ = hs.last_mac1;
        last_sent_index_ = local_idx;
        has_last_sent_ = true;
        last_rekey_attempt_at_ = now;
        pending_handshake_ = hs;
        return built;
    }

    void promote_session_locked(ActiveSession next) {
        if (previous_session_) {
            previous_session_->cleanse();
        }
        if (active_session_) {
            previous_session_ = std::move(active_session_);
        }
        active_session_ = std::move(next);
    }

    bool ensure_socket_and_session(int timeout_ms) {
        std::unique_lock<std::mutex> lock(handshake_mutex_);
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!ensure_socket_started_locked()) return false;
            if (session_valid_locked(std::chrono::steady_clock::now())) return true;
        }

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline &&
               !stopping_.load(std::memory_order_relaxed)) {
            std::vector<uint8_t> init_wire;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                auto now = std::chrono::steady_clock::now();
                if (session_valid_locked(now)) return true;
                auto built = build_initiation_locked(now);
                if (!built.has_value()) return false;
                init_wire = std::move(*built);
            }

            apply_reserved_out(init_wire);
            (void)::send(udp_fd_, init_wire.data(), init_wire.size(), 0);

            auto wait_until = std::min(
                deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(500));
            std::unique_lock<std::mutex> slock(session_mutex_);
            bool ok = handshake_cv_.wait_until(slock, wait_until, [&] {
                return session_valid_locked(std::chrono::steady_clock::now()) ||
                       stopping_.load(std::memory_order_relaxed);
            });
            if (ok && session_valid_locked(std::chrono::steady_clock::now())) {
                return true;
            }
        }
        return false;
    }

    void run_session_timers(std::chrono::steady_clock::time_point now) {
        std::vector<uint8_t> rekey_init;
        std::vector<uint8_t> keepalive_wire;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);

            // 1. Hard-expire sessions at REJECT_AFTER_TIME (180s).
            if (previous_session_ && !previous_session_->is_valid(now)) {
                previous_session_->cleanse();
                previous_session_.reset();
            }
            if (pending_responder_session_ && !pending_responder_session_->is_valid(now)) {
                pending_responder_session_->cleanse();
                pending_responder_session_.reset();
            }
            if (active_session_ && !active_session_->is_valid(now)) {
                active_session_->cleanse();
                active_session_.reset();
                need_passive_keepalive_ = false;
            }

            // 2. Proactive rekey when active session reaches REKEY_AFTER_TIME (120s)
            //    or REKEY_AFTER_MESSAGES, retrying every 5s up to 165s.
            if (active_session_.has_value()) {
                auto age = now - active_session_->established_at;
                bool needs_rekey =
                    (age >= std::chrono::seconds(wg::kRekeyAfterTimeSec)) ||
                    (active_session_->keys.send_counter >= wg::kRekeyAfterMessages);
                if (needs_rekey && age < std::chrono::seconds(wg::kRekeyMaxAgeSec)) {
                    bool should_send =
                        !pending_handshake_.has_value() ||
                        (now - last_rekey_attempt_at_ >=
                         std::chrono::seconds(wg::kRekeyTimeoutSec));
                    if (should_send) {
                        auto built = build_initiation_locked(now);
                        if (built.has_value()) {
                            rekey_init = std::move(*built);
                        }
                    }
                }

                // 3. Passive keepalive (KEEPALIVE_TIMEOUT = 10s, boringtun#495):
                //    after receiving authenticated data, send an empty Type 4 keepalive
                //    if we haven't transmitted anything back within 10s.
                if (need_passive_keepalive_ &&
                    (now - last_rx_data_at_) >= std::chrono::seconds(wg::kKeepaliveTimeoutSec) &&
                    (now - last_tx_at_) >= std::chrono::seconds(wg::kKeepaliveTimeoutSec)) {
                    if (wg::seal_transport_packet_into(active_session_->peer_index,
                                                       active_session_->keys,
                                                       nullptr, 0, config_.mtu,
                                                       keepalive_wire)) {
                        need_passive_keepalive_ = false;
                        last_tx_at_ = now;
                    }
                }
            }
        }

        if (!rekey_init.empty() && udp_fd_ >= 0) {
            apply_reserved_out(rekey_init);
            (void)::send(udp_fd_, rekey_init.data(), rekey_init.size(), 0);
        }
        if (!keepalive_wire.empty() && udp_fd_ >= 0) {
            apply_reserved_out(keepalive_wire);
            (void)::send(udp_fd_, keepalive_wire.data(), keepalive_wire.size(), 0);
        }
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
        auto last_timer = last_tick;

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

            // Clear pending ICMP / socket error on connected UDP fd to avoid Linux POLLERR spin.
            if (rc > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
                clear_connected_udp_error(udp_fd_);
                if (pfds[0].revents & POLLNVAL) break;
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
            if (now - last_timer >= std::chrono::milliseconds(250)) {
                last_timer = now;
                run_session_timers(now);
            }
        }
    }

    void handle_incoming_packet(const uint8_t* data, size_t len,
                                std::vector<uint8_t>& rx_plain_buf) {
        if (len < 4) return;
        const uint8_t type = data[0];
        const auto now = std::chrono::steady_clock::now();

        if (type == 1 && len == wg::kInitiationSize) {
            // Upstream WireGuard server initiated a Type 1 rekey / restart handshake.
            auto parsed = wg::verify_and_extract_peer(local_private_, local_public_, data, len);
            if (!parsed.has_value() || parsed->initiator_static != peer_public_) {
                return;
            }
            std::vector<uint8_t> resp_wire;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (has_responder_hs_time_ &&
                    (now - last_responder_hs_at_) <
                        std::chrono::milliseconds(wg::kMinHandshakeIntervalMs)) {
                    return;
                }
                uint32_t local_idx = allocate_local_index_locked();
                auto accepted = wg::respond_handshake(local_private_, *parsed,
                                                      psk_, peer_last_tai64n_, local_idx);
                if (!accepted.has_value()) return;
                peer_last_tai64n_ = accepted->tai64n;
                last_responder_hs_at_ = now;
                has_responder_hs_time_ = true;

                if (cookie_.has_value() &&
                    (now - cookie_received_at_) < std::chrono::seconds(wg::kCookieLifetimeSec)) {
                    wg::apply_mac2(accepted->response_wire, *cookie_);
                }
                if (accepted->response_wire.size() == wg::kResponseSize) {
                    std::memcpy(last_sent_mac1_.data(),
                                accepted->response_wire.data() + wg::kResponseSize - 32, 16);
                    last_sent_index_ = local_idx;
                    has_last_sent_ = true;
                }

                ActiveSession pending;
                pending.local_index = accepted->session.local_index;
                pending.peer_index = accepted->session.peer_index;
                pending.keys = std::move(accepted->session.keys);
                pending.established_at = now;
                if (pending_responder_session_) {
                    pending_responder_session_->cleanse();
                }
                pending_responder_session_ = std::move(pending);
                resp_wire = std::move(accepted->response_wire);
            }
            if (!resp_wire.empty() && udp_fd_ >= 0) {
                apply_reserved_out(resp_wire);
                (void)::send(udp_fd_, resp_wire.data(), resp_wire.size(), 0);
            }
            return;
        }

        if (type == 2 && len == wg::kResponseSize) {
            std::vector<uint8_t> keepalive;
            bool has_keepalive = false;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (!pending_handshake_.has_value()) return;
                auto completed = wg::complete_handshake(*pending_handshake_, data, len);
                if (!completed.has_value()) return;

                ActiveSession next;
                next.local_index = completed->local_index;
                next.peer_index = completed->peer_index;
                next.keys = std::move(completed->keys);
                next.established_at = now;

                // Immediately confirm session to responder with an empty Type 4 keepalive.
                has_keepalive = wg::seal_transport_packet_into(
                    next.peer_index, next.keys, nullptr, 0, config_.mtu, keepalive);
                promote_session_locked(std::move(next));
                pending_handshake_.reset();
                if (has_keepalive) {
                    need_passive_keepalive_ = false;
                    last_tx_at_ = now;
                }
            }
            if (has_keepalive && udp_fd_ >= 0) {
                apply_reserved_out(keepalive);
                (void)::send(udp_fd_, keepalive.data(), keepalive.size(), 0);
            }
            handshake_cv_.notify_all();
            return;
        }

        if (type == 3 && len == wg::kCookieReplySize) {
            // WireGuard Type 3 CookieReply (whitepaper §5.4.7).
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!has_last_sent_) return;
            uint32_t rx_idx = 0;
            auto decrypted = wg::consume_cookie_reply(
                peer_public_, last_sent_mac1_, data, len, &rx_idx);
            if (decrypted.has_value() && rx_idx == last_sent_index_) {
                cookie_ = *decrypted;
                cookie_received_at_ = now;
            }
            return;
        }

        if (type == 4 && len >= wg::kMinTransportSize) {
            uint32_t receiver_idx = uint32_t(data[4]) | (uint32_t(data[5]) << 8) |
                                    (uint32_t(data[6]) << 16) | (uint32_t(data[7]) << 24);
            bool promoted = false;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                bool opened = false;
                if (active_session_ && active_session_->local_index == receiver_idx &&
                    active_session_->is_valid(now)) {
                    opened = wg::open_transport_packet(active_session_->local_index,
                                                       active_session_->keys,
                                                       active_session_->replay,
                                                       data, len, rx_plain_buf);
                } else if (previous_session_ && previous_session_->local_index == receiver_idx &&
                           previous_session_->is_valid(now)) {
                    opened = wg::open_transport_packet(previous_session_->local_index,
                                                       previous_session_->keys,
                                                       previous_session_->replay,
                                                       data, len, rx_plain_buf);
                } else if (pending_responder_session_ &&
                           pending_responder_session_->local_index == receiver_idx &&
                           pending_responder_session_->is_valid(now)) {
                    opened = wg::open_transport_packet(pending_responder_session_->local_index,
                                                       pending_responder_session_->keys,
                                                       pending_responder_session_->replay,
                                                       data, len, rx_plain_buf);
                    if (opened) {
                        auto confirmed = std::move(*pending_responder_session_);
                        pending_responder_session_.reset();
                        promote_session_locked(std::move(confirmed));
                        promoted = true;
                    }
                }
                if (!opened) return;
                if (!rx_plain_buf.empty()) {
                    need_passive_keepalive_ = true;
                    last_rx_data_at_ = now;
                }
            }
            if (promoted) {
                handshake_cv_.notify_all();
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
        const auto now = std::chrono::steady_clock::now();
        bool ok = false;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!active_session_.has_value() || !active_session_->is_valid(now)) return;
            ok = wg::seal_transport_packet_into(active_session_->peer_index,
                                                active_session_->keys,
                                                ip_pkt.data(), ip_pkt.size(),
                                                config_.mtu, tx_wire_buf);
            if (ok) {
                need_passive_keepalive_ = false;
                last_tx_at_ = now;
            }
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
    std::chrono::steady_clock::time_point last_rekey_attempt_at_{};

    std::optional<ActiveSession> active_session_;
    std::optional<ActiveSession> previous_session_;
    std::optional<ActiveSession> pending_responder_session_;

    std::optional<std::array<uint8_t, 12>> peer_last_tai64n_;
    bool has_responder_hs_time_{false};
    std::chrono::steady_clock::time_point last_responder_hs_at_{};

    bool has_last_sent_{false};
    uint32_t last_sent_index_{0};
    std::array<uint8_t, 16> last_sent_mac1_{};
    std::optional<std::array<uint8_t, 16>> cookie_;
    std::chrono::steady_clock::time_point cookie_received_at_{};

    bool need_passive_keepalive_{false};
    std::chrono::steady_clock::time_point last_rx_data_at_{};
    std::chrono::steady_clock::time_point last_tx_at_{};
};

}  // namespace

LandFn make_wg_landing(WgLandingConfig config) {
    auto tunnel = std::make_shared<WgLandingTunnel>(std::move(config));
    return [tunnel](const Destination& destination) -> std::shared_ptr<InboundStream> {
        return tunnel->dial(destination);
    };
}

}  // namespace kerlico
