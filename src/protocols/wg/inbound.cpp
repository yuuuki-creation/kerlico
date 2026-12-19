#include "wg.hpp"
#include "ip_stack.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/uio.h>
#endif
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace kerlico {

namespace {

void set_nonblocking(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

void set_udp_socket_buffers(int fd) {
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

}  // namespace

struct WgInbound::Impl {
    struct PeerSession {
        uint32_t local_index{0};
        uint32_t peer_index{0};
        wg::TransportKeys keys{};
        wg::ReplayWindow replay{};
    };

    struct PeerEntry {
        uint64_t peer_id{0};
        std::string email;
        wg::PublicKey public_key{};
        std::array<uint8_t, 32> psk{};
        bool enforce_allowed_ips{false};
        std::vector<wg::stack::IpCidr> allowed_cidrs;
        std::optional<std::array<uint8_t, 12>> last_tai64n;

        bool has_endpoint{false};
        sockaddr_storage endpoint{};
        socklen_t endpoint_len{0};

        std::shared_ptr<PeerSession> active_session;
        std::shared_ptr<PeerSession> pending_session;
        std::shared_ptr<PeerSession> previous_session;
        std::atomic<bool> revoked{false};
    };

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;

    int udp_fd_{-1};
    int wake_pipe_[2]{-1, -1};
    uint16_t bound_port_{0};
    uint16_t mtu_{1420};

    bool has_server_key_{false};
    wg::PrivateKey server_private_{};
    wg::PublicKey server_public_{};

    std::mutex peers_mutex_;
    uint64_t next_peer_id_{1};
    uint32_t next_session_index_{1};
    std::map<std::string, std::shared_ptr<PeerEntry>> peers_by_email_;
    std::map<wg::PublicKey, std::shared_ptr<PeerEntry>> peers_by_pubkey_;
    std::unordered_map<uint64_t, std::shared_ptr<PeerEntry>> peers_by_id_;
    std::unordered_map<uint32_t, std::pair<std::shared_ptr<PeerEntry>, std::shared_ptr<PeerSession>>>
        sessions_by_index_;

    std::unique_ptr<wg::stack::UserSpaceStack> stack_;
    std::atomic<bool> stopping_{false};
    std::thread serve_thread_;

    struct WorkerTracker {
        std::mutex mutex;
        std::condition_variable cv;
        size_t active_tcp{0};
    };
    std::shared_ptr<WorkerTracker> tracker_{std::make_shared<WorkerTracker>()};

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {
        uint32_t seed = 1;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&seed), sizeof(seed)) == 1 && seed != 0) {
            next_session_index_ = seed;
        }
        stack_ = std::make_unique<wg::stack::UserSpaceStack>(
            mtu_,
            [this](uint64_t peer_id, std::vector<uint8_t> ip_pkt) {
                this->send_tunnel_ip_packet(peer_id, ip_pkt);
            },
            [this](uint64_t peer_id, Destination dest,
                   std::shared_ptr<wg::stack::TunnelStream> stream) {
                this->dispatch_tunnel_flow(peer_id, std::move(dest), std::move(stream));
            });
    }

    ~Impl() {
        stop();
    }

    void wake() {
        if (wake_pipe_[1] >= 0) {
            uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) {
            return;
        }
        wake();
        if (serve_thread_.joinable()) {
            serve_thread_.join();
        }
        if (stack_) {
            stack_->close_all();
        }
        {
            std::unique_lock<std::mutex> lock(tracker_->mutex);
            tracker_->cv.wait_for(lock, std::chrono::milliseconds(500),
                                  [&] { return tracker_->active_tcp == 0; });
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

    uint32_t allocate_session_index_locked() {
        for (;;) {
            uint32_t idx = next_session_index_++;
            if (idx == 0) idx = next_session_index_++;
            if (sessions_by_index_.find(idx) == sessions_by_index_.end()) {
                return idx;
            }
        }
    }

    bool listen(const std::string& address, uint16_t port,
                const std::string& private_key_b64, uint16_t mtu) {
        if (udp_fd_ >= 0 || mtu < 576 || mtu > 65472) return false;

        auto parsed_priv = wg::parse_key_b64(private_key_b64);
        if (!parsed_priv.has_value()) return false;
        bool all_zero = true;
        for (uint8_t b : *parsed_priv) {
            if (b != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) return false;

        wg::PrivateKey priv{*parsed_priv};
        wg::PublicKey pub = wg::public_of(priv);

        // Reject if any pre-added peer has the exact same public key as the server.
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            if (peers_by_pubkey_.find(pub) != peers_by_pubkey_.end()) {
                return false;
            }
            server_private_ = priv;
            server_public_ = pub;
            has_server_key_ = true;
        }

        mtu_ = mtu;
        stack_->set_mtu(mtu_);

        sockaddr_storage bind_ss{};
        socklen_t bind_len = 0;
        int family = 0;

        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, address.c_str(), &v4) == 1) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&bind_ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = htons(port);
            bind_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, address.c_str(), &v6) == 1) {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&bind_ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            sin6->sin6_port = htons(port);
            bind_len = sizeof(sockaddr_in6);
        } else {
            return false;
        }

        int fd = ::socket(family, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        set_nosigpipe(fd);

        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
                ::close(fd);
                return false;
            }
        }

        set_udp_socket_buffers(fd);

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0) {
            ::close(fd);
            return false;
        }

        sockaddr_storage actual_ss{};
        socklen_t actual_len = sizeof(actual_ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual_ss), &actual_len) == 0) {
            if (actual_ss.ss_family == AF_INET) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in*>(&actual_ss)->sin_port);
            } else if (actual_ss.ss_family == AF_INET6) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&actual_ss)->sin6_port);
            }
        }

        if (::pipe(wake_pipe_) != 0) {
            ::close(fd);
            return false;
        }
        set_nonblocking(fd);
        set_nonblocking(wake_pipe_[0]);
        set_nonblocking(wake_pipe_[1]);

        udp_fd_ = fd;
        serve_thread_ = std::thread([this]() { serve_loop(); });
        return true;
    }

    bool add_user(const WgPeerAccount& account) {
        if (account.email.empty()) return false;
        auto pub_bytes = wg::parse_key_b64(account.public_key);
        if (!pub_bytes.has_value()) return false;
        wg::PublicKey pub{*pub_bytes};

        std::array<uint8_t, 32> psk{};
        if (!account.preshared_key.empty()) {
            auto psk_bytes = wg::parse_key_b64(account.preshared_key);
            if (!psk_bytes.has_value()) return false;
            psk = *psk_bytes;
        }

        std::vector<wg::stack::IpCidr> cidrs;
        cidrs.reserve(account.allowed_ips.size());
        for (const auto& cidr_str : account.allowed_ips) {
            auto parsed = wg::stack::IpCidr::parse(cidr_str);
            if (!parsed.has_value()) return false;
            cidrs.push_back(*parsed);
        }

        std::lock_guard<std::mutex> lock(peers_mutex_);
        if (has_server_key_) {
            if (pub == server_public_) return false;
            if (!wg::x25519(server_private_, pub).has_value()) return false;
        }
        if (peers_by_email_.find(account.email) != peers_by_email_.end()) return false;
        if (peers_by_pubkey_.find(pub) != peers_by_pubkey_.end()) return false;

        // Disallow duplicate AllowedIPs prefix across different peers.
        for (const auto& [existing_email, existing_peer] : peers_by_email_) {
            (void)existing_email;
            for (const auto& ec : existing_peer->allowed_cidrs) {
                for (const auto& nc : cidrs) {
                    if (ec == nc) return false;
                }
            }
        }

        auto entry = std::make_shared<PeerEntry>();
        entry->peer_id = next_peer_id_++;
        entry->email = account.email;
        entry->public_key = pub;
        entry->psk = psk;
        entry->enforce_allowed_ips = !cidrs.empty();
        entry->allowed_cidrs = std::move(cidrs);

        peers_by_email_[entry->email] = entry;
        peers_by_pubkey_[entry->public_key] = entry;
        peers_by_id_[entry->peer_id] = entry;
        return true;
    }

    bool remove_user(const std::string& email) {
        uint64_t removed_peer_id = 0;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_email_.find(email);
            if (it == peers_by_email_.end()) return false;
            auto peer = it->second;
            peer->revoked.store(true, std::memory_order_release);
            removed_peer_id = peer->peer_id;

            if (peer->active_session) {
                sessions_by_index_.erase(peer->active_session->local_index);
            }
            if (peer->pending_session) {
                sessions_by_index_.erase(peer->pending_session->local_index);
            }
            if (peer->previous_session) {
                sessions_by_index_.erase(peer->previous_session->local_index);
            }
            peers_by_pubkey_.erase(peer->public_key);
            peers_by_id_.erase(peer->peer_id);
            peers_by_email_.erase(it);
        }
        if (removed_peer_id != 0 && stack_) {
            stack_->remove_peer(removed_peer_id);
        }
        return true;
    }

    void serve_loop() {
        std::vector<uint8_t> rx_plain_buf;
        rx_plain_buf.reserve(std::max<size_t>(2048, static_cast<size_t>(mtu_) + 64));

#ifdef __linux__
        constexpr unsigned int kBatchSize = 16;
        const size_t slot_size = std::max<size_t>(
            2048, std::min<size_t>(65'536, static_cast<size_t>(mtu_) + 256));
        std::vector<uint8_t> batch_buf(kBatchSize * slot_size);
        std::array<iovec, kBatchSize> iovs{};
        std::array<mmsghdr, kBatchSize> msgs{};
        std::array<sockaddr_storage, kBatchSize> addrs{};
        for (unsigned int i = 0; i < kBatchSize; ++i) {
            iovs[i].iov_base = batch_buf.data() + i * slot_size;
            iovs[i].iov_len = slot_size;
            msgs[i].msg_hdr.msg_name = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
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
                        const size_t dlen = msgs[idx].msg_len;
                        const socklen_t flen = msgs[idx].msg_hdr.msg_namelen;
                        if (dlen > 0 && !(msgs[idx].msg_hdr.msg_flags & MSG_TRUNC)) {
                            handle_udp_datagram(batch_buf.data() + idx * slot_size,
                                                dlen, addrs[idx], flen, rx_plain_buf);
                        }
                        msgs[idx].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
                        msgs[idx].msg_hdr.msg_flags = 0;
                    }
                    if (static_cast<unsigned int>(got) < kBatchSize) break;
                }
#else
                for (int batch = 0; batch < 64; ++batch) {
                    sockaddr_storage from{};
                    socklen_t from_len = sizeof(from);
                    ssize_t n = ::recvfrom(udp_fd_, buffer.data(), buffer.size(), 0,
                                           reinterpret_cast<sockaddr*>(&from), &from_len);
                    if (n <= 0) break;
                    handle_udp_datagram(buffer.data(), static_cast<size_t>(n),
                                        from, from_len, rx_plain_buf);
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

    void handle_udp_datagram(const uint8_t* data, size_t len,
                             const sockaddr_storage& from, socklen_t from_len,
                             std::vector<uint8_t>& rx_plain_buf) {
        if (len < 4) return;
        uint8_t msg_type = data[0];
        if (msg_type == 1 && len == wg::kInitiationSize) {
            handle_handshake_initiation(data, len, from, from_len);
        } else if (msg_type == 4 && len >= wg::kMinTransportSize) {
            handle_transport_data(data, len, from, from_len, rx_plain_buf);
        }
    }

    void handle_handshake_initiation(const uint8_t* data, size_t len,
                                     const sockaddr_storage& from, socklen_t from_len) {
        auto parsed = wg::verify_and_extract_peer(server_private_, server_public_, data, len);
        if (!parsed.has_value()) return;

        std::vector<uint8_t> response_wire;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_pubkey_.find(parsed->initiator_static);
            if (it == peers_by_pubkey_.end() ||
                it->second->revoked.load(std::memory_order_acquire)) {
                return;
            }
            auto& peer = it->second;
            uint32_t local_idx = allocate_session_index_locked();
            auto accepted = wg::respond_handshake(server_private_, *parsed,
                                                  peer->psk, peer->last_tai64n,
                                                  local_idx);
            if (!accepted.has_value()) return;

            peer->last_tai64n = accepted->tai64n;
            peer->endpoint = from;
            peer->endpoint_len = from_len;
            peer->has_endpoint = true;

            auto new_sess = std::make_shared<PeerSession>();
            new_sess->local_index = accepted->session.local_index;
            new_sess->peer_index = accepted->session.peer_index;
            new_sess->keys = std::move(accepted->session.keys);

            // Retire any stale pending session before installing the new one.
            if (peer->pending_session) {
                sessions_by_index_.erase(peer->pending_session->local_index);
            }
            peer->pending_session = new_sess;
            if (!peer->active_session) {
                peer->active_session = new_sess;
            }
            sessions_by_index_[new_sess->local_index] = {peer, new_sess};
            response_wire = std::move(accepted->response_wire);
        }

        if (!response_wire.empty() && udp_fd_ >= 0) {
            (void)::sendto(udp_fd_, response_wire.data(), response_wire.size(), 0,
                           reinterpret_cast<const sockaddr*>(&from), from_len);
        }
    }

    void handle_transport_data(const uint8_t* data, size_t len,
                               const sockaddr_storage& from, socklen_t from_len,
                               std::vector<uint8_t>& rx_plain_buf) {
        uint32_t receiver_idx = uint32_t(data[4]) | (uint32_t(data[5]) << 8) |
                                (uint32_t(data[6]) << 16) | (uint32_t(data[7]) << 24);

        uint64_t peer_id = 0;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = sessions_by_index_.find(receiver_idx);
            if (it == sessions_by_index_.end()) return;
            PeerEntry* peer = it->second.first.get();
            PeerSession* sess = it->second.second.get();
            if (peer->revoked.load(std::memory_order_acquire)) return;

            if (!wg::open_transport_packet(receiver_idx, sess->keys, sess->replay,
                                           data, len, rx_plain_buf)) {
                return;
            }

            // Authenticated transport packet: confirm pending session & update roaming endpoint.
            if (peer->pending_session.get() == sess) {
                auto confirmed = peer->pending_session;
                if (peer->previous_session && peer->previous_session != peer->active_session) {
                    sessions_by_index_.erase(peer->previous_session->local_index);
                }
                if (peer->active_session && peer->active_session != confirmed) {
                    peer->previous_session = std::move(peer->active_session);
                }
                peer->active_session = std::move(confirmed);
                peer->pending_session.reset();
            }
            peer->endpoint = from;
            peer->endpoint_len = from_len;
            peer->has_endpoint = true;

            if (rx_plain_buf.empty()) {
                // WireGuard Keepalive (0-byte encapsulated payload).
                return;
            }

            wg::stack::IpAddr src_ip, dst_ip;
            if (!wg::stack::trim_and_extract_ips(rx_plain_buf, src_ip, dst_ip)) {
                return;
            }
            if (peer->enforce_allowed_ips) {
                bool matched = false;
                for (const auto& cidr : peer->allowed_cidrs) {
                    if (cidr.contains(src_ip)) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return;
            }
            peer_id = peer->peer_id;
        }

        stack_->receive_ip_packet(peer_id, rx_plain_buf.data(), rx_plain_buf.size());
    }

    void send_tunnel_ip_packet(uint64_t peer_id, const std::vector<uint8_t>& ip_pkt) {
        if (stopping_.load(std::memory_order_relaxed) || udp_fd_ < 0) return;

        static thread_local std::vector<uint8_t> tx_wire_buf;
        if (tx_wire_buf.capacity() < 2048) {
            tx_wire_buf.reserve(2048);
        }

        bool ok = false;
        sockaddr_storage dst_ep{};
        socklen_t dst_len = 0;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_id_.find(peer_id);
            if (it == peers_by_id_.end()) return;
            auto& peer = it->second;
            if (peer->revoked.load(std::memory_order_acquire) ||
                !peer->has_endpoint || !peer->active_session) {
                return;
            }
            ok = wg::seal_transport_packet_into(peer->active_session->peer_index,
                                                peer->active_session->keys,
                                                ip_pkt.data(), ip_pkt.size(),
                                                mtu_, tx_wire_buf);
            if (ok) {
                dst_ep = peer->endpoint;
                dst_len = peer->endpoint_len;
            }
        }

        if (ok && udp_fd_ >= 0) {
            (void)::sendto(udp_fd_, tx_wire_buf.data(), tx_wire_buf.size(), 0,
                           reinterpret_cast<const sockaddr*>(&dst_ep), dst_len);
        }
    }

    void dispatch_tunnel_flow(uint64_t peer_id, Destination dest,
                              std::shared_ptr<wg::stack::TunnelStream> stream) {
        if (stopping_.load(std::memory_order_relaxed)) {
            stream->abort();
            return;
        }

        std::string email;
        std::shared_ptr<PeerEntry> peer_ref;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_id_.find(peer_id);
            if (it == peers_by_id_.end() ||
                it->second->revoked.load(std::memory_order_acquire)) {
                stream->abort();
                return;
            }
            peer_ref = it->second;
            email = peer_ref->email;
        }

        bool is_tcp = (dest.transport == Transport::Tcp);
        auto tracker = tracker_;
        if (is_tcp) {
            std::lock_guard<std::mutex> lock(tracker->mutex);
            if (stopping_.load(std::memory_order_relaxed)) {
                stream->abort();
                return;
            }
            ++tracker->active_tcp;
        }

        Outbound* ob = &outbound_;
        Stats* st = &stats_;
        std::string node_tag = tag_;
        std::thread([ob, st, node_tag = std::move(node_tag), tracker, is_tcp,
                     peer_ref = std::move(peer_ref), email = std::move(email),
                     dest = std::move(dest), stream = std::move(stream)]() mutable {
            if (!peer_ref->revoked.load(std::memory_order_acquire)) {
                Handoff flow{std::move(node_tag), std::move(email), std::move(dest), stream};
                ob->dispatch_node(std::move(flow), *st);
                stream->finish_downlink();
            } else {
                stream->abort();
            }

            if (is_tcp) {
                std::lock_guard<std::mutex> lock(tracker->mutex);
                --tracker->active_tcp;
                if (tracker->active_tcp == 0) {
                    tracker->cv.notify_all();
                }
            }
        }).detach();
    }
};

WgInbound::WgInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

WgInbound::~WgInbound() = default;

bool WgInbound::listen(const std::string& address, uint16_t port,
                       const std::string& private_key_b64, uint16_t mtu) {
    return impl_->listen(address, port, private_key_b64, mtu);
}

bool WgInbound::add_user(const WgPeerAccount& peer) {
    return impl_->add_user(peer);
}

bool WgInbound::remove_user(const std::string& email) {
    return impl_->remove_user(email);
}

uint16_t WgInbound::bound_port() const {
    return impl_->bound_port_;
}

}  // namespace kerlico
