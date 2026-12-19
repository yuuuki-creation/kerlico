#include "openvpn.hpp"
#include "ip_stack.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace kerlico {

namespace {

constexpr size_t kControlFragmentSize = 1000;
constexpr uint32_t kControlWindowSize = 64;
constexpr size_t kMaxControlPlaintext = 32 * 1024;
constexpr int kHandshakeTimeoutSec = 25;
constexpr int kKeepaliveIntervalSec = 10;
constexpr int kIdleTimeoutSec = 60;

void set_nosigpipe_tcp(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

int send_no_sig() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void set_nonblocking_pipe(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_hex_64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::string x509_sha256_hex(X509* cert) {
    if (!cert) return {};
    uint8_t* der = nullptr;
    int der_len = i2d_X509(cert, &der);
    if (der_len <= 0 || !der) return {};
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256(der, static_cast<size_t>(der_len), digest);
    OPENSSL_free(der);

    static const char* kHex = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (uint8_t b : digest) {
        hex.push_back(kHex[(b >> 4) & 0x0F]);
        hex.push_back(kHex[b & 0x0F]);
    }
    return hex;
}

std::string x509_common_name(X509* cert) {
    if (!cert) return {};
    X509_NAME* subj = X509_get_subject_name(cert);
    if (!subj) return {};
    char buf[256] = {0};
    int len = X509_NAME_get_text_by_NID(subj, NID_commonName, buf, sizeof(buf));
    if (len <= 0) return {};
    return std::string(buf, static_cast<size_t>(len));
}

void write_km2_string(std::vector<uint8_t>& out, const std::string& text) {
    uint16_t len_with_nul = static_cast<uint16_t>(text.size() + 1);
    out.push_back(static_cast<uint8_t>((len_with_nul >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(len_with_nul & 0xFFu));
    out.insert(out.end(), text.begin(), text.end());
    out.push_back(0);
}

struct SubnetV4 {
    uint32_t network{0};
    uint32_t netmask{0};
    uint32_t broadcast{0};
    uint32_t gateway{0};

    static std::optional<SubnetV4> parse(const std::string& text) {
        auto slash = text.find('/');
        if (slash == std::string::npos) return std::nullopt;
        auto ip = openvpn::stack::IpAddr::parse(text.substr(0, slash));
        if (!ip.has_value() || !ip->is_v4()) return std::nullopt;
        int prefix = -1;
        try {
            prefix = std::stoi(text.substr(slash + 1));
        } catch (...) {
            return std::nullopt;
        }
        if (prefix < 8 || prefix > 30) return std::nullopt;

        uint32_t mask = (~uint32_t(0)) << (32 - prefix);
        uint32_t net = ip->to_v4_host_u32() & mask;
        uint32_t bcast = net | ~mask;
        SubnetV4 out;
        out.network = net;
        out.netmask = mask;
        out.broadcast = bcast;
        out.gateway = net + 1;
        return out;
    }
};

struct ClientKm2Parsed {
    std::array<uint8_t, 48> pre_master{};
    std::array<uint8_t, 32> random1{};
    std::array<uint8_t, 32> random2{};
    std::string options;
    std::string username;
    std::string password;
    std::string peer_info;
    size_t consumed{0};
};

// Returns 1 on complete parse, 0 if more TLS plaintext bytes are needed, -1 on protocol error.
int try_parse_client_km2(const std::vector<uint8_t>& buf, ClientKm2Parsed& out) {
    if (buf.size() < 5) {
        for (size_t i = 0; i < buf.size(); ++i) {
            uint8_t exp = (i == 4) ? 2 : 0;
            if (buf[i] != exp) return -1;
        }
        return 0;
    }
    if (buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 || buf[4] != 2) {
        return -1;
    }
    if (buf.size() < 5 + 48 + 32 + 32) return 0;

    std::memcpy(out.pre_master.data(), buf.data() + 5, 48);
    std::memcpy(out.random1.data(), buf.data() + 53, 32);
    std::memcpy(out.random2.data(), buf.data() + 85, 32);

    size_t at = 117;
    std::string* fields[3] = {&out.options, &out.username, &out.password};
    for (int i = 0; i < 3; ++i) {
        if (at + 2 > buf.size()) return 0;
        uint16_t slen = static_cast<uint16_t>((uint16_t(buf[at]) << 8) | buf[at + 1]);
        at += 2;
        if (at + slen > buf.size()) return 0;
        if (slen > 0) {
            if (buf[at + slen - 1] != 0) return -1;
            fields[i]->assign(reinterpret_cast<const char*>(buf.data() + at), slen - 1);
        } else {
            fields[i]->clear();
        }
        at += slen;
    }

    // Optional 4th string: peer_info (always sent by OpenVPN 2.4/2.5/2.6).
    if (at < buf.size()) {
        if (at + 2 > buf.size()) return 0;
        uint16_t plen = static_cast<uint16_t>((uint16_t(buf[at]) << 8) | buf[at + 1]);
        if (at + 2 + plen > buf.size()) return 0;
        at += 2;
        if (plen > 0) {
            if (buf[at + plen - 1] != 0) return -1;
            out.peer_info.assign(reinterpret_cast<const char*>(buf.data() + at), plen - 1);
        }
        at += plen;
    }

    out.consumed = at;
    return 1;
}

struct NegotiatedParams {
    openvpn::DataCipherKind cipher{openvpn::DataCipherKind::Aes256Gcm};
    bool use_ekm{false};
    std::string client_auth{"SHA1"};
};

NegotiatedParams negotiate_km2(const ClientKm2Parsed& km2) {
    NegotiatedParams res;
    uint32_t iv_proto = 0;
    std::vector<std::string> iv_ciphers;

    size_t pos = 0;
    while (pos < km2.peer_info.size()) {
        size_t eol = km2.peer_info.find('\n', pos);
        std::string line = (eol == std::string::npos)
                               ? km2.peer_info.substr(pos)
                               : km2.peer_info.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("IV_PROTO=", 0) == 0) {
            try {
                iv_proto = static_cast<uint32_t>(std::stoul(line.substr(9)));
            } catch (...) {
                iv_proto = 0;
            }
        } else if (line.rfind("IV_CIPHERS=", 0) == 0) {
            std::string list = line.substr(11);
            size_t cpos = 0;
            while (cpos <= list.size()) {
                size_t col = list.find(':', cpos);
                std::string item = (col == std::string::npos)
                                       ? list.substr(cpos)
                                       : list.substr(cpos, col - cpos);
                if (!item.empty()) iv_ciphers.push_back(item);
                if (col == std::string::npos) break;
                cpos = col + 1;
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }

    // Parse options tokens ("cipher X", "auth Y").
    std::string opt_cipher;
    size_t opos = 0;
    while (opos <= km2.options.size()) {
        size_t comma = km2.options.find(',', opos);
        std::string tok = (comma == std::string::npos)
                              ? km2.options.substr(opos)
                              : km2.options.substr(opos, comma - opos);
        if (tok.rfind("cipher ", 0) == 0) {
            opt_cipher = tok.substr(7);
        } else if (tok.rfind("auth ", 0) == 0) {
            res.client_auth = tok.substr(5);
        }
        if (comma == std::string::npos) break;
        opos = comma + 1;
    }

    auto has_cipher = [&](const char* name) {
        for (const auto& c : iv_ciphers) {
            if (c == name) return true;
        }
        return false;
    };

    if (!iv_ciphers.empty()) {
        if (has_cipher("AES-256-GCM")) {
            res.cipher = openvpn::DataCipherKind::Aes256Gcm;
        } else if (has_cipher("AES-128-GCM")) {
            res.cipher = openvpn::DataCipherKind::Aes128Gcm;
        } else if (has_cipher("CHACHA20-POLY1305")) {
            res.cipher = openvpn::DataCipherKind::ChaCha20Poly1305;
        }
    } else if (opt_cipher == "AES-128-GCM") {
        res.cipher = openvpn::DataCipherKind::Aes128Gcm;
    } else if (opt_cipher == "CHACHA20-POLY1305") {
        res.cipher = openvpn::DataCipherKind::ChaCha20Poly1305;
    } else {
        res.cipher = openvpn::DataCipherKind::Aes256Gcm;
    }

    // Bit 3 (8) = IV_PROTO_TLS_KEY_EXPORT (OpenVPN 2.5/2.6 RFC 5705 exporter).
    res.use_ekm = ((iv_proto & 8u) != 0);
    return res;
}

}  // namespace

struct OpenVpnInbound::Impl {
    struct RegisteredUser {
        std::string email;
        std::string match_id;   // CN or lowercase 64-hex SHA256 fingerprint
        bool is_sha256{false};
        std::atomic<bool> revoked{false};
        std::atomic<uint64_t> generation{1};
    };

    struct ActiveSessionHandle {
        int client_fd{-1};
        int wake_write_fd{-1};
        std::atomic<bool> stop{false};

        void signal_stop() {
            stop.store(true, std::memory_order_release);
            if (wake_write_fd >= 0) {
                uint8_t b = 1;
                (void)::write(wake_write_fd, &b, 1);
            }
            if (client_fd >= 0) {
                ::shutdown(client_fd, SHUT_RDWR);
            }
        }
    };

    struct FlowTracker {
        std::mutex mutex;
        std::condition_variable cv;
        size_t active_tcp{0};
    };

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;

    SSL_CTX* ssl_ctx_{nullptr};
    SubnetV4 subnet_{};
    uint16_t mtu_{1400};
    bool ipv6_carrier_{false};

    int listen_fd_{-1};
    uint16_t bound_port_{0};
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;

    std::mutex accounts_mutex_;
    std::map<std::string, std::shared_ptr<RegisteredUser>> users_by_email_;
    std::set<uint32_t> leased_ips_;
    std::map<uint64_t, std::shared_ptr<ActiveSessionHandle>> sessions_;
    std::map<std::string, uint64_t> active_session_by_email_;
    uint64_t next_session_id_{1};

    std::mutex session_threads_mutex_;
    std::condition_variable session_threads_cv_;
    size_t active_session_threads_{0};

    std::shared_ptr<FlowTracker> flow_tracker_{std::make_shared<FlowTracker>()};

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {}

    ~Impl() {
        stop();
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) {
            if (ssl_ctx_) {
                SSL_CTX_free(ssl_ctx_);
                ssl_ctx_ = nullptr;
            }
            return;
        }
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (accept_thread_.joinable()) {
            accept_thread_.join();
        }
        std::vector<std::shared_ptr<ActiveSessionHandle>> to_stop;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            for (auto& [sid, h] : sessions_) {
                (void)sid;
                to_stop.push_back(h);
            }
        }
        for (auto& h : to_stop) {
            h->signal_stop();
        }
        {
            std::unique_lock<std::mutex> lock(session_threads_mutex_);
            session_threads_cv_.wait(lock, [&] { return active_session_threads_ == 0; });
        }
        {
            std::unique_lock<std::mutex> lock(flow_tracker_->mutex);
            flow_tracker_->cv.wait_for(lock, std::chrono::milliseconds(500),
                                       [&] { return flow_tracker_->active_tcp == 0; });
        }
        if (ssl_ctx_) {
            SSL_CTX_free(ssl_ctx_);
            ssl_ctx_ = nullptr;
        }
    }

    bool init_ssl_ctx(const OpenVpnServerConfig& config) {
        if (config.ca_pem.empty() || config.cert_pem.empty() || config.key_pem.empty()) {
            return false;
        }
        SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) return false;

        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

        // 1. Load CA certificates for client certificate verification.
        {
            BIO* ca_bio = BIO_new_mem_buf(config.ca_pem.data(),
                                          static_cast<int>(config.ca_pem.size()));
            if (!ca_bio) {
                SSL_CTX_free(ctx);
                return false;
            }
            X509_STORE* store = SSL_CTX_get_cert_store(ctx);
            int ca_count = 0;
            while (X509* ca = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr)) {
                if (X509_STORE_add_cert(store, ca) == 1) {
                    SSL_CTX_add_client_CA(ctx, ca);
                    ++ca_count;
                }
                X509_free(ca);
            }
            BIO_free(ca_bio);
            ERR_clear_error();
            if (ca_count == 0) {
                SSL_CTX_free(ctx);
                return false;
            }
        }

        // 2. Load server leaf certificate + optional chain.
        {
            BIO* cert_bio = BIO_new_mem_buf(config.cert_pem.data(),
                                            static_cast<int>(config.cert_pem.size()));
            if (!cert_bio) {
                SSL_CTX_free(ctx);
                return false;
            }
            X509* leaf = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
            if (!leaf || SSL_CTX_use_certificate(ctx, leaf) != 1) {
                if (leaf) X509_free(leaf);
                BIO_free(cert_bio);
                ERR_clear_error();
                SSL_CTX_free(ctx);
                return false;
            }
            X509_free(leaf);
            while (X509* extra = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr)) {
                if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) {
                    X509_free(extra);
                    BIO_free(cert_bio);
                    ERR_clear_error();
                    SSL_CTX_free(ctx);
                    return false;
                }
            }
            BIO_free(cert_bio);
            ERR_clear_error();
        }

        // 3. Load server private key (never leak private key into errors/logs).
        {
            BIO* key_bio = BIO_new_mem_buf(config.key_pem.data(),
                                           static_cast<int>(config.key_pem.size()));
            if (!key_bio) {
                SSL_CTX_free(ctx);
                return false;
            }
            EVP_PKEY* pkey = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
            BIO_free(key_bio);
            if (!pkey || SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
                if (pkey) EVP_PKEY_free(pkey);
                ERR_clear_error();
                SSL_CTX_free(ctx);
                return false;
            }
            EVP_PKEY_free(pkey);
            if (SSL_CTX_check_private_key(ctx) != 1) {
                ERR_clear_error();
                SSL_CTX_free(ctx);
                return false;
            }
        }

        // Enforce mutual TLS!
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        ssl_ctx_ = ctx;
        return true;
    }

    bool listen(const std::string& address, uint16_t port,
                const OpenVpnServerConfig& config) {
        if (listen_fd_ >= 0 || config.mtu < 576 || config.mtu > 9000) return false;

        auto parsed_sub = SubnetV4::parse(config.subnet_v4);
        if (!parsed_sub.has_value()) return false;
        subnet_ = *parsed_sub;
        mtu_ = config.mtu;

        if (!init_ssl_ctx(config)) return false;

        sockaddr_storage bind_ss{};
        socklen_t bind_len = 0;
        int family = 0;
        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, address.c_str(), &v4) == 1) {
            family = AF_INET;
            ipv6_carrier_ = false;
            auto* sin = reinterpret_cast<sockaddr_in*>(&bind_ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = htons(port);
            bind_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, address.c_str(), &v6) == 1) {
            family = AF_INET6;
            ipv6_carrier_ = true;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&bind_ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            sin6->sin6_port = htons(port);
            bind_len = sizeof(sockaddr_in6);
        } else {
            return false;
        }

        int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) return false;
        set_nosigpipe_tcp(fd);

        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
                ::close(fd);
                return false;
            }
        }

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0 ||
            ::listen(fd, 64) != 0) {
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

        listen_fd_ = fd;
        accept_thread_ = std::thread([this]() { accept_loop(); });
        return true;
    }

    bool add_user(const OpenVpnAccount& account) {
        if (account.email.empty() || account.common_name.empty()) return false;
        bool is_fp = is_hex_64(account.common_name);
        std::string norm_id = is_fp ? to_lower_ascii(account.common_name) : account.common_name;

        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (users_by_email_.find(account.email) != users_by_email_.end()) return false;
        for (const auto& [em, u] : users_by_email_) {
            (void)em;
            if (u->is_sha256 == is_fp && u->match_id == norm_id) return false;
        }

        auto user = std::make_shared<RegisteredUser>();
        user->email = account.email;
        user->match_id = std::move(norm_id);
        user->is_sha256 = is_fp;
        users_by_email_[user->email] = std::move(user);
        return true;
    }

    bool remove_user(const std::string& email) {
        std::shared_ptr<ActiveSessionHandle> active_handle;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            auto it = users_by_email_.find(email);
            if (it == users_by_email_.end()) return false;
            it->second->revoked.store(true, std::memory_order_release);
            users_by_email_.erase(it);

            auto sit = active_session_by_email_.find(email);
            if (sit != active_session_by_email_.end()) {
                auto hit = sessions_.find(sit->second);
                if (hit != sessions_.end()) {
                    active_handle = hit->second;
                }
                active_session_by_email_.erase(sit);
            }
        }
        if (active_handle) {
            active_handle->signal_stop();
        }
        return true;
    }

    std::shared_ptr<RegisteredUser> find_authorized_user(const std::string& cn,
                                                         const std::string& sha256_hex) {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        for (const auto& [em, u] : users_by_email_) {
            (void)em;
            if (u->revoked.load(std::memory_order_acquire)) continue;
            if (u->is_sha256) {
                if (!sha256_hex.empty() && u->match_id == sha256_hex) return u;
            } else {
                if (!cn.empty() && u->match_id == cn) return u;
            }
        }
        return nullptr;
    }

    std::optional<uint32_t> allocate_client_ip_locked() {
        for (uint32_t candidate = subnet_.network + 2; candidate < subnet_.broadcast; ++candidate) {
            if (leased_ips_.find(candidate) == leased_ips_.end()) {
                leased_ips_.insert(candidate);
                return candidate;
            }
        }
        return std::nullopt;
    }

    void release_client_ip(uint32_t ip_u32) {
        if (ip_u32 == 0) return;
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        leased_ips_.erase(ip_u32);
    }

    void accept_loop() {
        while (!stopping_.load(std::memory_order_relaxed)) {
            sockaddr_storage peer_ss{};
            socklen_t peer_len = sizeof(peer_ss);
            int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
            if (cfd < 0) {
                if (stopping_.load(std::memory_order_relaxed)) break;
                continue;
            }

            {
                std::lock_guard<std::mutex> lock(session_threads_mutex_);
                if (stopping_.load(std::memory_order_relaxed) || active_session_threads_ >= 64) {
                    ::close(cfd);
                    continue;
                }
                ++active_session_threads_;
            }

            std::thread([this, cfd]() {
                handle_client_connection(cfd);
                std::lock_guard<std::mutex> lock(session_threads_mutex_);
                --active_session_threads_;
                if (active_session_threads_ == 0) {
                    session_threads_cv_.notify_all();
                }
            }).detach();
        }
    }

    void handle_client_connection(int client_fd) {
        set_nosigpipe_tcp(client_fd);
        int nodelay = 1;
        ::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        timeval wtv{5, 0};
        ::setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &wtv, sizeof(wtv));

        int wake_fds[2]{-1, -1};
        if (::pipe(wake_fds) != 0) {
            ::close(client_fd);
            return;
        }
        set_nonblocking_pipe(wake_fds[0]);
        set_nonblocking_pipe(wake_fds[1]);

        auto handle = std::make_shared<ActiveSessionHandle>();
        handle->client_fd = client_fd;
        handle->wake_write_fd = wake_fds[1];

        uint64_t session_id = 0;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            if (stopping_.load(std::memory_order_relaxed)) {
                ::close(wake_fds[0]);
                ::close(wake_fds[1]);
                ::close(client_fd);
                return;
            }
            session_id = next_session_id_++;
            sessions_[session_id] = handle;
        }

        uint32_t leased_ip = 0;
        std::string authed_email;
        run_openvpn_session(client_fd, wake_fds[0], session_id, handle, leased_ip, authed_email);

        // Cleanup session registration and leased tunnel IP.
        release_client_ip(leased_ip);
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            sessions_.erase(session_id);
            if (!authed_email.empty()) {
                auto it = active_session_by_email_.find(authed_email);
                if (it != active_session_by_email_.end() && it->second == session_id) {
                    active_session_by_email_.erase(it);
                }
            }
        }
        ::close(wake_fds[0]);
        ::close(wake_fds[1]);
        ::close(client_fd);
    }

    void run_openvpn_session(int client_fd, int wake_read_fd, uint64_t session_id,
                             const std::shared_ptr<ActiveSessionHandle>& handle,
                             uint32_t& leased_ip_out, std::string& email_out) {
        SSL* ssl = SSL_new(ssl_ctx_);
        if (!ssl) return;
        BIO* rbio = BIO_new(BIO_s_mem());
        BIO* wbio = BIO_new(BIO_s_mem());
        if (!rbio || !wbio) {
            if (rbio) BIO_free(rbio);
            if (wbio) BIO_free(wbio);
            SSL_free(ssl);
            return;
        }
        SSL_set_bio(ssl, rbio, wbio);
        SSL_set_accept_state(ssl);

        struct SslGuard {
            SSL* ssl;
            ~SslGuard() {
                if (ssl) SSL_free(ssl);
                ERR_clear_error();
            }
        } ssl_guard{ssl};

        std::array<uint8_t, openvpn::kSessionIdSize> server_sid{};
        if (RAND_bytes(server_sid.data(), server_sid.size()) != 1) return;

        bool has_client_sid = false;
        std::array<uint8_t, openvpn::kSessionIdSize> client_sid{};
        uint8_t key_id = 0;
        uint32_t tx_ctrl_id = 0;
        uint32_t rx_ctrl_id = 0;
        std::map<uint32_t, std::vector<uint8_t>> reordered_ctrl;
        std::vector<uint8_t> ctrl_plain;

        enum class Phase {
            TlsHandshake,
            WaitClientKm2,
            WaitPushRequest,
            DataActive,
        };
        Phase phase = Phase::TlsHandshake;

        std::shared_ptr<RegisteredUser> user;
        uint64_t user_gen = 0;
        openvpn::stack::IpAddr client_ip_addr{};
        openvpn::stack::IpAddr gateway_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.gateway);
        openvpn::stack::IpAddr netmask_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.netmask);

        ClientKm2Parsed client_km2{};
        NegotiatedParams negotiated{};
        std::array<uint8_t, 32> server_random1{};
        std::array<uint8_t, 32> server_random2{};

        std::mutex carrier_tx_mutex;
        bool carrier_tx_failed = false;
        openvpn::DataChannelCipher data_cipher;
        std::vector<uint8_t> tx_wire_buf_;
        tx_wire_buf_.reserve(std::max<size_t>(2048, static_cast<size_t>(mtu_) + 64));
        std::vector<uint8_t> rx_plain_buf_;
        rx_plain_buf_.reserve(std::max<size_t>(2048, static_cast<size_t>(mtu_) + 64));

        auto last_rx_time = std::chrono::steady_clock::now();
        auto last_tx_time = last_rx_time;
        auto handshake_deadline = last_rx_time + std::chrono::seconds(kHandshakeTimeoutSec);

        auto send_wire_locked = [&](const uint8_t* data, size_t len) -> bool {
            if (carrier_tx_failed) return false;
            size_t sent = 0;
            while (sent < len) {
                ssize_t w = ::send(client_fd, data + sent, len - sent, send_no_sig());
                if (w <= 0) {
                    carrier_tx_failed = true;
                    ::shutdown(client_fd, SHUT_RDWR);
                    return false;
                }
                sent += static_cast<size_t>(w);
            }
            last_tx_time = std::chrono::steady_clock::now();
            return true;
        };

        auto send_raw_frame = [&](const uint8_t* frame_body, size_t frame_len) -> bool {
            if (frame_len == 0 || frame_len > openvpn::kMaxTcpFrameSize) return false;
            std::lock_guard<std::mutex> lock(carrier_tx_mutex);
            if (carrier_tx_failed) return false;
            tx_wire_buf_.resize(2 + frame_len);
            tx_wire_buf_[0] = static_cast<uint8_t>((frame_len >> 8) & 0xFFu);
            tx_wire_buf_[1] = static_cast<uint8_t>(frame_len & 0xFFu);
            std::memcpy(tx_wire_buf_.data() + 2, frame_body, frame_len);
            return send_wire_locked(tx_wire_buf_.data(), tx_wire_buf_.size());
        };

        auto send_ctrl_packet = [&](uint8_t opcode,
                                    const std::vector<uint32_t>& acks,
                                    const uint8_t* payload, size_t payload_len) -> bool {
            openvpn::WireControlPacket pkt;
            pkt.opcode = opcode;
            pkt.key_id = key_id;
            pkt.local_sid = server_sid;
            pkt.acks = acks;
            if (!acks.empty()) pkt.ack_remote_sid = client_sid;
            if (opcode != openvpn::AckV1) {
                pkt.message_id = tx_ctrl_id++;
                if (payload_len > 0 && payload != nullptr) {
                    pkt.payload.assign(payload, payload + payload_len);
                }
            }
            auto body = pkt.marshal();
            return send_raw_frame(body.data(), body.size());
        };

        auto flush_wbio = [&]() -> bool {
            uint8_t tmp[kControlFragmentSize];
            for (;;) {
                int n = BIO_read(wbio, tmp, sizeof(tmp));
                if (n <= 0) break;
                if (!send_ctrl_packet(openvpn::ControlV1, {}, tmp, static_cast<size_t>(n))) {
                    return false;
                }
            }
            return true;
        };

        auto ssl_write_and_flush = [&](const uint8_t* plain, size_t len) -> bool {
            size_t off = 0;
            while (off < len) {
                int w = SSL_write(ssl, plain + off, static_cast<int>(len - off));
                if (w <= 0) return false;
                off += static_cast<size_t>(w);
            }
            return flush_wbio();
        };

        // Per-session user-space IPv4/IPv6 TCP/UDP/ICMP stack.
        openvpn::stack::UserSpaceStack stack(
            mtu_,
            [&](uint64_t /*peer_id*/, std::vector<uint8_t> ip_pkt) {
                if (handle->stop.load(std::memory_order_acquire) ||
                    (user && user->revoked.load(std::memory_order_acquire))) {
                    return;
                }
                std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                if (carrier_tx_failed) return;
                if (!data_cipher.seal_tcp_frame(ip_pkt.data(), ip_pkt.size(), tx_wire_buf_)) {
                    return;
                }
                (void)send_wire_locked(tx_wire_buf_.data(), tx_wire_buf_.size());
            },
            [&](uint64_t /*peer_id*/, Destination dest,
                std::shared_ptr<openvpn::stack::TunnelStream> stream) {
                if (handle->stop.load(std::memory_order_acquire) ||
                    !user || user->revoked.load(std::memory_order_acquire) ||
                    user->generation.load(std::memory_order_acquire) != user_gen) {
                    stream->abort();
                    return;
                }

                bool is_tcp = (dest.transport == Transport::Tcp);
                auto tracker = flow_tracker_;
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
                std::string u_email = user->email;
                auto u_ref = user;
                uint64_t gen = user_gen;
                auto h_ref = handle;

                std::thread([ob, st, node_tag = std::move(node_tag),
                             u_email = std::move(u_email), u_ref = std::move(u_ref),
                             gen, h_ref = std::move(h_ref), tracker, is_tcp,
                             dest = std::move(dest), stream = std::move(stream)]() mutable {
                    if (!h_ref->stop.load(std::memory_order_acquire) &&
                        !u_ref->revoked.load(std::memory_order_acquire) &&
                        u_ref->generation.load(std::memory_order_acquire) == gen) {
                        Handoff flow{std::move(node_tag), std::move(u_email),
                                     std::move(dest), stream};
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
            });

        std::vector<uint8_t> tcp_rx_buf;
        tcp_rx_buf.reserve(32 * 1024);
        size_t tcp_rx_offset = 0;
        auto last_tick = std::chrono::steady_clock::now();

        while (!stopping_.load(std::memory_order_relaxed) &&
               !handle->stop.load(std::memory_order_acquire)) {
            if (user && (user->revoked.load(std::memory_order_acquire) ||
                         user->generation.load(std::memory_order_acquire) != user_gen)) {
                break;
            }

            auto now = std::chrono::steady_clock::now();
            if (phase != Phase::DataActive && now > handshake_deadline) {
                break;
            }
            if (now - last_rx_time > std::chrono::seconds(kIdleTimeoutSec)) {
                break;
            }
            if (phase == Phase::DataActive) {
                std::chrono::steady_clock::time_point tx_snap;
                {
                    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                    tx_snap = last_tx_time;
                }
                if (now - tx_snap >= std::chrono::seconds(kKeepaliveIntervalSec)) {
                    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                    if (!carrier_tx_failed &&
                        data_cipher.seal_tcp_frame(openvpn::kOpenVpnPingBytes.data(),
                                                   openvpn::kOpenVpnPingBytes.size(),
                                                   tx_wire_buf_)) {
                        (void)send_wire_locked(tx_wire_buf_.data(), tx_wire_buf_.size());
                    }
                    if (carrier_tx_failed) break;
                }
            }

            pollfd pfds[2]{};
            pfds[0].fd = client_fd;
            pfds[0].events = POLLIN;
            pfds[1].fd = wake_read_fd;
            pfds[1].events = POLLIN;

            int rc = ::poll(pfds, 2, 25);
            if (stopping_.load(std::memory_order_relaxed) ||
                handle->stop.load(std::memory_order_acquire)) {
                break;
            }

            if (rc > 0 && (pfds[1].revents & POLLIN)) {
                uint8_t drain[32];
                while (::read(wake_read_fd, drain, sizeof(drain)) > 0) {}
                if (handle->stop.load(std::memory_order_acquire)) break;
            }

            if (rc > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                if (tcp_rx_offset == tcp_rx_buf.size()) {
                    tcp_rx_buf.clear();
                    tcp_rx_offset = 0;
                } else if (tcp_rx_offset >= 16384) {
                    const size_t rem = tcp_rx_buf.size() - tcp_rx_offset;
                    std::memmove(tcp_rx_buf.data(), tcp_rx_buf.data() + tcp_rx_offset, rem);
                    tcp_rx_buf.resize(rem);
                    tcp_rx_offset = 0;
                }
                const size_t prev_end = tcp_rx_buf.size();
                if (prev_end > 2 * openvpn::kMaxTcpFrameSize) break;
                tcp_rx_buf.resize(prev_end + 16384);
                ssize_t n = ::recv(client_fd, tcp_rx_buf.data() + prev_end, 16384, 0);
                if (n <= 0) break;
                tcp_rx_buf.resize(prev_end + static_cast<size_t>(n));

                bool fatal = false;
                while (tcp_rx_buf.size() - tcp_rx_offset >= 2) {
                    const uint8_t* hdr_ptr = tcp_rx_buf.data() + tcp_rx_offset;
                    const size_t frame_len = (size_t(hdr_ptr[0]) << 8) | size_t(hdr_ptr[1]);
                    if (frame_len == 0 || frame_len > openvpn::kMaxTcpFrameSize) {
                        fatal = true;
                        break;
                    }
                    if (tcp_rx_buf.size() - tcp_rx_offset < 2 + frame_len) {
                        break;
                    }
                    const uint8_t* frame_ptr = hdr_ptr + 2;
                    tcp_rx_offset += 2 + frame_len;

                    uint8_t op = frame_ptr[0] >> openvpn::kOpcodeShift;

                    if (op == openvpn::DataV2) {
                        if (phase != Phase::DataActive) continue;
                        if (!data_cipher.open(frame_ptr, frame_len, rx_plain_buf_)) continue;
                        last_rx_time = std::chrono::steady_clock::now();

                        if (rx_plain_buf_.size() == openvpn::kOpenVpnPingBytes.size() &&
                            std::memcmp(rx_plain_buf_.data(), openvpn::kOpenVpnPingBytes.data(),
                                        openvpn::kOpenVpnPingBytes.size()) == 0) {
                            continue;
                        }
                        if (rx_plain_buf_.empty() || rx_plain_buf_.size() > mtu_) continue;

                        openvpn::stack::IpAddr src_ip, dst_ip;
                        if (!openvpn::stack::inspect_ip_packet(rx_plain_buf_, src_ip, dst_ip)) {
                            continue;
                        }
                        if (src_ip.is_v4() && src_ip != client_ip_addr) {
                            continue;
                        }
                        stack.receive_ip_packet(0, rx_plain_buf_.data(), rx_plain_buf_.size());
                        continue;
                    }

                    // Control packet handling.
                    auto ctrl = openvpn::WireControlPacket::unmarshal(frame_ptr, frame_len);
                    if (!ctrl.has_value()) {
                        fatal = true;
                        break;
                    }
                    if (!ctrl->acks.empty() && ctrl->ack_remote_sid != server_sid) {
                        continue;
                    }
                    last_rx_time = std::chrono::steady_clock::now();

                    if (!has_client_sid) {
                        if ((ctrl->opcode != openvpn::ControlHardResetClientV2 &&
                             ctrl->opcode != openvpn::ControlHardResetClientV1) ||
                            ctrl->message_id != 0) {
                            continue;
                        }
                        has_client_sid = true;
                        client_sid = ctrl->local_sid;
                        key_id = ctrl->key_id;
                        rx_ctrl_id = 1;
                        tx_ctrl_id = 0;
                        if (!send_ctrl_packet(openvpn::ControlHardResetServerV2,
                                              {0}, nullptr, 0)) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    if (ctrl->local_sid != client_sid) continue;

                    if (ctrl->opcode == openvpn::AckV1) {
                        continue;
                    }
                    if (!ctrl->message_id.has_value()) continue;
                    uint32_t mid = *ctrl->message_id;

                    if ((ctrl->opcode == openvpn::ControlHardResetClientV2 ||
                         ctrl->opcode == openvpn::ControlHardResetClientV1) &&
                        mid == 0) {
                        if (!send_ctrl_packet(openvpn::AckV1, {0}, nullptr, 0)) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    if (ctrl->opcode != openvpn::ControlV1) continue;
                    if (mid >= rx_ctrl_id + kControlWindowSize || ctrl->payload.size() > 4096) {
                        continue;
                    }

                    // Acknowledge received reliable control packet.
                    if (!send_ctrl_packet(openvpn::AckV1, {mid}, nullptr, 0)) {
                        fatal = true;
                        break;
                    }

                    if (mid >= rx_ctrl_id) {
                        reordered_ctrl.emplace(mid, std::move(ctrl->payload));
                    }
                    for (;;) {
                        auto it = reordered_ctrl.find(rx_ctrl_id);
                        if (it == reordered_ctrl.end()) break;
                        const auto& seg_bytes = it->second;
                        if (!seg_bytes.empty()) {
                            BIO_write(rbio, seg_bytes.data(),
                                      static_cast<int>(seg_bytes.size()));
                        }
                        reordered_ctrl.erase(it);
                        ++rx_ctrl_id;
                    }

                    // Drive BoringSSL state machine.
                    if (phase == Phase::TlsHandshake) {
                        int hs_rc = SSL_do_handshake(ssl);
                        if (!flush_wbio()) {
                            fatal = true;
                            break;
                        }
                        if (hs_rc == 1) {
                            if (SSL_get_verify_result(ssl) != X509_V_OK) {
                                fatal = true;
                                break;
                            }
                            X509* peer_cert = SSL_get_peer_certificate(ssl);
                            if (!peer_cert) {
                                fatal = true;
                                break;
                            }
                            std::string cn = x509_common_name(peer_cert);
                            std::string fp = x509_sha256_hex(peer_cert);
                            X509_free(peer_cert);

                            user = find_authorized_user(cn, fp);
                            if (!user) {
                                // Unauthorized CN / certificate: terminate immediately!
                                fatal = true;
                                break;
                            }
                            user_gen = user->generation.load(std::memory_order_acquire);
                            email_out = user->email;
                            phase = Phase::WaitClientKm2;
                        } else {
                            int err = SSL_get_error(ssl, hs_rc);
                            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                                fatal = true;
                                break;
                            }
                        }
                    }

                    if (phase != Phase::TlsHandshake) {
                        uint8_t pbuf[4096];
                        for (;;) {
                            int rn = SSL_read(ssl, pbuf, sizeof(pbuf));
                            if (rn > 0) {
                                if (ctrl_plain.size() + static_cast<size_t>(rn) >
                                    kMaxControlPlaintext) {
                                    fatal = true;
                                    break;
                                }
                                ctrl_plain.insert(ctrl_plain.end(), pbuf, pbuf + rn);
                            } else {
                                int err = SSL_get_error(ssl, rn);
                                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                                    fatal = true;
                                }
                                break;
                            }
                        }
                        if (fatal || !flush_wbio()) {
                            fatal = true;
                            break;
                        }
                    }

                    if (phase == Phase::WaitClientKm2 && !ctrl_plain.empty()) {
                        int km_rc = try_parse_client_km2(ctrl_plain, client_km2);
                        if (km_rc < 0) {
                            fatal = true;
                            break;
                        }
                        if (km_rc == 1) {
                            ctrl_plain.erase(
                                ctrl_plain.begin(),
                                ctrl_plain.begin() + static_cast<ptrdiff_t>(client_km2.consumed));
                            negotiated = negotiate_km2(client_km2);

                            if (RAND_bytes(server_random1.data(), server_random1.size()) != 1 ||
                                RAND_bytes(server_random2.data(), server_random2.size()) != 1) {
                                fatal = true;
                                break;
                            }

                            std::string proto_name =
                                ipv6_carrier_ ? "TCPv6_SERVER" : "TCPv4_SERVER";
                            std::string c_name = openvpn::cipher_name(negotiated.cipher);
                            std::string keysize_str =
                                (negotiated.cipher == openvpn::DataCipherKind::Aes128Gcm)
                                    ? "128"
                                    : "256";
                            std::string srv_opts =
                                "V4,dev-type tun,link-mtu 1549,tun-mtu " +
                                std::to_string(mtu_) + ",proto " + proto_name +
                                ",cipher " + c_name + ",auth " + negotiated.client_auth +
                                ",keysize " + keysize_str + ",key-method 2,tls-server";

                            std::vector<uint8_t> srv_km2;
                            srv_km2.reserve(256);
                            srv_km2.insert(srv_km2.end(), {0, 0, 0, 0, 2});
                            srv_km2.insert(srv_km2.end(),
                                           server_random1.begin(), server_random1.end());
                            srv_km2.insert(srv_km2.end(),
                                           server_random2.begin(), server_random2.end());
                            write_km2_string(srv_km2, srv_opts);
                            srv_km2.insert(srv_km2.end(), {0, 0, 0, 0});  // empty user & pass
                            write_km2_string(
                                srv_km2,
                                "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n");

                            if (!ssl_write_and_flush(srv_km2.data(), srv_km2.size())) {
                                fatal = true;
                                break;
                            }
                            phase = Phase::WaitPushRequest;
                        }
                    }

                    if (phase == Phase::WaitPushRequest) {
                        for (;;) {
                            auto nul_it = std::find(ctrl_plain.begin(), ctrl_plain.end(), 0);
                            if (nul_it == ctrl_plain.end()) break;
                            std::string msg(ctrl_plain.begin(), nul_it);
                            ctrl_plain.erase(ctrl_plain.begin(), nul_it + 1);

                            if (msg == "PUSH_REQUEST") {
                                if (!user || user->revoked.load(std::memory_order_acquire)) {
                                    const char* auth_fail = "AUTH_FAILED";
                                    (void)ssl_write_and_flush(
                                        reinterpret_cast<const uint8_t*>(auth_fail),
                                        std::strlen(auth_fail) + 1);
                                    fatal = true;
                                    break;
                                }

                                // Allocate IPv4 tunnel address & supersede any older session for email.
                                std::shared_ptr<ActiveSessionHandle> superseded;
                                {
                                    std::lock_guard<std::mutex> lock(accounts_mutex_);
                                    if (user->revoked.load(std::memory_order_acquire)) {
                                        fatal = true;
                                        break;
                                    }
                                    auto ip_opt = allocate_client_ip_locked();
                                    if (!ip_opt.has_value()) {
                                        fatal = true;
                                        break;
                                    }
                                    leased_ip_out = *ip_opt;
                                    client_ip_addr =
                                        openvpn::stack::IpAddr::from_v4_host_u32(leased_ip_out);
                                    user_gen =
                                        user->generation.fetch_add(1, std::memory_order_acq_rel) + 1;

                                    auto old_it = active_session_by_email_.find(user->email);
                                    if (old_it != active_session_by_email_.end() &&
                                        old_it->second != session_id) {
                                        auto hit = sessions_.find(old_it->second);
                                        if (hit != sessions_.end()) superseded = hit->second;
                                    }
                                    active_session_by_email_[user->email] = session_id;
                                }
                                if (superseded) superseded->signal_stop();

                                // Derive 256-byte data channel key block (EKM or OpenVPN PRF).
                                std::array<uint8_t, 256> key_material{};
                                if (negotiated.use_ekm) {
                                    static const char* kEkmLabel = "EXPORTER-OpenVPN-datakeys";
                                    if (SSL_export_keying_material(
                                            ssl, key_material.data(), key_material.size(),
                                            kEkmLabel, std::strlen(kEkmLabel),
                                            nullptr, 0, 0) != 1) {
                                        fatal = true;
                                        break;
                                    }
                                } else {
                                    key_material = openvpn::derive_keys_openvpn_prf(
                                        client_km2.pre_master,
                                        client_km2.random1, server_random1,
                                        client_km2.random2, server_random2,
                                        client_sid, server_sid);
                                }

                                if (!data_cipher.init(negotiated.cipher, key_material,
                                                      /*is_server=*/true, key_id, 0)) {
                                    OPENSSL_cleanse(key_material.data(), key_material.size());
                                    fatal = true;
                                    break;
                                }
                                OPENSSL_cleanse(key_material.data(), key_material.size());

                                std::string push_reply =
                                    "PUSH_REPLY,route-gateway " + gateway_ip_addr.to_string() +
                                    ",topology subnet,ping 10,ping-restart 60,ifconfig " +
                                    client_ip_addr.to_string() + " " + netmask_ip_addr.to_string() +
                                    ",peer-id 0,cipher " +
                                    std::string(openvpn::cipher_name(negotiated.cipher));
                                if (negotiated.use_ekm) {
                                    push_reply += ",key-derivation tls-ekm";
                                }
                                push_reply += ",tun-mtu " + std::to_string(mtu_) +
                                              ",socket-flags TCP_NODELAY";

                                if (!ssl_write_and_flush(
                                        reinterpret_cast<const uint8_t*>(push_reply.c_str()),
                                        push_reply.size() + 1)) {
                                    fatal = true;
                                    break;
                                }
                                phase = Phase::DataActive;
                                break;
                            }
                        }
                        if (fatal) break;
                    }

                    if (phase == Phase::DataActive) {
                        auto nul_it = std::find(ctrl_plain.begin(), ctrl_plain.end(), 0);
                        if (nul_it != ctrl_plain.end()) {
                            std::string msg(ctrl_plain.begin(), nul_it);
                            ctrl_plain.erase(ctrl_plain.begin(), nul_it + 1);
                            if (msg == "EXIT" || msg.rfind(" OCC_EXIT", 0) == 0) {
                                fatal = true;
                                break;
                            }
                        }
                    }
                }
                if (tcp_rx_offset == tcp_rx_buf.size()) {
                    tcp_rx_buf.clear();
                    tcp_rx_offset = 0;
                }
                if (fatal) break;
            }

            now = std::chrono::steady_clock::now();
            if (now - last_tick >= std::chrono::milliseconds(25)) {
                last_tick = now;
                stack.tick();
            }
        }

        stack.close_all();
    }
};

OpenVpnInbound::OpenVpnInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

OpenVpnInbound::~OpenVpnInbound() = default;

bool OpenVpnInbound::listen(const std::string& address, uint16_t port,
                            const OpenVpnServerConfig& config) {
    return impl_->listen(address, port, config);
}

bool OpenVpnInbound::add_user(const OpenVpnAccount& account) {
    return impl_->add_user(account);
}

bool OpenVpnInbound::remove_user(const std::string& email) {
    return impl_->remove_user(email);
}

uint16_t OpenVpnInbound::bound_port() const {
    return impl_->bound_port_;
}

}  // namespace kerlico
