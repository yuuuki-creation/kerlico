#include "openvpn.hpp"
#include "ip_stack.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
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
constexpr int kLameDuckTimeoutSec = 60;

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

struct SubnetV6 {
    openvpn::stack::IpCidr cidr{};
    openvpn::stack::IpAddr gateway{};

    static std::optional<SubnetV6> parse(const std::string& text) {
        auto parsed = openvpn::stack::IpCidr::parse(text);
        if (!parsed.has_value() || !parsed->network.is_v6() || parsed->prefix > 120) {
            return std::nullopt;
        }
        SubnetV6 out;
        out.cidr = *parsed;
        out.gateway = out.cidr.network;
        out.gateway.bytes[15] = static_cast<uint8_t>(out.gateway.bytes[15] | 1u);
        return out;
    }

    openvpn::stack::IpAddr client_for_host_offset(uint32_t host_offset) const {
        openvpn::stack::IpAddr addr = cidr.network;
        uint32_t carry = host_offset;
        for (int i = 15; i >= 0 && carry > 0; --i) {
            uint32_t sum = uint32_t(addr.bytes[static_cast<size_t>(i)]) + (carry & 0xFFu);
            addr.bytes[static_cast<size_t>(i)] = static_cast<uint8_t>(sum & 0xFFu);
            carry = (carry >> 8) + (sum >> 8);
        }
        return addr;
    }
};

struct NegotiatedParams {
    openvpn::DataCipherKind cipher{openvpn::DataCipherKind::Aes256Gcm};
    bool use_ekm{false};
    std::string client_auth{"SHA1"};
};

NegotiatedParams negotiate_km2(const openvpn::ClientKm2Parsed& km2) {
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

struct ControlChannel {
    enum class Stage {
        TlsHandshake,
        WaitClientKm2,
        WaitPushRequest,
        Established,
    };

    uint8_t key_id{0};
    bool is_reneg{false};
    SSL* ssl{nullptr};
    BIO* rbio{nullptr};
    BIO* wbio{nullptr};
    uint32_t rx_ctrl_id{0};
    std::map<uint32_t, std::vector<uint8_t>> reordered_ctrl;
    std::vector<uint8_t> ctrl_plain;
    openvpn::ReliableControlSender tx_queue;
    Stage stage{Stage::TlsHandshake};
    openvpn::ClientKm2Parsed client_km2{};
    NegotiatedParams negotiated{};
    std::array<uint8_t, 32> server_random1{};
    std::array<uint8_t, 32> server_random2{};
    std::chrono::steady_clock::time_point started_at{std::chrono::steady_clock::now()};

    ControlChannel(uint8_t kid, bool reneg)
        : key_id(kid & openvpn::kKeyIdMask), is_reneg(reneg), tx_queue(kid) {}

    ~ControlChannel() {
        if (ssl) {
            SSL_free(ssl);
            ssl = nullptr;
        }
        ERR_clear_error();
    }

    ControlChannel(const ControlChannel&) = delete;
    ControlChannel& operator=(const ControlChannel&) = delete;

    bool init_ssl(SSL_CTX* ctx) {
        ssl = SSL_new(ctx);
        if (!ssl) return false;
        rbio = BIO_new(BIO_s_mem());
        wbio = BIO_new(BIO_s_mem());
        if (!rbio || !wbio) {
            if (rbio) BIO_free(rbio);
            if (wbio) BIO_free(wbio);
            SSL_free(ssl);
            ssl = nullptr;
            rbio = nullptr;
            wbio = nullptr;
            return false;
        }
        SSL_set_bio(ssl, rbio, wbio);
        SSL_set_accept_state(ssl);
        return true;
    }
};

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

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;

    SSL_CTX* ssl_ctx_{nullptr};
    SubnetV4 subnet_{};
    std::optional<SubnetV6> subnet_v6_;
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

    std::atomic<size_t> active_session_count_{0};
    openvpn::stack::WorkerReaper session_reaper_;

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
        session_reaper_.begin_shutdown();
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
        session_reaper_.join_all();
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

        if (!config.subnet_v6.empty()) {
            auto parsed_v6 = SubnetV6::parse(config.subnet_v6);
            if (!parsed_v6.has_value()) return false;
            subnet_v6_ = *parsed_v6;
        } else {
            subnet_v6_.reset();
        }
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

            if (active_session_count_.load(std::memory_order_acquire) >= 64) {
                ::close(cfd);
                continue;
            }
            active_session_count_.fetch_add(1, std::memory_order_acq_rel);
            bool spawned = session_reaper_.spawn([this, cfd]() {
                handle_client_connection(cfd);
                active_session_count_.fetch_sub(1, std::memory_order_acq_rel);
            });
            if (!spawned) {
                active_session_count_.fetch_sub(1, std::memory_order_acq_rel);
                ::close(cfd);
            }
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
        std::array<uint8_t, openvpn::kSessionIdSize> server_sid{};
        if (RAND_bytes(server_sid.data(), server_sid.size()) != 1) return;

        bool has_client_sid = false;
        std::array<uint8_t, openvpn::kSessionIdSize> client_sid{};

        auto active_ctrl = std::make_unique<ControlChannel>(0, /*is_reneg=*/false);
        if (!active_ctrl->init_ssl(ssl_ctx_)) return;
        std::unique_ptr<ControlChannel> reneg_ctrl;

        bool data_active = false;
        uint8_t current_data_key_id = 0;
        openvpn::DataCipherKind session_cipher_kind = openvpn::DataCipherKind::Aes256Gcm;

        std::shared_ptr<RegisteredUser> user;
        uint64_t user_gen = 0;
        openvpn::stack::IpAddr client_ip_addr{};
        openvpn::stack::IpAddr client_ipv6_addr{};
        openvpn::stack::IpAddr gateway_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.gateway);
        openvpn::stack::IpAddr netmask_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.netmask);

        std::mutex carrier_tx_mutex;
        bool carrier_tx_failed = false;
        std::shared_ptr<openvpn::DataChannelCipher> primary_cipher;
        std::shared_ptr<openvpn::DataChannelCipher> lame_duck_cipher;
        std::chrono::steady_clock::time_point lame_duck_expires_at{};
        std::shared_ptr<openvpn::DataChannelCipher> pending_reneg_cipher;
        uint32_t pending_reneg_km2_mid = 0;
        bool has_pending_reneg_km2_mid = false;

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

        auto send_ack_packet = [&](uint8_t kid, const std::vector<uint32_t>& acks) -> bool {
            openvpn::WireControlPacket pkt;
            pkt.opcode = openvpn::AckV1;
            pkt.key_id = kid & openvpn::kKeyIdMask;
            pkt.local_sid = server_sid;
            pkt.acks = acks;
            if (!acks.empty()) pkt.ack_remote_sid = client_sid;
            auto body = pkt.marshal();
            return send_raw_frame(body.data(), body.size());
        };

        auto flush_ctrl_tx = [&](ControlChannel& ch,
                                 std::chrono::steady_clock::time_point now) -> bool {
            std::vector<std::vector<uint8_t>> frames;
            ch.tx_queue.collect_to_send(now, server_sid, client_sid, frames);
            for (const auto& f : frames) {
                if (!send_raw_frame(f.data(), f.size())) return false;
            }
            return true;
        };

        auto retransmit_ctrl_tx = [&](ControlChannel& ch,
                                      std::chrono::steady_clock::time_point now) -> bool {
            std::vector<std::vector<uint8_t>> frames;
            ch.tx_queue.collect_retransmits(now, server_sid, client_sid, frames);
            for (const auto& f : frames) {
                if (!send_raw_frame(f.data(), f.size())) return false;
            }
            return true;
        };

        auto flush_wbio = [&](ControlChannel& ch,
                              std::chrono::steady_clock::time_point now,
                              uint32_t* last_mid_out = nullptr) -> bool {
            uint8_t tmp[kControlFragmentSize];
            for (;;) {
                int n = BIO_read(ch.wbio, tmp, sizeof(tmp));
                if (n <= 0) break;
                uint32_t mid = ch.tx_queue.enqueue(openvpn::ControlV1, {}, tmp,
                                                   static_cast<size_t>(n));
                if (last_mid_out != nullptr) *last_mid_out = mid;
            }
            return flush_ctrl_tx(ch, now);
        };

        auto ssl_write_and_flush = [&](ControlChannel& ch,
                                       const uint8_t* plain, size_t len,
                                       std::chrono::steady_clock::time_point now,
                                       uint32_t* last_mid_out = nullptr) -> bool {
            size_t off = 0;
            while (off < len) {
                int w = SSL_write(ch.ssl, plain + off, static_cast<int>(len - off));
                if (w <= 0) return false;
                off += static_cast<size_t>(w);
            }
            return flush_wbio(ch, now, last_mid_out);
        };

        auto promote_data_cipher = [&](std::shared_ptr<openvpn::DataChannelCipher> next_cipher,
                                       std::chrono::steady_clock::time_point now) {
            std::lock_guard<std::mutex> lock(carrier_tx_mutex);
            if (primary_cipher) {
                lame_duck_cipher = std::move(primary_cipher);
                lame_duck_expires_at = now + std::chrono::seconds(kLameDuckTimeoutSec);
            }
            primary_cipher = std::move(next_cipher);
            current_data_key_id = primary_cipher->key_id();
            pending_reneg_cipher.reset();
            has_pending_reneg_km2_mid = false;
        };

        auto maybe_promote_pending_cipher = [&](std::chrono::steady_clock::time_point now) {
            if (pending_reneg_cipher && has_pending_reneg_km2_mid && active_ctrl &&
                active_ctrl->tx_queue.is_sent(pending_reneg_km2_mid)) {
                promote_data_cipher(std::move(pending_reneg_cipher), now);
            }
        };

        auto derive_and_build_cipher = [&](ControlChannel& ch,
                                           openvpn::DataCipherKind kind)
            -> std::shared_ptr<openvpn::DataChannelCipher> {
            std::array<uint8_t, 256> key_material{};
            if (ch.negotiated.use_ekm) {
                static const char* kEkmLabel = "EXPORTER-OpenVPN-datakeys";
                if (SSL_export_keying_material(ch.ssl, key_material.data(), key_material.size(),
                                               kEkmLabel, std::strlen(kEkmLabel),
                                               nullptr, 0, 0) != 1) {
                    return nullptr;
                }
            } else {
                key_material = openvpn::derive_keys_openvpn_prf(
                    ch.client_km2.pre_master,
                    ch.client_km2.random1, ch.server_random1,
                    ch.client_km2.random2, ch.server_random2,
                    client_sid, server_sid);
            }
            auto cipher = std::make_shared<openvpn::DataChannelCipher>();
            bool ok = cipher->init(kind, key_material, /*is_server=*/true, ch.key_id, 0);
            OPENSSL_cleanse(key_material.data(), key_material.size());
            if (!ok) return nullptr;
            return cipher;
        };

        // Joinable flow worker reaper for this session (never `.detach()`).
        openvpn::stack::WorkerReaper flow_reaper;

        // Per-session user-space IPv4/IPv6 TCP/UDP/ICMP stack (persists across key_id rotation!).
        openvpn::stack::UserSpaceStack stack(
            mtu_,
            [&](uint64_t /*peer_id*/, std::vector<uint8_t> ip_pkt) {
                if (handle->stop.load(std::memory_order_acquire) ||
                    (user && user->revoked.load(std::memory_order_acquire))) {
                    return;
                }
                std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                if (carrier_tx_failed || !primary_cipher) return;
                if (!primary_cipher->seal_tcp_frame(ip_pkt.data(), ip_pkt.size(), tx_wire_buf_)) {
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

                Outbound* ob = &outbound_;
                Stats* st = &stats_;
                std::string node_tag = tag_;
                std::string u_email = user->email;
                auto u_ref = user;
                uint64_t gen = user_gen;
                auto h_ref = handle;

                bool spawned = flow_reaper.spawn(
                    [ob, st, node_tag = std::move(node_tag),
                     u_email = std::move(u_email), u_ref = std::move(u_ref),
                     gen, h_ref = std::move(h_ref),
                     dest = std::move(dest), stream]() mutable {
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
                    });
                if (!spawned) {
                    stream->abort();
                }
            });

        // Drives TLS handshake, km2 exchange, and PUSH_REQUEST/reneg key install on `ch`.
        // Sets `reneg_completed = true` when a soft-reset renegotiation finishes.
        auto drive_control_channel = [&](ControlChannel& ch,
                                         std::chrono::steady_clock::time_point now,
                                         bool& reneg_completed) -> bool {
            if (ch.stage == ControlChannel::Stage::TlsHandshake) {
                int hs_rc = SSL_do_handshake(ch.ssl);
                if (!flush_wbio(ch, now)) return false;
                if (hs_rc == 1) {
                    if (SSL_get_verify_result(ch.ssl) != X509_V_OK) return false;
                    X509* peer_cert = SSL_get_peer_certificate(ch.ssl);
                    if (!peer_cert) return false;
                    std::string cn = x509_common_name(peer_cert);
                    std::string fp = x509_sha256_hex(peer_cert);
                    X509_free(peer_cert);

                    auto found = find_authorized_user(cn, fp);
                    if (!found) return false;
                    if (!ch.is_reneg) {
                        user = found;
                        user_gen = user->generation.load(std::memory_order_acquire);
                        email_out = user->email;
                    } else {
                        if (!user || found->email != user->email ||
                            user->revoked.load(std::memory_order_acquire)) {
                            return false;
                        }
                    }
                    ch.stage = ControlChannel::Stage::WaitClientKm2;
                } else {
                    int err = SSL_get_error(ch.ssl, hs_rc);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        return false;
                    }
                }
            }

            if (ch.stage != ControlChannel::Stage::TlsHandshake) {
                uint8_t pbuf[4096];
                for (;;) {
                    int rn = SSL_read(ch.ssl, pbuf, sizeof(pbuf));
                    if (rn > 0) {
                        if (ch.ctrl_plain.size() + static_cast<size_t>(rn) >
                            kMaxControlPlaintext) {
                            return false;
                        }
                        ch.ctrl_plain.insert(ch.ctrl_plain.end(), pbuf, pbuf + rn);
                    } else {
                        int err = SSL_get_error(ch.ssl, rn);
                        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                            return false;
                        }
                        break;
                    }
                }
                if (!flush_wbio(ch, now)) return false;
            }

            if (ch.stage == ControlChannel::Stage::WaitClientKm2 && !ch.ctrl_plain.empty()) {
                int km_rc = openvpn::try_parse_client_km2(ch.ctrl_plain, ch.client_km2);
                if (km_rc < 0) return false;
                if (km_rc == 1) {
                    ch.ctrl_plain.erase(
                        ch.ctrl_plain.begin(),
                        ch.ctrl_plain.begin() + static_cast<ptrdiff_t>(ch.client_km2.consumed));
                    ch.negotiated = negotiate_km2(ch.client_km2);

                    if (RAND_bytes(ch.server_random1.data(), ch.server_random1.size()) != 1 ||
                        RAND_bytes(ch.server_random2.data(), ch.server_random2.size()) != 1) {
                        return false;
                    }

                    openvpn::DataCipherKind active_cipher =
                        ch.is_reneg ? session_cipher_kind : ch.negotiated.cipher;
                    std::string proto_name = ipv6_carrier_ ? "TCPv6_SERVER" : "TCPv4_SERVER";
                    std::string c_name = openvpn::cipher_name(active_cipher);
                    std::string keysize_str =
                        (active_cipher == openvpn::DataCipherKind::Aes128Gcm) ? "128" : "256";
                    std::string srv_opts =
                        "V4,dev-type tun,link-mtu 1549,tun-mtu " +
                        std::to_string(mtu_) + ",proto " + proto_name +
                        ",cipher " + c_name + ",auth " + ch.negotiated.client_auth +
                        ",keysize " + keysize_str + ",key-method 2,tls-server";

                    std::vector<uint8_t> srv_km2;
                    srv_km2.reserve(256);
                    srv_km2.insert(srv_km2.end(), {0, 0, 0, 0, 2});
                    srv_km2.insert(srv_km2.end(),
                                   ch.server_random1.begin(), ch.server_random1.end());
                    srv_km2.insert(srv_km2.end(),
                                   ch.server_random2.begin(), ch.server_random2.end());
                    write_km2_string(srv_km2, srv_opts);
                    srv_km2.insert(srv_km2.end(), {0, 0, 0, 0});  // empty user & pass
                    write_km2_string(
                        srv_km2,
                        "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n");

                    uint32_t last_km2_mid = 0;
                    if (!ssl_write_and_flush(ch, srv_km2.data(), srv_km2.size(),
                                             now, &last_km2_mid)) {
                        return false;
                    }

                    if (!ch.is_reneg) {
                        ch.stage = ControlChannel::Stage::WaitPushRequest;
                    } else {
                        // Soft-reset renegotiation: derive & install new key_id data keys
                        // without requiring PUSH_REQUEST or interrupting inner flows!
                        auto next_cipher = derive_and_build_cipher(ch, session_cipher_kind);
                        if (!next_cipher) return false;
                        if (ch.tx_queue.is_sent(last_km2_mid)) {
                            promote_data_cipher(std::move(next_cipher), now);
                        } else {
                            pending_reneg_cipher = std::move(next_cipher);
                            pending_reneg_km2_mid = last_km2_mid;
                            has_pending_reneg_km2_mid = true;
                        }
                        ch.stage = ControlChannel::Stage::Established;
                        reneg_completed = true;
                        return true;
                    }
                }
            }

            if (ch.stage == ControlChannel::Stage::WaitPushRequest) {
                for (;;) {
                    auto nul_it = std::find(ch.ctrl_plain.begin(), ch.ctrl_plain.end(), 0);
                    if (nul_it == ch.ctrl_plain.end()) break;
                    std::string msg(ch.ctrl_plain.begin(), nul_it);
                    ch.ctrl_plain.erase(ch.ctrl_plain.begin(), nul_it + 1);

                    if (msg == "PUSH_REQUEST") {
                        if (!user || user->revoked.load(std::memory_order_acquire)) {
                            const char* auth_fail = "AUTH_FAILED";
                            (void)ssl_write_and_flush(
                                ch, reinterpret_cast<const uint8_t*>(auth_fail),
                                std::strlen(auth_fail) + 1, now);
                            return false;
                        }

                        // Allocate IPv4 (and optional IPv6) tunnel address & supersede older session.
                        std::shared_ptr<ActiveSessionHandle> superseded;
                        {
                            std::lock_guard<std::mutex> lock(accounts_mutex_);
                            if (user->revoked.load(std::memory_order_acquire)) {
                                return false;
                            }
                            auto ip_opt = allocate_client_ip_locked();
                            if (!ip_opt.has_value()) {
                                return false;
                            }
                            leased_ip_out = *ip_opt;
                            client_ip_addr =
                                openvpn::stack::IpAddr::from_v4_host_u32(leased_ip_out);
                            if (subnet_v6_.has_value()) {
                                uint32_t offset = leased_ip_out - subnet_.network;
                                client_ipv6_addr = subnet_v6_->client_for_host_offset(offset);
                            }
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

                        session_cipher_kind = ch.negotiated.cipher;
                        auto init_cipher = derive_and_build_cipher(ch, session_cipher_kind);
                        if (!init_cipher) return false;
                        promote_data_cipher(std::move(init_cipher), now);

                        std::string push_reply =
                            "PUSH_REPLY,route-gateway " + gateway_ip_addr.to_string() +
                            ",topology subnet,ping 10,ping-restart 60,ifconfig " +
                            client_ip_addr.to_string() + " " + netmask_ip_addr.to_string();
                        if (subnet_v6_.has_value() && client_ipv6_addr.valid()) {
                            push_reply += ",ifconfig-ipv6 " + client_ipv6_addr.to_string() + "/" +
                                          std::to_string(subnet_v6_->cidr.prefix) + " " +
                                          subnet_v6_->gateway.to_string();
                        }
                        push_reply += ",peer-id 0,cipher " +
                                      std::string(openvpn::cipher_name(session_cipher_kind));
                        if (ch.negotiated.use_ekm) {
                            push_reply += ",key-derivation tls-ekm";
                        }
                        push_reply += ",tun-mtu " + std::to_string(mtu_) +
                                      ",socket-flags TCP_NODELAY";

                        if (!ssl_write_and_flush(
                                ch, reinterpret_cast<const uint8_t*>(push_reply.c_str()),
                                push_reply.size() + 1, now)) {
                            return false;
                        }
                        ch.stage = ControlChannel::Stage::Established;
                        data_active = true;
                        break;
                    }
                }
            }

            if (ch.stage == ControlChannel::Stage::Established) {
                auto nul_it = std::find(ch.ctrl_plain.begin(), ch.ctrl_plain.end(), 0);
                if (nul_it != ch.ctrl_plain.end()) {
                    std::string msg(ch.ctrl_plain.begin(), nul_it);
                    ch.ctrl_plain.erase(ch.ctrl_plain.begin(), nul_it + 1);
                    if (msg == "EXIT" || msg.rfind(" OCC_EXIT", 0) == 0) {
                        return false;
                    }
                }
            }
            return true;
        };

        std::vector<uint8_t> tcp_rx_buf;
        tcp_rx_buf.reserve(32 * 1024);
        size_t tcp_rx_offset = 0;
        auto last_tick = std::chrono::steady_clock::now();
        auto last_reap = last_tick;

        while (!stopping_.load(std::memory_order_relaxed) &&
               !handle->stop.load(std::memory_order_acquire)) {
            if (user && (user->revoked.load(std::memory_order_acquire) ||
                         user->generation.load(std::memory_order_acquire) != user_gen)) {
                break;
            }

            auto now = std::chrono::steady_clock::now();
            if (!data_active && now > handshake_deadline) {
                break;
            }
            if (now - last_rx_time > std::chrono::seconds(kIdleTimeoutSec)) {
                break;
            }
            if (lame_duck_cipher && now >= lame_duck_expires_at) {
                lame_duck_cipher->reset();
                lame_duck_cipher.reset();
            }
            if (reneg_ctrl &&
                (now - reneg_ctrl->started_at) > std::chrono::seconds(kHandshakeTimeoutSec)) {
                reneg_ctrl.reset();
            }
            if (data_active) {
                std::chrono::steady_clock::time_point tx_snap;
                {
                    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                    tx_snap = last_tx_time;
                }
                if (now - tx_snap >= std::chrono::seconds(kKeepaliveIntervalSec)) {
                    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
                    if (!carrier_tx_failed && primary_cipher &&
                        primary_cipher->seal_tcp_frame(openvpn::kOpenVpnPingBytes.data(),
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
                // Compact buffer before checking unread limit so valid max-size records
                // near the buffer boundary never trigger a false disconnect.
                if (tcp_rx_offset == tcp_rx_buf.size()) {
                    tcp_rx_buf.clear();
                    tcp_rx_offset = 0;
                } else if (tcp_rx_offset > 0 &&
                           (tcp_rx_offset >= 8192 ||
                            tcp_rx_buf.size() + 16384 > 2 * openvpn::kMaxTcpFrameSize)) {
                    const size_t rem = tcp_rx_buf.size() - tcp_rx_offset;
                    std::memmove(tcp_rx_buf.data(), tcp_rx_buf.data() + tcp_rx_offset, rem);
                    tcp_rx_buf.resize(rem);
                    tcp_rx_offset = 0;
                }
                const size_t unread_before = tcp_rx_buf.size() - tcp_rx_offset;
                if (unread_before > 2 + openvpn::kMaxTcpFrameSize) break;

                const size_t prev_end = tcp_rx_buf.size();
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

                    const uint8_t op = frame_ptr[0] >> openvpn::kOpcodeShift;
                    const uint8_t pkt_key_id = frame_ptr[0] & openvpn::kKeyIdMask;
                    now = std::chrono::steady_clock::now();

                    // Reject unsupported opcodes (`P_CONTROL_V2`, `--tls-crypt-v2`, `P_DATA_V1`)
                    // immediately instead of hanging until the 25s handshake timeout.
                    if (op == openvpn::ControlV2 ||
                        op == openvpn::ControlWkcV1 ||
                        op == openvpn::ControlWkcV2 ||
                        op == openvpn::ControlHardResetClientV3 ||
                        op == openvpn::DataV1 ||
                        op == 0 || op > openvpn::ControlWkcV2) {
                        fatal = true;
                        break;
                    }

                    if (op == openvpn::DataV2) {
                        if (!data_active) continue;
                        bool decrypted = false;
                        if (primary_cipher && primary_cipher->key_id() == pkt_key_id) {
                            decrypted = primary_cipher->open(frame_ptr, frame_len, rx_plain_buf_);
                        } else if (pending_reneg_cipher &&
                                   pending_reneg_cipher->key_id() == pkt_key_id) {
                            decrypted =
                                pending_reneg_cipher->open(frame_ptr, frame_len, rx_plain_buf_);
                            if (decrypted) {
                                promote_data_cipher(std::move(pending_reneg_cipher), now);
                            }
                        } else if (lame_duck_cipher && now < lame_duck_expires_at &&
                                   lame_duck_cipher->key_id() == pkt_key_id) {
                            decrypted = lame_duck_cipher->open(frame_ptr, frame_len, rx_plain_buf_);
                        }
                        if (!decrypted) continue;
                        last_rx_time = now;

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
                        // Enforce source-IP anti-spoofing for BOTH IPv4 and IPv6 (OpenVPN#1191).
                        if (src_ip.is_v4()) {
                            if (!client_ip_addr.valid() || src_ip != client_ip_addr) continue;
                        } else if (src_ip.is_v6()) {
                            if (!client_ipv6_addr.valid() || src_ip != client_ipv6_addr) continue;
                        } else {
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
                    last_rx_time = now;

                    if (!has_client_sid) {
                        if ((ctrl->opcode != openvpn::ControlHardResetClientV2 &&
                             ctrl->opcode != openvpn::ControlHardResetClientV1) ||
                            !ctrl->message_id.has_value() || *ctrl->message_id != 0 ||
                            !ctrl->payload.empty()) {
                            // Reject --tls-crypt or invalid initial control frame immediately.
                            fatal = true;
                            break;
                        }
                        has_client_sid = true;
                        client_sid = ctrl->local_sid;
                        active_ctrl->key_id = ctrl->key_id;
                        active_ctrl->tx_queue.reset(ctrl->key_id);
                        active_ctrl->rx_ctrl_id = 1;
                        active_ctrl->tx_queue.enqueue(openvpn::ControlHardResetServerV2, {0},
                                                      nullptr, 0);
                        if (!flush_ctrl_tx(*active_ctrl, now)) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    if (ctrl->local_sid != client_sid) continue;

                    // Process incoming ACKs against matching control channel to slide the 8-frame window.
                    if (!ctrl->acks.empty()) {
                        ControlChannel* ack_ch = nullptr;
                        if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                            ack_ch = reneg_ctrl.get();
                        } else if (active_ctrl && ctrl->key_id == active_ctrl->key_id) {
                            ack_ch = active_ctrl.get();
                        }
                        if (ack_ch) {
                            ack_ch->tx_queue.on_acks(ctrl->acks);
                            if (!flush_ctrl_tx(*ack_ch, now)) {
                                fatal = true;
                                break;
                            }
                            maybe_promote_pending_cipher(now);
                        }
                    }

                    if (ctrl->opcode == openvpn::AckV1) {
                        continue;
                    }
                    if (!ctrl->message_id.has_value()) continue;
                    const uint32_t mid = *ctrl->message_id;

                    // Duplicate initial HARD_RESET_CLIENT_V2/V1.
                    if ((ctrl->opcode == openvpn::ControlHardResetClientV2 ||
                         ctrl->opcode == openvpn::ControlHardResetClientV1) &&
                        mid == 0 && ctrl->key_id == active_ctrl->key_id) {
                        if (!send_ack_packet(ctrl->key_id, {0})) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    // P_CONTROL_SOFT_RESET_V1 (1-hour key_id rotation without dropping flows!).
                    if (ctrl->opcode == openvpn::ControlSoftResetV1) {
                        if (!data_active || mid != 0) continue;
                        if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                            if (!send_ack_packet(ctrl->key_id, {0})) {
                                fatal = true;
                                break;
                            }
                            continue;
                        }
                        // Valid rotated key_id: 1..7 (skipping 0 after initial handshake) and != active.
                        if (ctrl->key_id == 0 || ctrl->key_id == current_data_key_id) {
                            continue;
                        }
                        auto next_ch = std::make_unique<ControlChannel>(ctrl->key_id, /*reneg=*/true);
                        if (!next_ch->init_ssl(ssl_ctx_)) {
                            fatal = true;
                            break;
                        }
                        next_ch->rx_ctrl_id = 1;
                        next_ch->started_at = now;
                        next_ch->tx_queue.enqueue(openvpn::ControlSoftResetV1, {0}, nullptr, 0);
                        if (!flush_ctrl_tx(*next_ch, now)) {
                            fatal = true;
                            break;
                        }
                        reneg_ctrl = std::move(next_ch);
                        continue;
                    }

                    if (ctrl->opcode != openvpn::ControlV1) continue;

                    // Route P_CONTROL_V1 to either active_ctrl or reneg_ctrl by key_id.
                    ControlChannel* target_ch = nullptr;
                    if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                        target_ch = reneg_ctrl.get();
                    } else if (active_ctrl && ctrl->key_id == active_ctrl->key_id) {
                        target_ch = active_ctrl.get();
                    } else {
                        continue;
                    }

                    if (mid >= target_ch->rx_ctrl_id + kControlWindowSize ||
                        ctrl->payload.size() > 4096) {
                        continue;
                    }

                    // Acknowledge received reliable control packet.
                    if (!send_ack_packet(target_ch->key_id, {mid})) {
                        fatal = true;
                        break;
                    }

                    if (mid >= target_ch->rx_ctrl_id) {
                        target_ch->reordered_ctrl.emplace(mid, std::move(ctrl->payload));
                    }
                    for (;;) {
                        auto it = target_ch->reordered_ctrl.find(target_ch->rx_ctrl_id);
                        if (it == target_ch->reordered_ctrl.end()) break;
                        const auto& seg_bytes = it->second;
                        if (!seg_bytes.empty()) {
                            BIO_write(target_ch->rbio, seg_bytes.data(),
                                      static_cast<int>(seg_bytes.size()));
                        }
                        target_ch->reordered_ctrl.erase(it);
                        ++target_ch->rx_ctrl_id;
                    }

                    bool reneg_completed = false;
                    if (!drive_control_channel(*target_ch, now, reneg_completed)) {
                        fatal = true;
                        break;
                    }
                    if (reneg_completed && reneg_ctrl) {
                        active_ctrl = std::move(reneg_ctrl);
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
                if (active_ctrl && !retransmit_ctrl_tx(*active_ctrl, now)) break;
                if (reneg_ctrl && !retransmit_ctrl_tx(*reneg_ctrl, now)) break;
            }
            if (now - last_reap >= std::chrono::seconds(1)) {
                last_reap = now;
                flow_reaper.reap_finished();
            }
        }

        flow_reaper.begin_shutdown();
        stack.close_all();
        flow_reaper.join_all();
        if (primary_cipher) primary_cipher->reset();
        if (lame_duck_cipher) lame_duck_cipher->reset();
        if (pending_reneg_cipher) pending_reneg_cipher->reset();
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
