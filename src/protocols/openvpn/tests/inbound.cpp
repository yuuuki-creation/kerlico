// End-to-end OpenVPN 2.x TCP inbound (`OpenVpnInbound`) tests:
//   1. Full OpenVPN 2.x TCP client (BoringSSL mutual TLS over P_CONTROL_V1,
//      P_CONTROL_HARD_RESET_CLIENT_V2/SERVER_V2, key_method 2 with RFC 5705
//      `EXPORTER-OpenVPN-datakeys` tls-ekm, PUSH_REQUEST/PUSH_REPLY, P_DATA_V2
//      AES-256-GCM) relaying inner TCP streams, inner UDP datagrams, and ICMPv4
//      Echo pings through `Outbound`.
//   2. Classic OpenVPN `key_method 2` `openvpn_PRF` (TLS 1.0 P_MD5^P_SHA1) +
//      CHACHA20-POLY1305 cipher negotiation + SHA-256 cert fingerprint auth.
//   3. Unauthorized X.509 Common Name rejection (valid CA, unregistered CN).
//   4. Untrusted CA client certificate rejection (mutual TLS failure).
//   5. Dynamic `remove_user` revocation.

#include "../openvpn.hpp"
#include "../ip_stack.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#undef NDEBUG
#include <cassert>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

struct CertBundle {
    std::string cert_pem;
    std::string key_pem;
    std::string sha256_hex;
    X509* x509{nullptr};
    EVP_PKEY* pkey{nullptr};

    ~CertBundle() {
        if (x509) X509_free(x509);
        if (pkey) EVP_PKEY_free(pkey);
    }
};

std::string bio_to_string(BIO* bio) {
    const uint8_t* data = nullptr;
    size_t len = 0;
    if (BIO_mem_contents(bio, &data, &len) != 1 || !data) return {};
    return std::string(reinterpret_cast<const char*>(data), len);
}

bool add_x509_ext(X509* issuer, X509* subj, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, nullptr, nullptr, 0);
    X509_EXTENSION* ex = X509V3_EXT_nconf_nid(nullptr, &ctx, nid, value);
    if (!ex) return false;
    bool ok = (X509_add_ext(subj, ex, -1) == 1);
    X509_EXTENSION_free(ex);
    return ok;
}

std::unique_ptr<CertBundle> make_cert(const std::string& cn,
                                      CertBundle* ca_issuer,
                                      bool is_ca,
                                      uint64_t serial_num) {
    auto out = std::make_unique<CertBundle>();

    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    assert(ec != nullptr);
    assert(EC_KEY_generate_key(ec) == 1);
    out->pkey = EVP_PKEY_new();
    assert(out->pkey != nullptr);
    assert(EVP_PKEY_assign_EC_KEY(out->pkey, ec) == 1);

    out->x509 = X509_new();
    assert(out->x509 != nullptr);
    assert(X509_set_version(out->x509, 2) == 1);  // X.509 v3
    assert(ASN1_INTEGER_set_uint64(X509_get_serialNumber(out->x509), serial_num) == 1);
    X509_gmtime_adj(X509_get_notBefore(out->x509), -3600);
    X509_gmtime_adj(X509_get_notAfter(out->x509), 86400 * 365);
    assert(X509_set_pubkey(out->x509, out->pkey) == 1);

    X509_NAME* name = X509_get_subject_name(out->x509);
    assert(X509_NAME_add_entry_by_txt(
               name, "CN", MBSTRING_ASC,
               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0) == 1);

    X509* issuer_cert = ca_issuer ? ca_issuer->x509 : out->x509;
    EVP_PKEY* issuer_key = ca_issuer ? ca_issuer->pkey : out->pkey;
    assert(X509_set_issuer_name(out->x509, X509_get_subject_name(issuer_cert)) == 1);

    if (is_ca) {
        assert(add_x509_ext(issuer_cert, out->x509, NID_basic_constraints, "critical,CA:TRUE"));
        assert(add_x509_ext(issuer_cert, out->x509, NID_key_usage,
                            "critical,keyCertSign,cRLSign,digitalSignature"));
    } else {
        assert(add_x509_ext(issuer_cert, out->x509, NID_basic_constraints, "critical,CA:FALSE"));
        assert(add_x509_ext(issuer_cert, out->x509, NID_key_usage,
                            "critical,digitalSignature,keyEncipherment"));
    }

    assert(X509_sign(out->x509, issuer_key, EVP_sha256()) > 0);

    BIO* cbio = BIO_new(BIO_s_mem());
    assert(PEM_write_bio_X509(cbio, out->x509) == 1);
    out->cert_pem = bio_to_string(cbio);
    BIO_free(cbio);

    BIO* kbio = BIO_new(BIO_s_mem());
    assert(PEM_write_bio_PrivateKey(kbio, out->pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    out->key_pem = bio_to_string(kbio);
    BIO_free(kbio);

    uint8_t* der = nullptr;
    int der_len = i2d_X509(out->x509, &der);
    assert(der_len > 0 && der != nullptr);
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256(der, static_cast<size_t>(der_len), digest);
    OPENSSL_free(der);
    static const char* kHex = "0123456789abcdef";
    for (uint8_t b : digest) {
        out->sha256_hex.push_back(kHex[(b >> 4) & 0x0F]);
        out->sha256_hex.push_back(kHex[b & 0x0F]);
    }
    return out;
}

class LocalTcpEchoServer {
public:
    LocalTcpEchoServer() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(listen_fd_ >= 0);
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = 0;
        assert(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        socklen_t len = sizeof(sin);
        assert(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
        port_ = ntohs(sin.sin_port);
        assert(::listen(listen_fd_, 32) == 0);
        accept_thread_ = std::thread([this]() {
            while (!stopping_.load()) {
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &plen);
                if (cfd < 0) break;
                workers_.emplace_back([cfd]() {
                    uint8_t buf[16384];
                    for (;;) {
                        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                        if (n <= 0) break;
                        size_t sent = 0;
                        while (sent < static_cast<size_t>(n)) {
                            ssize_t w = ::send(cfd, buf + sent, static_cast<size_t>(n) - sent, 0);
                            if (w <= 0) break;
                            sent += static_cast<size_t>(w);
                        }
                    }
                    ::shutdown(cfd, SHUT_WR);
                    ::close(cfd);
                });
            }
        });
    }

    ~LocalTcpEchoServer() {
        stopping_.store(true);
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }

    uint16_t port() const { return port_; }

private:
    int listen_fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::vector<std::thread> workers_;
};

class LocalUdpEchoServer {
public:
    LocalUdpEchoServer() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd_ >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = 0;
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        socklen_t len = sizeof(sin);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
        port_ = ntohs(sin.sin_port);
        thread_ = std::thread([this]() {
            uint8_t buf[4096];
            while (!stopping_.load()) {
                sockaddr_in from{};
                socklen_t flen = sizeof(from);
                ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&from), &flen);
                if (n <= 0) {
                    if (stopping_.load()) break;
                    continue;
                }
                std::string prefix = "ovpn-udp:";
                std::vector<uint8_t> out(prefix.begin(), prefix.end());
                out.insert(out.end(), buf, buf + n);
                (void)::sendto(fd_, out.data(), out.size(), 0,
                               reinterpret_cast<sockaddr*>(&from), flen);
            }
        });
    }

    ~LocalUdpEchoServer() {
        stopping_.store(true);
        if (fd_ >= 0) {
            sockaddr_in self_addr{};
            self_addr.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &self_addr.sin_addr);
            self_addr.sin_port = htons(port_);
            uint8_t b = 0;
            (void)::sendto(fd_, &b, 1, 0,
                           reinterpret_cast<sockaddr*>(&self_addr), sizeof(self_addr));
            ::close(fd_);
        }
        if (thread_.joinable()) thread_.join();
    }

    uint16_t port() const { return port_; }

private:
    int fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

void write_km2_str(std::vector<uint8_t>& out, const std::string& s) {
    uint16_t len = static_cast<uint16_t>(s.size() + 1);
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len & 0xFFu));
    out.insert(out.end(), s.begin(), s.end());
    out.push_back(0);
}

// Full BoringSSL OpenVPN 2.x TCP Client for interop testing.
class SimulatedOpenVpn2Client {
public:
    SimulatedOpenVpn2Client(std::string ca_pem, std::string cert_pem, std::string key_pem,
                            bool advertise_ekm = true,
                            std::string cipher_pref = "AES-256-GCM")
        : ca_pem_(std::move(ca_pem)),
          cert_pem_(std::move(cert_pem)),
          key_pem_(std::move(key_pem)),
          advertise_ekm_(advertise_ekm),
          cipher_pref_(std::move(cipher_pref)) {}

    ~SimulatedOpenVpn2Client() {
        stop();
    }

    bool connect_and_handshake(uint16_t server_port) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) return false;
        SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);

        BIO* ca_bio = BIO_new_mem_buf(ca_pem_.data(), static_cast<int>(ca_pem_.size()));
        X509* ca = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr);
        BIO_free(ca_bio);
        if (!ca) return false;
        X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_), ca);
        X509_free(ca);

        BIO* c_bio = BIO_new_mem_buf(cert_pem_.data(), static_cast<int>(cert_pem_.size()));
        X509* leaf = PEM_read_bio_X509(c_bio, nullptr, nullptr, nullptr);
        BIO_free(c_bio);
        if (!leaf || SSL_CTX_use_certificate(ctx_, leaf) != 1) {
            if (leaf) X509_free(leaf);
            return false;
        }
        X509_free(leaf);

        BIO* k_bio = BIO_new_mem_buf(key_pem_.data(), static_cast<int>(key_pem_.size()));
        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(k_bio, nullptr, nullptr, nullptr);
        BIO_free(k_bio);
        if (!pkey || SSL_CTX_use_PrivateKey(ctx_, pkey) != 1) {
            if (pkey) EVP_PKEY_free(pkey);
            return false;
        }
        EVP_PKEY_free(pkey);
        SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);

        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return false;
        int one = 1;
        ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        timeval tv{4, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = htons(server_port);
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) {
            return false;
        }

        ssl_ = SSL_new(ctx_);
        rbio_ = BIO_new(BIO_s_mem());
        wbio_ = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl_, rbio_, wbio_);
        SSL_set_connect_state(ssl_);

        assert(RAND_bytes(client_sid_.data(), client_sid_.size()) == 1);

        // 1. Send P_CONTROL_HARD_RESET_CLIENT_V2 (msg_id = 0)
        if (!send_ctrl(openvpn::ControlHardResetClientV2, {}, nullptr, 0)) return false;

        // Wait for P_CONTROL_HARD_RESET_SERVER_V2
        while (!has_server_sid_) {
            if (!pump_once()) return false;
        }

        // 2. Drive TLS handshake over P_CONTROL_V1
        for (;;) {
            int rc = SSL_do_handshake(ssl_);
            if (!flush_wbio()) return false;
            if (rc == 1) break;
            int err = SSL_get_error(ssl_, rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                return false;
            }
            if (!pump_once()) return false;
        }

        // 3. Send client `key_method 2` block
        std::array<uint8_t, 48> pre_master{};
        std::array<uint8_t, 32> cli_r1{}, cli_r2{};
        assert(RAND_bytes(pre_master.data(), pre_master.size()) == 1);
        assert(RAND_bytes(cli_r1.data(), cli_r1.size()) == 1);
        assert(RAND_bytes(cli_r2.data(), cli_r2.size()) == 1);

        std::vector<uint8_t> km2;
        km2.insert(km2.end(), {0, 0, 0, 0, 2});
        km2.insert(km2.end(), pre_master.begin(), pre_master.end());
        km2.insert(km2.end(), cli_r1.begin(), cli_r1.end());
        km2.insert(km2.end(), cli_r2.begin(), cli_r2.end());
        write_km2_str(
            km2,
            "V4,dev-type tun,link-mtu 1549,tun-mtu 1400,proto TCPv4_CLIENT,cipher " +
                cipher_pref_ + ",auth SHA1,keysize 256,key-method 2,tls-client");
        km2.insert(km2.end(), {0, 0, 0, 0});  // empty username & password
        std::string peer_info = std::string("IV_VER=2.6.12\nIV_PROTO=") +
                                (advertise_ekm_ ? "10" : "2") +
                                "\nIV_CIPHERS=" + cipher_pref_ + "\n";
        write_km2_str(km2, peer_info);

        if (!ssl_write_flush(km2.data(), km2.size())) return false;

        // 4. Read server `key_method 2` block (5 + 64 + options + user + pass + peer_info)
        std::array<uint8_t, 32> srv_r1{}, srv_r2{};
        while (!try_consume_server_km2(srv_r1, srv_r2)) {
            if (!pump_once()) return false;
            drain_ssl_plaintext();
        }

        // 5. Send `PUSH_REQUEST\0` and wait for `PUSH_REPLY,...\0`
        const char* push_req = "PUSH_REQUEST";
        if (!ssl_write_flush(reinterpret_cast<const uint8_t*>(push_req),
                             std::strlen(push_req) + 1)) {
            return false;
        }

        std::string push_reply;
        for (;;) {
            drain_ssl_plaintext();
            auto nul = std::find(ctrl_plain_.begin(), ctrl_plain_.end(), 0);
            if (nul != ctrl_plain_.end()) {
                std::string msg(ctrl_plain_.begin(), nul);
                ctrl_plain_.erase(ctrl_plain_.begin(), nul + 1);
                if (msg.rfind("AUTH_FAILED", 0) == 0) return false;
                if (msg.rfind("PUSH_REPLY,", 0) == 0) {
                    push_reply = msg;
                    break;
                }
            }
            if (!pump_once()) return false;
        }

        // Parse PUSH_REPLY
        bool got_ekm = false;
        uint32_t peer_id = 0;
        openvpn::DataCipherKind negotiated_cipher = openvpn::DataCipherKind::Aes256Gcm;
        size_t pos = 0;
        while (pos <= push_reply.size()) {
            size_t comma = push_reply.find(',', pos);
            std::string opt = (comma == std::string::npos)
                                  ? push_reply.substr(pos)
                                  : push_reply.substr(pos, comma - pos);
            if (opt.rfind("ifconfig ", 0) == 0) {
                std::string rest = opt.substr(9);
                auto sp = rest.find(' ');
                std::string ip_str = (sp == std::string::npos) ? rest : rest.substr(0, sp);
                auto parsed_ip = openvpn::stack::IpAddr::parse(ip_str);
                if (parsed_ip) assigned_ip_ = *parsed_ip;
            } else if (opt.rfind("ifconfig-ipv6 ", 0) == 0) {
                std::string rest = opt.substr(14);
                auto sp = rest.find(' ');
                std::string left = (sp == std::string::npos) ? rest : rest.substr(0, sp);
                auto slash = left.find('/');
                std::string ip6_str = (slash == std::string::npos) ? left : left.substr(0, slash);
                if (auto ip6 = openvpn::stack::IpAddr::parse(ip6_str); ip6 && ip6->is_v6()) {
                    assigned_ipv6_ = *ip6;
                }
                if (sp != std::string::npos) {
                    if (auto gw6 = openvpn::stack::IpAddr::parse(rest.substr(sp + 1));
                        gw6 && gw6->is_v6()) {
                        gateway_ipv6_ = *gw6;
                    }
                }
            } else if (opt.rfind("route-gateway ", 0) == 0) {
                auto gw = openvpn::stack::IpAddr::parse(opt.substr(14));
                if (gw) gateway_ip_ = *gw;
            } else if (opt.rfind("peer-id ", 0) == 0) {
                peer_id = static_cast<uint32_t>(std::stoul(opt.substr(8)));
            } else if (opt == "key-derivation tls-ekm") {
                got_ekm = true;
            } else if (opt == "cipher CHACHA20-POLY1305") {
                negotiated_cipher = openvpn::DataCipherKind::ChaCha20Poly1305;
            } else if (opt == "cipher AES-128-GCM") {
                negotiated_cipher = openvpn::DataCipherKind::Aes128Gcm;
            }
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
        if (!assigned_ip_.valid()) return false;
        used_ekm_ = got_ekm;
        negotiated_cipher_ = negotiated_cipher;
        peer_id_ = peer_id;

        std::array<uint8_t, 256> key_mat{};
        if (got_ekm) {
            static const char* kLabel = "EXPORTER-OpenVPN-datakeys";
            if (SSL_export_keying_material(ssl_, key_mat.data(), key_mat.size(),
                                           kLabel, std::strlen(kLabel),
                                           nullptr, 0, 0) != 1) {
                return false;
            }
        } else {
            key_mat = openvpn::derive_keys_openvpn_prf(
                pre_master, cli_r1, srv_r1, cli_r2, srv_r2, client_sid_, server_sid_);
        }

        auto init_cipher = std::make_shared<openvpn::DataChannelCipher>();
        if (!init_cipher->init(negotiated_cipher, key_mat, /*is_server=*/false, 0, peer_id)) {
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            data_cipher_ = std::move(init_cipher);
        }

        // Start background `P_DATA_V2` pump + client user-space IP stack!
        assert(::pipe(wake_pipe_) == 0);
        ::fcntl(wake_pipe_[0], F_SETFL, O_NONBLOCK);
        ::fcntl(wake_pipe_[1], F_SETFL, O_NONBLOCK);

        stack_ = std::make_unique<openvpn::stack::UserSpaceStack>(
            1400,
            [this](uint64_t /*pid*/, std::vector<uint8_t> ip_pkt) {
                this->send_data_ip_packet(ip_pkt);
            },
            nullptr);

        bg_thread_ = std::thread([this]() { data_loop(); });
        return true;
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) return;
        if (wake_pipe_[1] >= 0) {
            uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (bg_thread_.joinable()) bg_thread_.join();
        if (stack_) stack_->close_all();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        if (wake_pipe_[0] >= 0) {
            ::close(wake_pipe_[0]);
            wake_pipe_[0] = -1;
        }
        if (wake_pipe_[1] >= 0) {
            ::close(wake_pipe_[1]);
            wake_pipe_[1] = -1;
        }
        if (ssl_) {
            SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (ctx_) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
        ERR_clear_error();
    }

    const openvpn::stack::IpAddr& assigned_ip() const { return assigned_ip_; }
    const openvpn::stack::IpAddr& gateway_ip() const { return gateway_ip_; }
    const openvpn::stack::IpAddr& assigned_ipv6() const { return assigned_ipv6_; }
    const openvpn::stack::IpAddr& gateway_ipv6() const { return gateway_ipv6_; }
    bool used_ekm() const { return used_ekm_; }
    bool disconnected() const { return peer_closed_.load(std::memory_order_acquire); }

    // Performs a live `P_CONTROL_SOFT_RESET_V1` key renegotiation to `new_key_id`
    // while `data_loop()` keeps pumping active inner TCP/UDP flows!
    bool renegotiate_soft_reset(uint8_t new_key_id) {
        if (!ctx_ || fd_ < 0 || new_key_id == 0 || new_key_id > 7) return false;
        SSL* r_ssl = SSL_new(ctx_);
        BIO* r_rbio = BIO_new(BIO_s_mem());
        BIO* r_wbio = BIO_new(BIO_s_mem());
        if (!r_ssl || !r_rbio || !r_wbio) {
            if (r_rbio) BIO_free(r_rbio);
            if (r_wbio) BIO_free(r_wbio);
            if (r_ssl) SSL_free(r_ssl);
            return false;
        }
        SSL_set_bio(r_ssl, r_rbio, r_wbio);
        SSL_set_connect_state(r_ssl);

        struct Guard {
            SSL* s;
            ~Guard() {
                if (s) SSL_free(s);
                ERR_clear_error();
            }
        } guard{r_ssl};

        uint32_t r_tx_id = 0;
        uint32_t r_rx_id = 1;
        std::map<uint32_t, std::vector<uint8_t>> r_reordered;
        std::vector<uint8_t> r_plain;

        auto send_r_ctrl = [&](uint8_t op, const std::vector<uint32_t>& acks,
                               const uint8_t* payload, size_t plen) -> bool {
            openvpn::WireControlPacket p;
            p.opcode = op;
            p.key_id = new_key_id;
            p.local_sid = client_sid_;
            p.acks = acks;
            if (!acks.empty()) p.ack_remote_sid = server_sid_;
            if (op != openvpn::AckV1) {
                p.message_id = r_tx_id++;
                if (plen > 0 && payload != nullptr) {
                    p.payload.assign(payload, payload + plen);
                }
            }
            auto m = p.marshal();
            return send_raw(m.data(), m.size());
        };

        auto flush_r_wbio = [&]() -> bool {
            uint8_t buf[1000];
            for (;;) {
                int n = BIO_read(r_wbio, buf, sizeof(buf));
                if (n <= 0) break;
                if (!send_r_ctrl(openvpn::ControlV1, {}, buf, static_cast<size_t>(n))) {
                    return false;
                }
            }
            return true;
        };

        auto pop_r_ctrl = [&](int timeout_ms) -> std::optional<openvpn::WireControlPacket> {
            std::unique_lock<std::mutex> lk(reneg_mu_);
            bool ok = reneg_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
                return !reneg_rx_.empty() || peer_closed_.load(std::memory_order_acquire);
            });
            if (!ok || reneg_rx_.empty()) return std::nullopt;
            auto pkt = std::move(reneg_rx_.front());
            reneg_rx_.pop_front();
            return pkt;
        };

        auto pump_r_once = [&]() -> bool {
            auto pkt = pop_r_ctrl(3000);
            if (!pkt.has_value()) return false;
            if (pkt->key_id != new_key_id) return true;
            if (pkt->opcode == openvpn::ControlSoftResetV1 && pkt->message_id == 0) {
                return send_r_ctrl(openvpn::AckV1, {0}, nullptr, 0);
            }
            if (pkt->opcode == openvpn::ControlV1 && pkt->message_id.has_value()) {
                uint32_t mid = *pkt->message_id;
                if (!send_r_ctrl(openvpn::AckV1, {mid}, nullptr, 0)) return false;
                if (mid >= r_rx_id) {
                    r_reordered[mid] = std::move(pkt->payload);
                }
                for (;;) {
                    auto it = r_reordered.find(r_rx_id);
                    if (it == r_reordered.end()) break;
                    if (!it->second.empty()) {
                        BIO_write(r_rbio, it->second.data(),
                                  static_cast<int>(it->second.size()));
                    }
                    r_reordered.erase(it);
                    ++r_rx_id;
                }
            }
            return true;
        };

        // 1. Send P_CONTROL_SOFT_RESET_V1 (key_id = new_key_id, msg_id = 0)
        if (!send_r_ctrl(openvpn::ControlSoftResetV1, {}, nullptr, 0)) return false;

        // Wait for server P_CONTROL_SOFT_RESET_V1
        bool got_srv_reset = false;
        for (int tries = 0; tries < 20 && !got_srv_reset; ++tries) {
            auto pkt = pop_r_ctrl(3000);
            if (!pkt.has_value()) return false;
            if (pkt->key_id == new_key_id && pkt->opcode == openvpn::ControlSoftResetV1) {
                if (!send_r_ctrl(openvpn::AckV1, {0}, nullptr, 0)) return false;
                got_srv_reset = true;
            }
        }
        if (!got_srv_reset) return false;

        // 2. Fresh TLS handshake on key_id = new_key_id
        for (;;) {
            int rc = SSL_do_handshake(r_ssl);
            if (!flush_r_wbio()) return false;
            if (rc == 1) break;
            int err = SSL_get_error(r_ssl, rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
            if (!pump_r_once()) return false;
        }

        // 3. Exchange key_method 2 on key_id = new_key_id
        std::array<uint8_t, 48> pre_master{};
        std::array<uint8_t, 32> cli_r1{}, cli_r2{};
        assert(RAND_bytes(pre_master.data(), pre_master.size()) == 1);
        assert(RAND_bytes(cli_r1.data(), cli_r1.size()) == 1);
        assert(RAND_bytes(cli_r2.data(), cli_r2.size()) == 1);

        std::vector<uint8_t> km2;
        km2.insert(km2.end(), {0, 0, 0, 0, 2});
        km2.insert(km2.end(), pre_master.begin(), pre_master.end());
        km2.insert(km2.end(), cli_r1.begin(), cli_r1.end());
        km2.insert(km2.end(), cli_r2.begin(), cli_r2.end());
        write_km2_str(km2, "V4,dev-type tun,link-mtu 1549,tun-mtu 1400,proto TCPv4_CLIENT,cipher " +
                               cipher_pref_ + ",auth SHA1,keysize 256,key-method 2,tls-client");
        km2.insert(km2.end(), {0, 0, 0, 0});
        std::string peer_info = std::string("IV_VER=2.6.12\nIV_PROTO=") +
                                (advertise_ekm_ ? "10" : "2") +
                                "\nIV_CIPHERS=" + cipher_pref_ + "\n";
        write_km2_str(km2, peer_info);

        size_t off = 0;
        while (off < km2.size()) {
            int w = SSL_write(r_ssl, km2.data() + off, static_cast<int>(km2.size() - off));
            if (w <= 0) return false;
            off += static_cast<size_t>(w);
        }
        if (!flush_r_wbio()) return false;

        // Read server km2 block
        std::array<uint8_t, 32> srv_r1{}, srv_r2{};
        for (;;) {
            uint8_t pbuf[2048];
            for (;;) {
                int rn = SSL_read(r_ssl, pbuf, sizeof(pbuf));
                if (rn <= 0) break;
                r_plain.insert(r_plain.end(), pbuf, pbuf + rn);
            }
            if (r_plain.size() >= 69) {
                size_t at = 69;
                bool complete = true;
                for (int i = 0; i < 4; ++i) {
                    if (at + 2 > r_plain.size()) {
                        complete = false;
                        break;
                    }
                    uint16_t slen = static_cast<uint16_t>((uint16_t(r_plain[at]) << 8) |
                                                          r_plain[at + 1]);
                    at += 2;
                    if (at + slen > r_plain.size()) {
                        complete = false;
                        break;
                    }
                    at += slen;
                }
                if (complete) {
                    std::memcpy(srv_r1.data(), r_plain.data() + 5, 32);
                    std::memcpy(srv_r2.data(), r_plain.data() + 37, 32);
                    break;
                }
            }
            if (!pump_r_once()) return false;
        }

        // 4. Derive and install new key_id data cipher (demoting old cipher to lame_duck).
        std::array<uint8_t, 256> key_mat{};
        if (used_ekm_) {
            static const char* kLabel = "EXPORTER-OpenVPN-datakeys";
            if (SSL_export_keying_material(r_ssl, key_mat.data(), key_mat.size(),
                                           kLabel, std::strlen(kLabel),
                                           nullptr, 0, 0) != 1) {
                return false;
            }
        } else {
            key_mat = openvpn::derive_keys_openvpn_prf(
                pre_master, cli_r1, srv_r1, cli_r2, srv_r2, client_sid_, server_sid_);
        }
        auto next_cipher = std::make_shared<openvpn::DataChannelCipher>();
        if (!next_cipher->init(negotiated_cipher_, key_mat, /*is_server=*/false,
                               new_key_id, peer_id_)) {
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            lame_duck_cipher_ = std::move(data_cipher_);
            data_cipher_ = std::move(next_cipher);
        }
        return true;
    }

    // Sends an ICMPv6 Echo Request from `src_v6` to `dst_v6` and waits briefly for Echo Reply.
    bool ping_ipv6(const openvpn::stack::IpAddr& src_v6,
                   const openvpn::stack::IpAddr& dst_v6,
                   int wait_ms = 250) {
        if (!src_v6.is_v6() || !dst_v6.is_v6()) return false;
        icmpv6_replied_.store(false);
        std::vector<uint8_t> pkt(48, 0);
        pkt[0] = 0x60;
        pkt[4] = 0;
        pkt[5] = 8;   // payload len = 8
        pkt[6] = 58;  // ICMPv6
        pkt[7] = 64;
        std::memcpy(pkt.data() + 8, src_v6.bytes.data(), 16);
        std::memcpy(pkt.data() + 24, dst_v6.bytes.data(), 16);
        pkt[40] = 128;  // Echo Request
        pkt[41] = 0;
        pkt[44] = 0xAB;
        pkt[45] = 0xCD;
        pkt[46] = 0x00;
        pkt[47] = 0x01;

        uint32_t sum = 58u + 8u;
        for (size_t i = 8; i < 40; i += 2) sum += (uint32_t(pkt[i]) << 8) | pkt[i + 1];
        for (size_t i = 40; i < 48; i += 2) sum += (uint32_t(pkt[i]) << 8) | pkt[i + 1];
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        uint16_t cs = static_cast<uint16_t>(~sum & 0xFFFFu);
        pkt[42] = static_cast<uint8_t>(cs >> 8);
        pkt[43] = static_cast<uint8_t>(cs & 0xFFu);

        send_data_ip_packet(pkt);
        int steps = std::max(1, wait_ms / 15);
        for (int i = 0; i < steps; ++i) {
            if (icmpv6_replied_.load()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        return false;
    }

    std::shared_ptr<openvpn::stack::TunnelStream> dial_tcp(const std::string& dst_ip,
                                                           uint16_t dst_port,
                                                           int timeout_ms = 3000) {
        auto ip = openvpn::stack::IpAddr::parse(dst_ip);
        if (!ip || !stack_) return nullptr;
        return stack_->dial_tcp(assigned_ip_, *ip, dst_port, timeout_ms);
    }

    std::shared_ptr<openvpn::stack::TunnelStream> open_udp(const std::string& dst_ip,
                                                           uint16_t dst_port) {
        auto ip = openvpn::stack::IpAddr::parse(dst_ip);
        if (!ip || !stack_) return nullptr;
        return stack_->open_udp(assigned_ip_, *ip, dst_port);
    }

    // Sends an ICMPv4 Echo Request to `gateway_ip_` and checks for Echo Reply.
    bool ping_gateway() {
        if (!assigned_ip_.valid() || !gateway_ip_.valid()) return false;
        icmp_replied_.store(false);
        std::vector<uint8_t> pkt(28, 0);
        pkt[0] = 0x45;
        pkt[2] = 0;
        pkt[3] = 28;
        pkt[4] = 0;
        pkt[5] = 7;
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 1;  // ICMPv4
        std::memcpy(pkt.data() + 12, assigned_ip_.bytes.data(), 4);
        std::memcpy(pkt.data() + 16, gateway_ip_.bytes.data(), 4);
        uint32_t s = 0;
        for (size_t i = 0; i < 20; i += 2) s += (uint32_t(pkt[i]) << 8) | pkt[i + 1];
        while (s >> 16) s = (s & 0xFFFFu) + (s >> 16);
        uint16_t ip_cs = static_cast<uint16_t>(~s & 0xFFFFu);
        pkt[10] = static_cast<uint8_t>(ip_cs >> 8);
        pkt[11] = static_cast<uint8_t>(ip_cs & 0xFFu);

        pkt[20] = 8;  // Echo Request
        pkt[21] = 0;
        pkt[24] = 0x12;
        pkt[25] = 0x34;
        pkt[26] = 0x00;
        pkt[27] = 0x01;
        uint32_t is = 0;
        for (size_t i = 20; i < 28; i += 2) is += (uint32_t(pkt[i]) << 8) | pkt[i + 1];
        while (is >> 16) is = (is & 0xFFFFu) + (is >> 16);
        uint16_t ic_cs = static_cast<uint16_t>(~is & 0xFFFFu);
        pkt[22] = static_cast<uint8_t>(ic_cs >> 8);
        pkt[23] = static_cast<uint8_t>(ic_cs & 0xFFu);

        send_data_ip_packet(pkt);
        for (int i = 0; i < 50; ++i) {
            if (icmp_replied_.load()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    }

private:
    bool send_raw(const uint8_t* body, size_t len) {
        auto framed = openvpn::frame_tcp_packet(body, len);
        std::lock_guard<std::mutex> lock(tx_mutex_);
        size_t sent = 0;
        while (sent < framed.size()) {
            ssize_t w = ::send(fd_, framed.data() + sent, framed.size() - sent, 0);
            if (w <= 0) return false;
            sent += static_cast<size_t>(w);
        }
        return true;
    }

    bool send_ctrl(uint8_t op, const std::vector<uint32_t>& acks,
                   const uint8_t* payload, size_t payload_len) {
        openvpn::WireControlPacket p;
        p.opcode = op;
        p.key_id = 0;
        p.local_sid = client_sid_;
        p.acks = acks;
        if (!acks.empty()) p.ack_remote_sid = server_sid_;
        if (op != openvpn::AckV1) {
            p.message_id = tx_ctrl_id_++;
            if (payload_len > 0 && payload != nullptr) {
                p.payload.assign(payload, payload + payload_len);
            }
        }
        auto m = p.marshal();
        return send_raw(m.data(), m.size());
    }

    bool flush_wbio() {
        uint8_t buf[1000];
        for (;;) {
            int n = BIO_read(wbio_, buf, sizeof(buf));
            if (n <= 0) break;
            if (!send_ctrl(openvpn::ControlV1, {}, buf, static_cast<size_t>(n))) return false;
        }
        return true;
    }

    bool ssl_write_flush(const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            int w = SSL_write(ssl_, data + off, static_cast<int>(len - off));
            if (w <= 0) return false;
            off += static_cast<size_t>(w);
        }
        return flush_wbio();
    }

    void drain_ssl_plaintext() {
        uint8_t buf[2048];
        for (;;) {
            int n = SSL_read(ssl_, buf, sizeof(buf));
            if (n <= 0) break;
            ctrl_plain_.insert(ctrl_plain_.end(), buf, buf + n);
        }
    }

    bool pump_once() {
        uint8_t chunk[8192];
        ssize_t n = ::recv(fd_, chunk, sizeof(chunk), 0);
        if (n <= 0) return false;
        rx_stream_.insert(rx_stream_.end(), chunk, chunk + n);
        size_t off = 0;
        auto frames = openvpn::split_tcp_frames(rx_stream_.data(), rx_stream_.size(), off);
        if (!frames.has_value()) return false;
        rx_stream_.erase(rx_stream_.begin(), rx_stream_.begin() + static_cast<ptrdiff_t>(off));

        for (const auto& f : *frames) {
            auto ctrl = openvpn::WireControlPacket::unmarshal(f.data(), f.size());
            if (!ctrl.has_value()) return false;
            if (ctrl->opcode == openvpn::ControlHardResetServerV2) {
                has_server_sid_ = true;
                server_sid_ = ctrl->local_sid;
                rx_ctrl_id_ = 1;
                if (!send_ctrl(openvpn::AckV1, {0}, nullptr, 0)) return false;
            } else if (ctrl->opcode == openvpn::ControlV1 && ctrl->message_id.has_value()) {
                uint32_t mid = *ctrl->message_id;
                if (!send_ctrl(openvpn::AckV1, {mid}, nullptr, 0)) return false;
                if (mid >= rx_ctrl_id_) {
                    reordered_[mid] = ctrl->payload;
                }
                for (;;) {
                    auto it = reordered_.find(rx_ctrl_id_);
                    if (it == reordered_.end()) break;
                    if (!it->second.empty()) {
                        BIO_write(rbio_, it->second.data(),
                                  static_cast<int>(it->second.size()));
                    }
                    reordered_.erase(it);
                    ++rx_ctrl_id_;
                }
            }
        }
        return true;
    }

    bool try_consume_server_km2(std::array<uint8_t, 32>& r1, std::array<uint8_t, 32>& r2) {
        drain_ssl_plaintext();
        if (ctrl_plain_.size() < 5 + 64) return false;
        assert(ctrl_plain_[0] == 0 && ctrl_plain_[4] == 2);
        size_t at = 69;
        for (int i = 0; i < 4; ++i) {
            if (at + 2 > ctrl_plain_.size()) return false;
            uint16_t slen = static_cast<uint16_t>((uint16_t(ctrl_plain_[at]) << 8) |
                                                  ctrl_plain_[at + 1]);
            at += 2;
            if (at + slen > ctrl_plain_.size()) return false;
            at += slen;
        }
        std::memcpy(r1.data(), ctrl_plain_.data() + 5, 32);
        std::memcpy(r2.data(), ctrl_plain_.data() + 37, 32);
        ctrl_plain_.erase(ctrl_plain_.begin(),
                          ctrl_plain_.begin() + static_cast<ptrdiff_t>(at));
        return true;
    }

    void send_data_ip_packet(const std::vector<uint8_t>& ip_pkt) {
        std::lock_guard<std::mutex> lock(tx_mutex_);
        if (!data_cipher_) return;
        auto sealed = data_cipher_->seal(ip_pkt.data(), ip_pkt.size());
        if (!sealed.has_value()) return;
        auto framed = openvpn::frame_tcp_packet(sealed->data(), sealed->size());
        size_t sent = 0;
        while (sent < framed.size()) {
            ssize_t w = ::send(fd_, framed.data() + sent, framed.size() - sent, 0);
            if (w <= 0) break;
            sent += static_cast<size_t>(w);
        }
    }

    void data_loop() {
        auto last_tick = std::chrono::steady_clock::now();
        while (!stopping_.load()) {
            pollfd pfds[2]{};
            pfds[0].fd = fd_;
            pfds[0].events = POLLIN;
            pfds[1].fd = wake_pipe_[0];
            pfds[1].events = POLLIN;

            int rc = ::poll(pfds, 2, 25);
            if (stopping_.load()) break;

            if (rc > 0 && (pfds[1].revents & POLLIN)) {
                uint8_t d[32];
                while (::read(wake_pipe_[0], d, sizeof(d)) > 0) {}
                if (stopping_.load()) break;
            }
            if (rc > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                uint8_t chunk[16384];
                ssize_t n = ::recv(fd_, chunk, sizeof(chunk), 0);
                if (n <= 0) {
                    peer_closed_.store(true, std::memory_order_release);
                    reneg_cv_.notify_all();
                    break;
                }
                rx_stream_.insert(rx_stream_.end(), chunk, chunk + n);
                size_t off = 0;
                auto frames = openvpn::split_tcp_frames(rx_stream_.data(),
                                                        rx_stream_.size(), off);
                if (!frames.has_value()) break;
                rx_stream_.erase(rx_stream_.begin(),
                                 rx_stream_.begin() + static_cast<ptrdiff_t>(off));
                for (const auto& f : *frames) {
                    if (f.empty()) continue;
                    uint8_t op = f[0] >> openvpn::kOpcodeShift;
                    if (op == openvpn::DataV2) {
                        std::optional<std::vector<uint8_t>> plain;
                        {
                            std::lock_guard<std::mutex> lock(tx_mutex_);
                            if (data_cipher_) plain = data_cipher_->open(f.data(), f.size());
                            if (!plain.has_value() && lame_duck_cipher_) {
                                plain = lame_duck_cipher_->open(f.data(), f.size());
                            }
                        }
                        if (!plain.has_value() || plain->empty()) continue;
                        if (plain->size() == openvpn::kOpenVpnPingBytes.size() &&
                            std::memcmp(plain->data(), openvpn::kOpenVpnPingBytes.data(), 16) == 0) {
                            continue;
                        }
                        if (plain->size() >= 28 && ((*plain)[0] >> 4) == 4 &&
                            (*plain)[9] == 1 && (*plain)[20] == 0) {
                            icmp_replied_.store(true);
                            continue;
                        }
                        if (plain->size() >= 48 && ((*plain)[0] >> 4) == 6 &&
                            (*plain)[6] == 58 && (*plain)[40] == 129) {
                            icmpv6_replied_.store(true);
                            continue;
                        }
                        stack_->receive_ip_packet(0, plain->data(), plain->size());
                    } else {
                        auto ctrl = openvpn::WireControlPacket::unmarshal(f.data(), f.size());
                        if (ctrl.has_value()) {
                            std::lock_guard<std::mutex> lk(reneg_mu_);
                            reneg_rx_.push_back(std::move(*ctrl));
                            reneg_cv_.notify_all();
                        }
                    }
                }
            }

            auto now = std::chrono::steady_clock::now();
            if (now - last_tick >= std::chrono::milliseconds(25)) {
                last_tick = now;
                stack_->tick();
            }
        }
    }

    std::string ca_pem_;
    std::string cert_pem_;
    std::string key_pem_;
    bool advertise_ekm_{true};
    std::string cipher_pref_{"AES-256-GCM"};

    SSL_CTX* ctx_{nullptr};
    SSL* ssl_{nullptr};
    BIO* rbio_{nullptr};
    BIO* wbio_{nullptr};
    int fd_{-1};
    int wake_pipe_[2]{-1, -1};

    std::array<uint8_t, 8> client_sid_{};
    std::array<uint8_t, 8> server_sid_{};
    bool has_server_sid_{false};
    uint32_t tx_ctrl_id_{0};
    uint32_t rx_ctrl_id_{0};
    std::map<uint32_t, std::vector<uint8_t>> reordered_;
    std::vector<uint8_t> rx_stream_;
    std::vector<uint8_t> ctrl_plain_;

    openvpn::stack::IpAddr assigned_ip_{};
    openvpn::stack::IpAddr gateway_ip_{};
    openvpn::stack::IpAddr assigned_ipv6_{};
    openvpn::stack::IpAddr gateway_ipv6_{};
    bool used_ekm_{false};
    openvpn::DataCipherKind negotiated_cipher_{openvpn::DataCipherKind::Aes256Gcm};
    uint32_t peer_id_{0};

    std::mutex tx_mutex_;
    std::shared_ptr<openvpn::DataChannelCipher> data_cipher_;
    std::shared_ptr<openvpn::DataChannelCipher> lame_duck_cipher_;
    std::mutex reneg_mu_;
    std::condition_variable reneg_cv_;
    std::deque<openvpn::WireControlPacket> reneg_rx_;
    std::unique_ptr<openvpn::stack::UserSpaceStack> stack_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> peer_closed_{false};
    std::atomic<bool> icmp_replied_{false};
    std::atomic<bool> icmpv6_replied_{false};
    std::thread bg_thread_;
};

}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    LocalTcpEchoServer tcp_echo;
    LocalUdpEchoServer udp_echo;

    // Build test PKI (Root CA, Server cert, Alice CN, Bob SHA256, Mallory unauthorized CN, Rogue CA).
    auto ca = make_cert("Kerlico-OpenVPN-CA", nullptr, true, 1);
    auto srv_cert = make_cert("openvpn.kerlico.local", ca.get(), false, 2);
    auto alice_cert = make_cert("alice.ovpn", ca.get(), false, 3);
    auto bob_cert = make_cert("bob.ovpn", ca.get(), false, 4);
    auto mallory_cert = make_cert("mallory.ovpn", ca.get(), false, 5);

    auto rogue_ca = make_cert("Rogue-CA", nullptr, true, 10);
    auto rogue_client = make_cert("alice.ovpn", rogue_ca.get(), false, 11);

    Outbound outbound;
    Stats stats;
    OpenVpnInbound ovpn("ovpn-in", outbound, stats);

    assert(ovpn.add_user(OpenVpnAccount{"alice@kerlico", "alice.ovpn"}));
    assert(ovpn.add_user(OpenVpnAccount{"bob@kerlico", bob_cert->sha256_hex}));
    // Duplicate email or CN rejected.
    assert(!ovpn.add_user(OpenVpnAccount{"alice@kerlico", "other.cn"}));
    assert(!ovpn.add_user(OpenVpnAccount{"dup@kerlico", "alice.ovpn"}));

    OpenVpnServerConfig cfg;
    cfg.ca_pem = ca->cert_pem;
    cfg.cert_pem = srv_cert->cert_pem;
    cfg.key_pem = srv_cert->key_pem;
    cfg.subnet_v4 = "10.8.0.0/24";
    cfg.mtu = 1400;

    assert(ovpn.listen("127.0.0.1", 0, cfg));
    uint16_t ovpn_port = ovpn.bound_port();
    assert(ovpn_port > 0);

    // 1. Authorized CN ("alice.ovpn") + OpenVPN 2.6 `tls-ekm` + AES-256-GCM P_DATA_V2:
    //    inner ICMP ping + 24 KiB multi-MTU TCP stream + multi-packet UDP datagrams!
    {
        SimulatedOpenVpn2Client alice(ca->cert_pem, alice_cert->cert_pem,
                                      alice_cert->key_pem, /*advertise_ekm=*/true,
                                      "AES-256-GCM");
        assert(alice.connect_and_handshake(ovpn_port));
        assert(alice.used_ekm());
        assert(alice.gateway_ip().to_string() == "10.8.0.1");
        assert(alice.assigned_ip().to_string() == "10.8.0.2");

        // ICMPv4 Echo ping to 10.8.0.1!
        assert(alice.ping_gateway());

        // Inner TCP stream relay (24 KiB segmented across MTU)!
        std::vector<uint8_t> tcp_data(24 * 1024);
        for (size_t i = 0; i < tcp_data.size(); ++i) {
            tcp_data[i] = static_cast<uint8_t>((i * 29 + 7) & 0xFFu);
        }
        {
            auto tcp = alice.dial_tcp("127.0.0.1", tcp_echo.port());
            assert(tcp != nullptr);
            assert(tcp->write(tcp_data.data(), tcp_data.size()) == tcp_data.size());
            std::vector<uint8_t> rx(tcp_data.size());
            size_t got = 0;
            while (got < rx.size()) {
                size_t r = tcp->read(rx.data() + got, rx.size() - got);
                assert(r > 0);
                got += r;
            }
            assert(rx == tcp_data);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        assert(stats.get("user>>>alice@kerlico>>>traffic>>>uplink") == tcp_data.size());
        assert(stats.get("user>>>alice@kerlico>>>traffic>>>downlink") == tcp_data.size());

        // Inner UDP datagram relay!
        {
            auto udp = alice.open_udp("127.0.0.1", udp_echo.port());
            assert(udp != nullptr);
            for (int i = 0; i < 4; ++i) {
                std::string msg = "pkt-" + std::to_string(i);
                assert(udp->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) ==
                       msg.size());
                uint8_t ubuf[256];
                size_t un = udp->read(ubuf, sizeof(ubuf));
                std::string exp = "ovpn-udp:" + msg;
                assert(un == exp.size());
                assert(std::memcmp(ubuf, exp.data(), un) == 0);
            }
        }
    }

    // 2. Classic `key_method 2` `openvpn_PRF` (no EKM) + CHACHA20-POLY1305 + SHA-256 fingerprint auth!
    {
        SimulatedOpenVpn2Client bob(ca->cert_pem, bob_cert->cert_pem,
                                    bob_cert->key_pem, /*advertise_ekm=*/false,
                                    "CHACHA20-POLY1305");
        assert(bob.connect_and_handshake(ovpn_port));
        assert(!bob.used_ekm());
        auto tcp = bob.dial_tcp("127.0.0.1", tcp_echo.port());
        assert(tcp != nullptr);
        std::string msg = "openvpn-classic-prf-chacha20-ok";
        assert(tcp->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) == msg.size());
        uint8_t rbuf[128];
        size_t got = 0;
        while (got < msg.size()) {
            size_t r = tcp->read(rbuf + got, msg.size() - got);
            assert(r > 0);
            got += r;
        }
        assert(std::memcmp(rbuf, msg.data(), msg.size()) == 0);
        tcp.reset();

        // Dynamic `remove_user` immediately terminates Bob's active OpenVPN TCP carrier!
        assert(ovpn.remove_user("bob@kerlico"));
        bool saw_close = false;
        for (int i = 0; i < 50; ++i) {
            if (bob.disconnected()) {
                saw_close = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        assert(saw_close);
    }

    // 3. Unauthorized CN certificate (signed by trusted CA, but CN "mallory.ovpn" not registered)!
    {
        SimulatedOpenVpn2Client mallory(ca->cert_pem, mallory_cert->cert_pem,
                                        mallory_cert->key_pem);
        assert(!mallory.connect_and_handshake(ovpn_port));
    }

    // 4. Untrusted CA client certificate (even with CN="alice.ovpn") rejected by mutual TLS!
    {
        SimulatedOpenVpn2Client rogue(ca->cert_pem, rogue_client->cert_pem,
                                      rogue_client->key_pem);
        assert(!rogue.connect_and_handshake(ovpn_port));
    }

    // 5. Removed user ("bob@kerlico") cannot reconnect!
    {
        SimulatedOpenVpn2Client bob_again(ca->cert_pem, bob_cert->cert_pem,
                                          bob_cert->key_pem);
        assert(!bob_again.connect_and_handshake(ovpn_port));
    }

    // 6. P_CONTROL_SOFT_RESET_V1 (key_id = 1) renegotiation keeping active TCP flow alive!
    {
        SimulatedOpenVpn2Client alice_reneg(ca->cert_pem, alice_cert->cert_pem,
                                            alice_cert->key_pem, /*advertise_ekm=*/true,
                                            "AES-256-GCM");
        assert(alice_reneg.connect_and_handshake(ovpn_port));

        auto live_tcp = alice_reneg.dial_tcp("127.0.0.1", tcp_echo.port());
        assert(live_tcp != nullptr);

        // Exchange data on initial key_id = 0.
        std::string before_msg = "before-soft-reset-key0";
        assert(live_tcp->write(reinterpret_cast<const uint8_t*>(before_msg.data()),
                               before_msg.size()) == before_msg.size());
        uint8_t rbuf[128];
        size_t got = 0;
        while (got < before_msg.size()) {
            size_t r = live_tcp->read(rbuf + got, before_msg.size() - got);
            assert(r > 0);
            got += r;
        }
        assert(std::memcmp(rbuf, before_msg.data(), before_msg.size()) == 0);

        // Trigger 1-hour soft-reset key renegotiation to key_id = 1 while TCP flow stays open!
        assert(alice_reneg.renegotiate_soft_reset(1));

        // Continue exchanging data over the EXACT SAME TCP flow under rotated key_id = 1!
        std::string after_msg = "after-soft-reset-key1-uninterrupted";
        assert(live_tcp->write(reinterpret_cast<const uint8_t*>(after_msg.data()),
                               after_msg.size()) == after_msg.size());
        got = 0;
        while (got < after_msg.size()) {
            size_t r = live_tcp->read(rbuf + got, after_msg.size() - got);
            assert(r > 0);
            got += r;
        }
        assert(std::memcmp(rbuf, after_msg.data(), after_msg.size()) == 0);

        // On IPv4-only server (no subnet_v6), spoofed inner IPv6 packets MUST be dropped!
        auto spoof_src = *openvpn::stack::IpAddr::parse("fd08::99");
        auto spoof_dst = *openvpn::stack::IpAddr::parse("fd08::1");
        assert(!alice_reneg.ping_ipv6(spoof_src, spoof_dst, 120));
    }

    // 7. IPv6 source-IP anti-spoofing with dual-stack OpenVPN subnet_v6 configured.
    {
        Outbound ob6;
        Stats st6;
        OpenVpnInbound ovpn6("ovpn6-in", ob6, st6);
        assert(ovpn6.add_user(OpenVpnAccount{"alice@kerlico", "alice.ovpn"}));
        OpenVpnServerConfig cfg6 = cfg;
        cfg6.subnet_v6 = "fd08::/64";
        assert(ovpn6.listen("127.0.0.1", 0, cfg6));

        SimulatedOpenVpn2Client alice6(ca->cert_pem, alice_cert->cert_pem,
                                       alice_cert->key_pem, true, "AES-256-GCM");
        assert(alice6.connect_and_handshake(ovpn6.bound_port()));
        assert(alice6.assigned_ipv6().is_v6());
        assert(alice6.gateway_ipv6().is_v6());

        // Spoofed IPv6 source address MUST be dropped!
        auto spoof_v6 = *openvpn::stack::IpAddr::parse("fd08::9999");
        assert(!alice6.ping_ipv6(spoof_v6, alice6.gateway_ipv6(), 120));

        // Legitimate assigned IPv6 source address MUST succeed!
        assert(alice6.ping_ipv6(alice6.assigned_ipv6(), alice6.gateway_ipv6(), 500));
    }

    // 8. Unsupported `P_CONTROL_V2` opcode is rejected immediately (no 25s hang).
    {
        int raw = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(raw >= 0);
        timeval tv{1, 0};
        ::setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = htons(ovpn_port);
        assert(::connect(raw, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);

        std::vector<uint8_t> bad_body(14, 0);
        bad_body[0] = static_cast<uint8_t>(openvpn::ControlV2 << openvpn::kOpcodeShift);
        auto framed = openvpn::frame_tcp_packet(bad_body.data(), bad_body.size());
        assert(::send(raw, framed.data(), framed.size(), 0) ==
               static_cast<ssize_t>(framed.size()));

        uint8_t probe[16];
        auto t0 = std::chrono::steady_clock::now();
        ssize_t n = ::recv(raw, probe, sizeof(probe), 0);
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
        assert(n == 0);
        assert(elapsed_ms < 500);
        ::close(raw);
    }

    std::printf("openvpn 2.x tcp inbound end-to-end tests ok\n");
    return 0;
}
