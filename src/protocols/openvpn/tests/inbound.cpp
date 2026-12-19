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
#include <csignal>
#include <cstdio>
#include <cstring>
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

        if (!data_cipher_.init(negotiated_cipher, key_mat, /*is_server=*/false, 0, peer_id)) {
            return false;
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
    bool used_ekm() const { return used_ekm_; }
    bool disconnected() const { return peer_closed_.load(std::memory_order_acquire); }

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
        auto sealed = data_cipher_.seal(ip_pkt.data(), ip_pkt.size());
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
                    if ((f[0] >> openvpn::kOpcodeShift) == openvpn::DataV2) {
                        auto plain = data_cipher_.open(f.data(), f.size());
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
                        stack_->receive_ip_packet(0, plain->data(), plain->size());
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
    bool used_ekm_{false};

    std::mutex tx_mutex_;
    openvpn::DataChannelCipher data_cipher_;
    std::unique_ptr<openvpn::stack::UserSpaceStack> stack_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> peer_closed_{false};
    std::atomic<bool> icmp_replied_{false};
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

    std::printf("openvpn 2.x tcp inbound end-to-end tests ok\n");
    return 0;
}
