// End-to-end WireGuard inbound (`WgInbound`) <-> WireGuard landing client
// (`make_wg_landing`) tests:
//   1. Multi-chunk TCP stream echo across MTU via Outbound -> WgLanding -> WgInbound -> Outbound.
//   2. Domain-name target resolution via WgLandingConfig::dns (docs/project.md §4.4).
//   3. UDP datagram echo via WgLanding -> WgInbound -> Outbound.
//   4. Dial failure -> inner TCP RST|ACK -> WgLanding dial() returns nullptr.
//   5. ICMPv4 Echo Request over WireGuard tunnel -> immediate ICMPv4 Echo Reply.
//   6. Unauthorized peer rejection & dynamic `remove_user` revocation.
//   7. IPv6 UDP carrier + inner IPv6 TCP relay.

#include "../wg.hpp"
#include "../ip_stack.hpp"

#include <openssl/rand.h>

#include <arpa/inet.h>
#include <atomic>
#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

std::pair<std::string, std::string> make_wg_keypair() {
    wg::PrivateKey priv{};
    int rc = RAND_bytes(priv.bytes.data(), priv.bytes.size());
    assert(rc == 1);
    auto pub = wg::public_of(priv);
    return {wg::encode_key_b64(priv.bytes), wg::encode_key_b64(pub.bytes)};
}

class LocalTcpEchoServer {
public:
    explicit LocalTcpEchoServer(bool ipv6 = false) {
        listen_fd_ = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        assert(listen_fd_ >= 0);
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ipv6) {
            ::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            ::inet_pton(AF_INET6, "::1", &sin6.sin6_addr);
            sin6.sin6_port = 0;
            assert(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin6), sizeof(sin6)) == 0);
            socklen_t len = sizeof(sin6);
            assert(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin6), &len) == 0);
            port_ = ntohs(sin6.sin6_port);
        } else {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
            sin.sin_port = 0;
            assert(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
            socklen_t len = sizeof(sin);
            assert(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
            port_ = ntohs(sin.sin_port);
        }
        assert(::listen(listen_fd_, 32) == 0);
        accept_thread_ = std::thread([this]() { accept_loop(); });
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
    void accept_loop() {
        while (!stopping_.load()) {
            sockaddr_storage ss{};
            socklen_t len = sizeof(ss);
            int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&ss), &len);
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
    }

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
                std::vector<uint8_t> reply(reinterpret_cast<const char*>("echo:"),
                                           reinterpret_cast<const char*>("echo:") + 5);
                reply.insert(reply.end(), buf, buf + n);
                (void)::sendto(fd_, reply.data(), reply.size(), 0,
                               reinterpret_cast<sockaddr*>(&from), flen);
            }
        });
    }

    ~LocalUdpEchoServer() {
        stopping_.store(true);
        if (fd_ >= 0) {
            // Wake blocked recvfrom on macOS by sending a self wakeup byte before closing.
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

// In-memory client stream to drive `Outbound::dispatch` over a `LandingEndpoint`.
class MemoryTcpCallerStream : public InboundStream {
public:
    // Wait until at least 1 byte arrives or caller signals EOF immediately after sending tx_.
    explicit MemoryTcpCallerStream(std::vector<uint8_t> tx_data)
        : tx_(std::move(tx_data)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (tx_pos_ < tx_.size()) {
            size_t n = std::min(capacity, tx_.size() - tx_pos_);
            std::memcpy(buffer, tx_.data() + tx_pos_, n);
            tx_pos_ += n;
            return n;
        }
        return 0;
    }

    size_t write(const uint8_t* data, size_t length) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            rx_.insert(rx_.end(), data, data + length);
        }
        cv_.notify_all();
        return length;
    }

    void report_connect(bool ok) override {
        connected_ = ok;
    }

    bool connected() const { return connected_; }
    std::vector<uint8_t> received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return rx_;
    }

private:
    std::vector<uint8_t> tx_;
    size_t tx_pos_{0};
    bool connected_{false};
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<uint8_t> rx_;
};

}  // namespace

int main() {
    LocalTcpEchoServer tcp_echo(false);
    LocalUdpEchoServer udp_echo;

    auto [srv_priv, srv_pub] = make_wg_keypair();
    auto [cli_priv, cli_pub] = make_wg_keypair();
    auto [psk_raw, psk_unused] = make_wg_keypair();
    (void)psk_unused;

    Outbound server_outbound;
    Stats server_stats;

    WgInbound wg_server("wg-in", server_outbound, server_stats);
    assert(wg_server.add_user(WgPeerAccount{
        "alice@kerlico",
        cli_pub,
        psk_raw,
        {"10.66.0.2/32"},
    }));
    // Duplicate email or public key rejected.
    assert(!wg_server.add_user(WgPeerAccount{"alice@kerlico", psk_raw, "", {"10.66.0.3/32"}}));
    assert(!wg_server.add_user(WgPeerAccount{"dup@kerlico", cli_pub, "", {"10.66.0.4/32"}}));

    assert(wg_server.listen("127.0.0.1", 0, srv_priv, 1380));
    uint16_t wg_port = wg_server.bound_port();
    assert(wg_port > 0);

    // Set up DNS with a custom host entry to verify docs/project.md §4.4
    // domain resolution inside `make_wg_landing`.
    DnsConfig dns_cfg;
    dns_cfg.hosts["echo.wg.internal"] = {"127.0.0.1"};
    auto dns = std::make_shared<DnsResolver>(dns_cfg);

    WgLandingConfig land_cfg;
    land_cfg.address = "127.0.0.1";
    land_cfg.port = wg_port;
    land_cfg.private_key = cli_priv;
    land_cfg.peer_public_key = srv_pub;
    land_cfg.preshared_key = psk_raw;
    land_cfg.local_ipv4 = "10.66.0.2";
    land_cfg.mtu = 1380;
    land_cfg.dns = dns;

    auto land_fn = make_wg_landing(land_cfg);

    // 1a. End-to-end 32 KiB multi-MTU TCP stream relay + DNS resolution + clean FIN/EOF!
    std::vector<uint8_t> payload(32 * 1024);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFFu);
    }
    {
        auto tcp_stream = land_fn(Destination{"echo.wg.internal", tcp_echo.port(), Transport::Tcp});
        assert(tcp_stream != nullptr);
        assert(tcp_stream->write(payload.data(), payload.size()) == payload.size());
        std::vector<uint8_t> echoed(payload.size());
        size_t got = 0;
        while (got < echoed.size()) {
            size_t r = tcp_stream->read(echoed.data() + got, echoed.size() - got);
            assert(r > 0);
            got += r;
        }
        assert(echoed == payload);
    }
    // Give server_outbound a moment to flush final TCP stats after FIN.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    assert(server_stats.get("user>>>alice@kerlico>>>traffic>>>uplink") == payload.size());
    assert(server_stats.get("user>>>alice@kerlico>>>traffic>>>downlink") == payload.size());

    // 1b. End-to-end Outbound::dispatch(Landing) integration with `make_wg_landing`!
    {
        Outbound client_outbound;
        Stats client_stats;
        client_outbound.add_landing_endpoint({"wg-ep", land_fn});
        client_outbound.add_landing_policy({"wg-pol", {"wg-ep"}});
        client_outbound.set_default_landing_policy("wg-pol");

        std::vector<uint8_t> req = {'h', 'e', 'l', 'l', 'o', '-', 'l', 'a', 'n', 'd', 'i', 'n', 'g'};
        auto caller = std::make_shared<MemoryTcpCallerStream>(req);
        Handoff tcp_flow{
            "front",
            "front-user",
            Destination{"echo.wg.internal", tcp_echo.port(), Transport::Tcp},
            caller,
        };
        assert(client_outbound.dispatch(std::move(tcp_flow), {}, OutboundChoice::Landing,
                                        client_stats, std::nullopt));
        assert(caller->connected());
        assert(caller->received() == req);
    }

    // 2. End-to-end UDP datagram relay over the exact same shared WireGuard tunnel!
    auto udp_stream = land_fn(Destination{"echo.wg.internal", udp_echo.port(), Transport::Udp});
    assert(udp_stream != nullptr);
    for (int i = 0; i < 5; ++i) {
        std::string msg = "hello-wg-udp-" + std::to_string(i);
        assert(udp_stream->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) ==
               msg.size());
        uint8_t rbuf[512];
        size_t rn = udp_stream->read(rbuf, sizeof(rbuf));
        std::string expected = "echo:" + msg;
        assert(rn == expected.size());
        assert(std::memcmp(rbuf, expected.data(), rn) == 0);
    }
    udp_stream.reset();

    // 3. Unreachable TCP port on server side -> `report_connect(false)` -> inner RST|ACK -> nullptr!
    int closed_probe = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in csin{};
    csin.sin_family = AF_INET;
    ::inet_pton(AF_INET, "127.0.0.1", &csin.sin_addr);
    csin.sin_port = 0;
    assert(::bind(closed_probe, reinterpret_cast<sockaddr*>(&csin), sizeof(csin)) == 0);
    socklen_t clen = sizeof(csin);
    assert(::getsockname(closed_probe, reinterpret_cast<sockaddr*>(&csin), &clen) == 0);
    uint16_t closed_port = ntohs(csin.sin_port);
    ::close(closed_probe);

    auto refused_tcp = land_fn(Destination{"127.0.0.1", closed_port, Transport::Tcp});
    assert(refused_tcp == nullptr);

    // 4. ICMPv4 Echo Request over raw WireGuard session -> ICMPv4 Echo Reply!
    {
        auto [ping_priv_b64, ping_pub_b64] = make_wg_keypair();
        assert(wg_server.add_user(WgPeerAccount{
            "pinger@kerlico",
            ping_pub_b64,
            "",
            {"10.66.0.9/32"},
        }));

        int raw_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(raw_fd >= 0);
        timeval tv{2, 0};
        ::setsockopt(raw_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in srv_addr{};
        srv_addr.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &srv_addr.sin_addr);
        srv_addr.sin_port = htons(wg_port);

        wg::PrivateKey p_priv{*wg::parse_key_b64(ping_priv_b64)};
        wg::PublicKey s_pub{*wg::parse_key_b64(srv_pub)};
        wg::InitiatorHandshake hs{};
        auto init_pkt = wg::initiate_handshake(p_priv, s_pub, {}, 0x777, hs);
        assert(init_pkt.has_value());
        assert(::sendto(raw_fd, init_pkt->data(), init_pkt->size(), 0,
                        reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
               static_cast<ssize_t>(init_pkt->size()));

        uint8_t rbuf[512];
        ssize_t rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn == static_cast<ssize_t>(wg::kResponseSize));
        auto sess = wg::complete_handshake(hs, rbuf, static_cast<size_t>(rn));
        assert(sess.has_value());

        // Build IPv4 + ICMPv4 Echo Request (10.66.0.9 -> 10.66.0.1).
        std::vector<uint8_t> icmp_ip = {
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01,
            0x00, 0x00, 10,   66,   0,    9,    10,   66,   0,    1,
            0x08, 0x00, 0xf7, 0xfc, 0x00, 0x01, 0x00, 0x02};
        uint32_t ip_sum = 0;
        for (size_t i = 0; i < 20; i += 2) {
            ip_sum += (uint32_t(icmp_ip[i]) << 8) | icmp_ip[i + 1];
        }
        while (ip_sum >> 16) ip_sum = (ip_sum & 0xFFFFu) + (ip_sum >> 16);
        uint16_t ip_csum = static_cast<uint16_t>(~ip_sum & 0xFFFFu);
        icmp_ip[10] = static_cast<uint8_t>(ip_csum >> 8);
        icmp_ip[11] = static_cast<uint8_t>(ip_csum & 0xFFu);

        auto t4 = wg::seal_transport_packet(sess->peer_index, sess->keys,
                                            icmp_ip.data(), icmp_ip.size(), 1380);
        assert(t4.has_value());
        assert(::sendto(raw_fd, t4->data(), t4->size(), 0,
                        reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
               static_cast<ssize_t>(t4->size()));

        rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn >= static_cast<ssize_t>(wg::kMinTransportSize));
        wg::ReplayWindow rw{};
        std::vector<uint8_t> dec;
        assert(wg::open_transport_packet(sess->local_index, sess->keys, rw,
                                         rbuf, static_cast<size_t>(rn), dec));
        assert(dec.size() >= 28);
        assert(dec[9] == 1);   // ICMPv4
        assert(dec[20] == 0);  // Echo Reply (type 0)
        ::close(raw_fd);
        assert(wg_server.remove_user("pinger@kerlico"));
    }

    // 5. Unauthorized peer rejection!
    {
        auto [rogue_priv, rogue_pub] = make_wg_keypair();
        (void)rogue_pub;
        WgLandingConfig rogue_cfg = land_cfg;
        rogue_cfg.private_key = rogue_priv;
        rogue_cfg.preshared_key.clear();
        auto rogue_fn = make_wg_landing(rogue_cfg);
        assert(rogue_fn(Destination{"127.0.0.1", tcp_echo.port(), Transport::Tcp}) == nullptr);
    }

    // 6. Dynamic `remove_user` revokes existing peer immediately!
    assert(wg_server.remove_user("alice@kerlico"));
    assert(!wg_server.remove_user("alice@kerlico"));
    assert(land_fn(Destination{"127.0.0.1", tcp_echo.port(), Transport::Tcp}) == nullptr);

    // 7. IPv6 WireGuard UDP carrier + inner IPv6 TCP stream relay!
    {
        LocalTcpEchoServer tcp6_echo(true);
        auto [s6_priv, s6_pub] = make_wg_keypair();
        auto [c6_priv, c6_pub] = make_wg_keypair();

        WgInbound wg6("wg6-in", server_outbound, server_stats);
        assert(wg6.add_user(WgPeerAccount{"bob6@kerlico", c6_pub, "", {"fd00::2/128"}}));
        if (wg6.listen("::1", 0, s6_priv, 1380)) {
            WgLandingConfig cfg6;
            cfg6.address = "::1";
            cfg6.port = wg6.bound_port();
            cfg6.private_key = c6_priv;
            cfg6.peer_public_key = s6_pub;
            cfg6.local_ipv4.clear();
            cfg6.local_ipv6 = "fd00::2";
            cfg6.mtu = 1380;
            cfg6.reserved = {0x12, 0x34, 0x56};  // Wait: standard WG server expects [0,0,0], keep {0,0,0}
            cfg6.reserved = {0, 0, 0};

            auto fn6 = make_wg_landing(cfg6);
            auto s6 = fn6(Destination{"::1", tcp6_echo.port(), Transport::Tcp});
            assert(s6 != nullptr);
            std::string msg6 = "ipv6-over-wireguard-ok";
            assert(s6->write(reinterpret_cast<const uint8_t*>(msg6.data()), msg6.size()) ==
                   msg6.size());
            uint8_t buf6[128];
            size_t got6 = 0;
            while (got6 < msg6.size()) {
                size_t r = s6->read(buf6 + got6, msg6.size() - got6);
                assert(r > 0);
                got6 += r;
            }
            assert(std::memcmp(buf6, msg6.data(), msg6.size()) == 0);
        }
    }

    std::printf("wireguard inbound + landing end-to-end tests ok\n");
    return 0;
}
