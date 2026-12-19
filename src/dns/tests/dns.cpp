#include "../dns.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

// Minimal mock DNS server supporting UDP (optional TC=1 truncation) and TCP.
struct MockUpstream {
    int udp_fd{-1};
    int tcp_fd{-1};
    uint16_t port{0};
    std::atomic<bool> stop{false};
    std::atomic<int> udp_queries{0};
    std::atomic<int> tcp_queries{0};
    bool force_udp_tc{false};
    std::thread udp_th;
    std::thread tcp_th;

    static std::vector<uint8_t> build_mock_reply(const uint8_t* req, size_t len, bool truncate) {
        assert(len >= 12);
        // Find end of first question.
        size_t pos = 12;
        while (pos < len && req[pos] != 0) {
            pos += 1 + req[pos];
        }
        assert(pos + 5 <= len);
        uint16_t qtype = static_cast<uint16_t>((uint16_t(req[pos + 1]) << 8) | req[pos + 2]);
        size_t qend = pos + 5;

        std::vector<uint8_t> resp;
        resp.push_back(req[0]);
        resp.push_back(req[1]);
        uint16_t flags = truncate ? 0x8380 : 0x8180;
        if (truncate) flags = 0x8380 & ~0x000Fu;  // QR=1, RD=1, TC=1, RA=1, RCODE=0
        resp.push_back(static_cast<uint8_t>(flags >> 8));
        resp.push_back(static_cast<uint8_t>(flags & 0xFF));
        resp.push_back(0);
        resp.push_back(1);  // QDCOUNT = 1
        if (truncate) {
            resp.insert(resp.end(), {0, 0, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            return resp;
        }

        if (qtype == dns_wire::kTypeA) {
            // Answer with CNAME -> real.mock.test + A 203.0.113.42
            resp.insert(resp.end(), {0, 2, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            // RR1: CNAME real.mock.test
            const uint8_t cname_rdata[] = {4, 'r', 'e', 'a', 'l', 4, 'm', 'o',
                                           'c', 'k', 4, 't', 'e', 's', 't', 0};
            size_t cname_pos = resp.size() + 12;
            resp.insert(resp.end(), {0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0,
                                     static_cast<uint8_t>(sizeof(cname_rdata))});
            resp.insert(resp.end(), cname_rdata, cname_rdata + sizeof(cname_rdata));
            // RR2: A 203.0.113.42 referencing cname_rdata via compression pointer
            resp.push_back(0xC0);
            resp.push_back(static_cast<uint8_t>(cname_pos));
            resp.insert(resp.end(), {0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 42});
        } else if (qtype == dns_wire::kTypeAAAA) {
            resp.insert(resp.end(), {0, 1, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
            resp.insert(resp.end(), {0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16});
            in6_addr a6{};
            ::inet_pton(AF_INET6, "2001:db8::42", &a6);
            resp.insert(resp.end(), a6.s6_addr, a6.s6_addr + 16);
        } else {
            resp.insert(resp.end(), {0, 0, 0, 0, 0, 0});
            resp.insert(resp.end(), req + 12, req + qend);
        }
        return resp;
    }

    void start(bool truncate_udp = false) {
        force_udp_tc = truncate_udp;
        udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        ::setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        assert(::bind(udp_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t alen = sizeof(addr);
        assert(::getsockname(udp_fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
        port = ntohs(addr.sin_port);
        assert(::bind(tcp_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(::listen(tcp_fd, 8) == 0);

        udp_th = std::thread([this]() {
            uint8_t buf[2048];
            while (!stop.load()) {
                pollfd pfd{udp_fd, POLLIN, 0};
                if (::poll(&pfd, 1, 100) <= 0) continue;
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                ssize_t n = ::recvfrom(udp_fd, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n <= 0) continue;
                udp_queries.fetch_add(1);
                auto reply = build_mock_reply(buf, static_cast<size_t>(n), force_udp_tc);
                ::sendto(udp_fd, reply.data(), reply.size(), 0,
                         reinterpret_cast<const sockaddr*>(&peer), plen);
            }
        });

        tcp_th = std::thread([this]() {
            while (!stop.load()) {
                pollfd pfd{tcp_fd, POLLIN, 0};
                if (::poll(&pfd, 1, 100) <= 0) continue;
                int c = ::accept(tcp_fd, nullptr, nullptr);
                if (c < 0) continue;
                uint8_t hdr[2];
                if (::recv(c, hdr, 2, MSG_WAITALL) == 2) {
                    uint16_t qlen = static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | hdr[1]);
                    std::vector<uint8_t> q(qlen);
                    if (::recv(c, q.data(), qlen, MSG_WAITALL) == qlen) {
                        tcp_queries.fetch_add(1);
                        auto reply = build_mock_reply(q.data(), q.size(), false);
                        uint8_t rhdr[2] = {static_cast<uint8_t>(reply.size() >> 8),
                                           static_cast<uint8_t>(reply.size() & 0xFF)};
                        ::send(c, rhdr, 2, 0);
                        ::send(c, reply.data(), reply.size(), 0);
                    }
                }
                ::close(c);
            }
        });
    }

    ~MockUpstream() {
        stop.store(true);
        if (udp_fd >= 0) {
            ::shutdown(udp_fd, SHUT_RDWR);
            ::close(udp_fd);
        }
        if (tcp_fd >= 0) {
            ::shutdown(tcp_fd, SHUT_RDWR);
            ::close(tcp_fd);
        }
        if (udp_th.joinable()) udp_th.join();
        if (tcp_th.joinable()) tcp_th.join();
    }
};

}  // namespace

int main() {
    std::string error;

    // 1. Baseline hosts + config validation.
    auto config = DnsConfig::parse(R"({
      "queryStrategy": "UseIP",
      "hosts": { "local.test": ["10.1.2.3", "fd00::1"], "alias.test": "192.0.2.9" },
      "servers": [ { "address": "1.1.1.1", "port": 53, "outbound": "default" } ]
    })", error);
    assert(config.has_value());
    auto addresses = config->lookup("local.test");
    assert(addresses.size() == 2 && addresses[0] == "10.1.2.3" && addresses[1] == "fd00::1");
    assert(config->lookup("Alias.Test.")[0] == "192.0.2.9");
    assert(config->lookup("127.0.0.1")[0] == "127.0.0.1");
    assert(!config->lookup("localhost").empty());

    assert(!DnsConfig::parse(R"({ "hosts": { "x.test": "not-an-ip" } })", error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "1.1.1.1", "port": 0 } ] })",
                             error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "name.test", "port": 53 } ] })",
                             error).has_value());
    assert(!DnsConfig::parse(R"({ "listen": "127.0.0.1", "port": 0 })", error).has_value());
    assert(!DnsConfig::parse(R"({ "queryStrategy": "Invalid" })", error).has_value());

    // 2. Malformed compression pointer loop rejection.
    {
        // Self-pointing compression pointer at offset 12 (0xC0 0x0C).
        const uint8_t loop_pkt[] = {0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
                                    0x00, 0x01, 0x00, 0x01};
        assert(!dns_wire::parse_response(loop_pkt, sizeof(loop_pkt), 1, "a.test",
                                         dns_wire::kTypeA).has_value());
    }

    // 3. Wire UDP upstream + CNAME chain + QueryStrategy + TTL cache.
    {
        MockUpstream mock;
        mock.start(/*truncate_udp=*/false);

        auto cfg = DnsConfig::parse(
            R"({ "queryStrategy": "UseIP", "servers": [{ "address": "127.0.0.1", "port": )" +
                std::to_string(mock.port) + R"( }] })",
            error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        auto res = resolver.resolve("app.mock.test");
        assert(res.v4.size() == 1 && res.v4[0] == "203.0.113.42");
        assert(res.v6.size() == 1 && res.v6[0] == "2001:db8::42");
        int first_count = mock.udp_queries.load();
        assert(first_count == 2);

        // Second resolve hits TTL cache without new upstream packets.
        auto cached = resolver.resolve("APP.MOCK.TEST.");
        assert(cached.v4 == res.v4 && cached.v6 == res.v6);
        assert(mock.udp_queries.load() == first_count);

        // Strategy override UseIPv4 only returns A.
        auto v4_only = resolver.resolve("app.mock.test", QueryStrategy::UseIPv4);
        assert(v4_only.v4.size() == 1 && v4_only.v6.empty());
    }

    // 4. Truncated UDP response (TC=1) automatically retries over TCP.
    {
        MockUpstream mock;
        mock.start(/*truncate_udp=*/true);

        auto cfg = DnsConfig::parse(
            R"({ "queryStrategy": "UseIPv4", "servers": [{ "address": "127.0.0.1", "port": )" +
                std::to_string(mock.port) + R"( }] })",
            error);
        assert(cfg.has_value());
        DnsResolver resolver(*cfg);
        auto res = resolver.resolve("tc.mock.test");
        assert(res.v4.size() == 1 && res.v4[0] == "203.0.113.42");
        assert(mock.udp_queries.load() == 1);
        assert(mock.tcp_queries.load() == 1);
    }

    // 5. FakeDNS pool + DnsListener answering UDP and TCP queries.
    {
        auto cfg = DnsConfig::parse(R"({
          "fakedns": true,
          "hosts": { "static.test": "10.0.0.9" }
        })", error);
        assert(cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*cfg);
        DnsListener listener(resolver);
        assert(listener.start("127.0.0.1", 0));
        uint16_t lport = listener.bound_udp_port();
        assert(lport != 0 && listener.bound_tcp_port() == lport);

        auto q4 = dns_wire::build_query(0x1234, "video.example.com", dns_wire::kTypeA);
        assert(q4.has_value());
        auto r4 = dns_wire::native_exchange("127.0.0.1", lport, Transport::Udp, q4->data(),
                                            q4->size());
        assert(r4.has_value());
        auto p4 = dns_wire::parse_response(r4->data(), r4->size(), 0x1234, "video.example.com",
                                           dns_wire::kTypeA);
        assert(p4.has_value() && p4->addresses.size() == 1);
        std::string fake_ip = p4->addresses[0];
        assert(fake_ip.rfind("198.18.", 0) == 0);
        assert(resolver->restore_fake_ip(fake_ip) == std::string("video.example.com"));

        // TCP query returns the same deterministic FakeDNS address.
        auto r4_tcp = dns_wire::native_exchange("127.0.0.1", lport, Transport::Tcp, q4->data(),
                                                q4->size());
        assert(r4_tcp.has_value());
        auto p4_tcp = dns_wire::parse_response(r4_tcp->data(), r4_tcp->size(), 0x1234,
                                               "video.example.com", dns_wire::kTypeA);
        assert(p4_tcp.has_value() && p4_tcp->addresses.size() == 1 &&
               p4_tcp->addresses[0] == fake_ip);

        // IPv6 FakeDNS allocation + case-insensitive / non-canonical IPv6 restore + fast-path rejects.
        std::string fake_v6 = resolver->fake_pool().allocate_v6("v6.example.com.");
        assert(fake_v6.rfind("fc00::", 0) == 0);
        assert(resolver->restore_fake_ip(fake_v6) == std::string("v6.example.com"));
        assert(resolver->restore_fake_ip("FC00:0000:0000:0000:0000:0000:0000:0001") ==
               std::string("v6.example.com"));
        assert(!resolver->restore_fake_ip("www.example.com").has_value());
        assert(!resolver->restore_fake_ip("facebook.com").has_value());
        assert(!resolver->restore_fake_ip("fcdn.example.net").has_value());
        assert(!resolver->restore_fake_ip("198.17.255.255").has_value());
        assert(!resolver->restore_fake_ip("198.20.0.1").has_value());
        assert(!resolver->restore_fake_ip("fd00::1").has_value());
        assert(!resolver->restore_fake_ip("fc00:4000::1").has_value());

        listener.stop();
    }

    std::printf("dns tests ok\n");
    return 0;
}
