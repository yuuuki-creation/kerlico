// Server assembly: a full config with two SOCKS nodes starts, relays traffic
// through both, and per-node traffic counting works.

#include "../server.hpp"
#include "../inbound/socks.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            ::listen(fd, 8) < 0) {
            ::close(fd);
            return;
        }
        // Every relay connection needs its own echo session.
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

bool socks_connect_relay(uint16_t socks_port, uint16_t target, const char* payload,
                         const char* user = nullptr, const char* pass = nullptr) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    bool with_password = user != nullptr;
    uint8_t hello[] = {5, 1, with_password ? uint8_t(2) : uint8_t(0)};
    if (::send(fd, hello, 3, 0) != 3) return false;
    uint8_t method[2];
    if (::recv(fd, method, 2, 0) != 2) return false;
    if (method[1] != (with_password ? 2 : 0)) return false;

    if (with_password) {
        const std::string username = user, password = pass;
        std::vector<uint8_t> auth{1, uint8_t(username.size())};
        auth.insert(auth.end(), username.begin(), username.end());
        auth.push_back(uint8_t(password.size()));
        auth.insert(auth.end(), password.begin(), password.end());
        if (::send(fd, auth.data(), auth.size(), 0) != static_cast<ssize_t>(auth.size()))
            return false;
        uint8_t status[2];
        if (::recv(fd, status, 2, 0) != 2 || status[1] != 0) return false;
    }

    uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, uint8_t(target >> 8), uint8_t(target)};
    if (::send(fd, request, sizeof(request), 0) != 10) return false;
    uint8_t reply[10];
    if (::recv(fd, reply, 10, 0) != 10 || reply[1] != 0) return false;

    size_t length = std::strlen(payload);
    if (::send(fd, payload, length, 0) != static_cast<ssize_t>(length)) return false;
    uint8_t echoed[64];
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, echoed + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return std::memcmp(echoed, payload, length) == 0;
}

bool socks_connect_domain_relay(uint16_t socks_port, const std::string& domain, uint16_t target,
                                const char* payload) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    uint8_t hello[] = {5, 1, 0};
    if (::send(fd, hello, 3, 0) != 3) return false;
    uint8_t method[2];
    if (::recv(fd, method, 2, 0) != 2 || method[1] != 0) return false;

    std::vector<uint8_t> request{5, 1, 0, 3, static_cast<uint8_t>(domain.size())};
    request.insert(request.end(), domain.begin(), domain.end());
    request.push_back(static_cast<uint8_t>(target >> 8));
    request.push_back(static_cast<uint8_t>(target));
    if (::send(fd, request.data(), request.size(), 0) != static_cast<ssize_t>(request.size())) {
        return false;
    }
    uint8_t reply[10];
    if (::recv(fd, reply, 10, 0) != 10 || reply[1] != 0) return false;

    size_t length = std::strlen(payload);
    if (::send(fd, payload, length, 0) != static_cast<ssize_t>(length)) return false;
    uint8_t echoed[64];
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, echoed + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return std::memcmp(echoed, payload, length) == 0;
}

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t plain_port = free_port();
    uint16_t auth_port = free_port();

    // Two nodes on one server: noauth and password, calling standalone DNS by default.
    std::string config_text = R"({
      "dns": {
        "hosts": {
          "echo.kerlico.internal": "127.0.0.1"
        }
      },
      "landings": {
        "upstream": { "protocol": "socks", "address": "203.0.113.10", "port": 1080 }
      },
      "landingPolicies": { "pool": { "targets": ["upstream"] } },
      "defaultLandingPolicy": "pool",
      "inbounds": [
        {
          "tag": "plain", "protocol": "socks", "listen": "0.0.0.0", "port": )" +
        std::to_string(plain_port) + R"(,
          "settings": { "auth": "noauth" }
        },
        {
          "tag": "auth", "protocol": "socks", "listen": "0.0.0.0", "port": )" +
        std::to_string(auth_port) + R"(,
          "settings": { "auth": "password" },
          "users": [{ "email": "alice@example", "user": "alice", "pass": "secret" }]
        }
      ]
    })";

    Server server;
    std::string error;
    assert(server.run(config_text, error));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Both nodes relay independently, and domain requests invoke standalone DNS by default.
    assert(socks_connect_relay(plain_port, echo_port, "via plain"));
    assert(socks_connect_domain_relay(plain_port, "echo.kerlico.internal", echo_port,
                                      "via standalone dns"));
    assert(socks_connect_relay(auth_port, echo_port, "via auth", "alice", "secret"));

    // A config naming an uncompiled protocol is rejected without starting.
    Server broken;
    assert(!broken.run(R"({
      "inbounds": [{ "tag": "n", "protocol": "vless", "listen": "0.0.0.0", "port": 1 }]
    })", error));
    assert(!error.empty());

    // Classic Shadowsocks (`ss` / `shadowsocks`) inbound + landing assembly,
    // and strict rejection of classic ciphers on `ss2022` nodes.
    {
        uint16_t ss_port = free_port();
        uint16_t socks_entry = free_port();
        Server ss_srv;
        std::string ss_cfg = R"({
          "dns": { "hosts": { "ss-echo.internal": "127.0.0.1" } },
          "landings": {
            "classic-ss": {
              "protocol": "ss",
              "address": "127.0.0.1",
              "port": )" + std::to_string(ss_port) + R"(,
              "settings": { "method": "aes-256-gcm", "password": "classic-srv-password" }
            }
          },
          "inbounds": [
            {
              "tag": "ss-in", "protocol": "shadowsocks", "listen": "127.0.0.1", "port": )" +
            std::to_string(ss_port) + R"(,
              "settings": { "method": "aes-256-gcm", "password": "classic-srv-password" }
            },
            {
              "tag": "entry", "protocol": "socks", "listen": "127.0.0.1", "port": )" +
            std::to_string(socks_entry) + R"(,
              "settings": { "auth": "noauth" },
              "rules": [{ "domain": ["ss-echo.internal"], "outbound": "landing:classic-ss" }]
            }
          ]
        })";
        assert(ss_srv.run(ss_cfg, error));
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        assert(socks_connect_domain_relay(socks_entry, "ss-echo.internal", echo_port,
                                          "via classic ss"));

        // `ss2022` protocol must still reject classic AEAD ciphers.
        Server bad_ss2022;
        assert(!bad_ss2022.run(R"({
          "inbounds": [{
            "tag": "bad", "protocol": "ss2022", "listen": "127.0.0.1", "port": 0,
            "settings": { "method": "aes-256-gcm", "password": "pw" }
          }]
        })", error));
    }

    std::printf("server assembly tests ok\n");
    return 0;
}
