#pragma once

/// gRPC management API over cleartext HTTP/2 + HPACK (docs/project.md §4.5).
/// Exposes strictly three methods:
///   - /kerlico.Users/Add
///   - /kerlico.Users/Remove
///   - /kerlico.Stats/Get
/// Cannot modify landings, rules, DNS, or nodes, and never exposes credentials.

#include "../core/domain.hpp"
#include "../outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace kerlico {

struct ApiConfig {
    std::string listen{"127.0.0.1"};
    uint16_t port{0};
};

using UserAddHandler = std::function<bool(const std::string& tag, const std::string& email,
                                          const Settings& settings)>;
using UserRemoveHandler = std::function<bool(const std::string& tag, const std::string& email)>;

class GrpcApiServer {
public:
    GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove);
    ~GrpcApiServer();

    bool start(const std::string& address, uint16_t port);
    void stop();
    uint16_t bound_port() const { return bound_port_; }

private:
    void accept_loop();
    void serve_connection(int fd);

    Stats& stats_;
    UserAddHandler on_add_;
    UserRemoveHandler on_remove_;
    int listen_fd_{-1};
    uint16_t bound_port_{0};
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
};

}  // namespace kerlico
