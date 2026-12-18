#pragma once

/// The server process: loads a ServerConfig, owns the shared standalone
/// DnsResolver (+ optional DnsListener), Outbound, Stats, and optional gRPC
/// management API, and runs one inbound node per config entry.

#include "api.hpp"
#include "config.hpp"
#include "../dns/dns.hpp"
#include "../outbound/outbound.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace kerlico {

class SocksInbound;

using InboundFactory = std::function<bool(const NodeConfig&, Outbound&, Stats&)>;

class Server {
public:
    Server();
    ~Server();

    // Registers the protocol implementations the process supports.
    void register_inbound(const std::string& protocol, InboundFactory factory);

    // Registers dynamic user management hooks for a started node.
    void register_user_ops(
        const std::string& node_tag,
        std::function<bool(const std::string& email, const Settings& settings)> add_fn,
        std::function<bool(const std::string& email)> remove_fn);

    bool add_user(const std::string& node_tag, const std::string& email, const Settings& settings);
    bool remove_user(const std::string& node_tag, const std::string& email);

    // Installs the landing registry from config.
    void install_landings(const ServerConfig& config, std::string& error);

    // Installs standalone DNS resolver (+ optional listener), gRPC API, and
    // per-node routes, then runs every node.
    bool start(const ServerConfig& config, std::string& error);

    // Parses config text, installs DNS & landings, and starts all nodes.
    bool run(const std::string& config_text, std::string& error);

    Stats& stats() { return stats_; }
    Outbound& outbound() { return outbound_; }
    std::shared_ptr<DnsResolver> dns() const { return outbound_.dns(); }
    uint16_t api_bound_port() const { return api_server_ ? api_server_->bound_port() : 0; }

private:
    struct NodeUserOps {
        std::function<bool(const std::string& email, const Settings& settings)> add;
        std::function<bool(const std::string& email)> remove;
    };

    Outbound outbound_;
    Stats stats_;
    std::unique_ptr<DnsListener> dns_listener_;
    std::unique_ptr<GrpcApiServer> api_server_;
    std::map<std::string, InboundFactory> factories_;
    std::mutex user_ops_mutex_;
    std::map<std::string, NodeUserOps> user_ops_;
    std::vector<std::unique_ptr<void, void (*)(void*)>> owned_nodes_;

public:
    template <typename T>
    void own_node(std::unique_ptr<T> node) {
        owned_nodes_.emplace_back(node.release(), [](void* raw) { delete static_cast<T*>(raw); });
    }
};

}  // namespace kerlico
