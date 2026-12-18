#pragma once

/// The server process: loads a ServerConfig, owns the shared standalone
/// DnsResolver (+ optional DnsListener), Outbound, and Stats, and runs one
/// inbound node per config entry.

#include "config.hpp"
#include "../dns/dns.hpp"
#include "../outbound/outbound.hpp"

#include <functional>
#include <map>
#include <memory>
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

    // Installs the landing registry from config.
    void install_landings(const ServerConfig& config, std::string& error);

    // Installs standalone DNS resolver (+ optional listener) and per-node routes,
    // then runs every node. Returns false when any component fails to start.
    bool start(const ServerConfig& config, std::string& error);

    // Parses config text, installs DNS & landings, and starts all nodes.
    bool run(const std::string& config_text, std::string& error);

    Stats& stats() { return stats_; }
    Outbound& outbound() { return outbound_; }
    std::shared_ptr<DnsResolver> dns() const { return outbound_.dns(); }

private:
    Outbound outbound_;
    Stats stats_;
    std::unique_ptr<DnsListener> dns_listener_;
    std::map<std::string, InboundFactory> factories_;
    std::vector<std::unique_ptr<void, void (*)(void*)>> owned_nodes_;

public:
    template <typename T>
    void own_node(std::unique_ptr<T> node) {
        owned_nodes_.emplace_back(node.release(), [](void* raw) { delete static_cast<T*>(raw); });
    }
};

}  // namespace kerlico
