#pragma once

/// The server process: loads a ServerConfig, owns the shared Outbound and
/// Stats, and runs one inbound node per config entry. Nodes register a
/// factory so new protocols plug in without the server knowing them.

#include "config.hpp"
#include "../outbound/outbound.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace kerlico {

class SocksInbound;

/// Creates an inbound node for `protocol`. The factory receives the node's
/// settings as JSON text plus its accounts; it returns a handle the server
/// only knows how to stop. Register one per protocol id.
using InboundFactory = std::function<bool(const NodeConfig&, Outbound&, Stats&)>;

class Server {
public:
    Server();

    // Registers the protocol implementations the process supports.
    void register_inbound(const std::string& protocol, InboundFactory factory);

    // Installs the landing registry from config (endpoints need protocol
    // landing support to be registered first).
    void install_landings(const ServerConfig& config, std::string& error);

    // Runs every node. Returns false when a node fails to start.
    bool start(const ServerConfig& config, std::string& error);

    // Parses config text, installs landings, and starts all nodes.
    bool run(const std::string& config_text, std::string& error);

    Stats& stats() { return stats_; }
    Outbound& outbound() { return outbound_; }

private:
    Outbound outbound_;
    Stats stats_;
    std::map<std::string, InboundFactory> factories_;
    // Started inbound nodes, owned for the server's lifetime (type-erased).
    std::vector<std::unique_ptr<void, void (*)(void*)>> owned_nodes_;

public:
    // Adopts a started node so it lives as long as the server.
    template <typename T>
    void own_node(std::unique_ptr<T> node) {
        owned_nodes_.emplace_back(node.release(), [](void* raw) { delete static_cast<T*>(raw); });
    }
};

}  // namespace kerlico
