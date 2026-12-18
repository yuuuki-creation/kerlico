#include "server.hpp"

#include "../inbound/socks.hpp"

#include <nlohmann/json.hpp>

namespace kerlico {

namespace {

using json = nlohmann::json;

// The SOCKS5 inbound bound to one node config. Owns its SocksInbound for as
// long as the server lives.
class SocksNode {
public:
    static bool create(const NodeConfig& node, Outbound& outbound, Stats& stats,
                       std::vector<std::unique_ptr<SocksNode>>& alive) {
        json settings = json::parse(node.settings_json, nullptr, false);
        bool password =
            settings.is_object() && settings.value("auth", std::string()) == "password";

        auto inbound = std::make_unique<SocksInbound>(node.tag, outbound, stats, password);

        // Accounts: {email, user, pass} entries from the users array.
        if (!node.accounts_json.empty()) {
            json users = json::parse(node.accounts_json, nullptr, false);
            if (users.is_array()) {
                for (const auto& user : users) {
                    SocksAccount account;
                    account.email = user.value("email", std::string());
                    account.user = user.value("user", std::string());
                    account.pass = user.value("pass", std::string());
                    if (account.email.empty() || account.user.empty() || account.pass.empty()) {
                        continue;  // malformed entries were rejected at parse
                    }
                    inbound->add_user(account);
                }
            }
        }

        if (!inbound->listen(node.listen, node.port)) {
            return false;
        }
        alive.push_back(std::make_unique<SocksNode>(std::move(inbound)));
        return true;
    }

    explicit SocksNode(std::unique_ptr<SocksInbound> inbound) : inbound_(std::move(inbound)) {}

private:
    std::unique_ptr<SocksInbound> inbound_;
};

}  // namespace

Server::Server() = default;

void Server::register_inbound(const std::string& protocol, InboundFactory factory) {
    factories_[protocol] = std::move(factory);
}

void Server::install_landings(const ServerConfig& config, std::string& error) {
    // Named endpoints. The dial function is protocol-specific; the baseline
    // accepts the SOCKS landing (a client connection to a remote SOCKS5
    // server) — other protocols register through the same path as they are
    // ported. Unknown protocols are rejected so a config never silently
    // loses an endpoint.
    for (const auto& endpoint : config.landing_endpoints) {
        if (endpoint.protocol != "socks") {
            error = "landing protocol not compiled: " + endpoint.protocol;
            return;
        }
    }
}

bool Server::start(const ServerConfig& config, std::string& error) {
    for (const auto& node : config.nodes) {
        auto factory = factories_.find(node.protocol);
        if (factory == factories_.end()) {
            error = "protocol not compiled: " + node.protocol;
            return false;
        }
        if (!factory->second(node, outbound_, stats_)) {
            error = "node " + node.tag + " failed to start";
            return false;
        }
    }
    return true;
}

bool Server::run(const std::string& config_text, std::string& error) {
    auto config = ServerConfig::parse(config_text, error);
    if (!config.has_value()) return false;

    install_landings(*config, error);
    if (!error.empty()) return false;

    // The built-in SOCKS5 inbound; other protocols register the same way as
    // they are ported. Nodes live as long as this Server instance.
    register_inbound("socks", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        std::vector<std::unique_ptr<SocksNode>> created;
        if (!SocksNode::create(node, outbound, stats, created)) return false;
        for (auto& handle : created) own_node(std::move(handle));
        return true;
    });

    return start(*config, error);
}

}  // namespace kerlico
