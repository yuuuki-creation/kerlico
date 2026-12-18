#include "server.hpp"

#include "../inbound/socks.hpp"
#include "../protocols/ss2022/inbound.hpp"
#include "../protocols/anytls/anytls.hpp"
#include "../protocols/mieru/inbound.hpp"
#include "../protocols/hy2/hy2.hpp"
#include "../protocols/vless/inbound.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <sstream>

namespace kerlico {

namespace {

using json = nlohmann::json;

std::string load_pem_or_file(const std::string& text) {
    if (text.empty() || text.find("-----BEGIN") != std::string::npos) {
        return text;
    }
    std::ifstream in(text, std::ios::binary);
    if (!in) return text;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string setting_of(const Settings& s, const char* key, const char* alt_key = nullptr) {
    if (auto it = s.find(key); it != s.end()) return it->second;
    if (alt_key != nullptr) {
        if (auto it = s.find(alt_key); it != s.end()) return it->second;
    }
    return {};
}

class SocksNode {
public:
    static std::unique_ptr<SocksNode> create(const NodeConfig& node, Outbound& outbound,
                                             Stats& stats, bool& is_password) {
        json settings = json::parse(node.settings_json, nullptr, false);
        is_password =
            settings.is_object() && settings.value("auth", std::string()) == "password";

        auto inbound = std::make_unique<SocksInbound>(node.tag, outbound, stats, is_password);

        if (!node.accounts_json.empty()) {
            json users = json::parse(node.accounts_json, nullptr, false);
            if (users.is_array()) {
                for (const auto& user : users) {
                    SocksAccount account;
                    account.email = user.value("email", std::string());
                    account.user = user.value("user", std::string());
                    account.pass = user.value("pass", std::string());
                    if (account.email.empty() || account.user.empty() || account.pass.empty()) {
                        continue;
                    }
                    inbound->add_user(account);
                }
            }
        }

        if (!inbound->listen(node.listen, node.port)) {
            return nullptr;
        }
        return std::make_unique<SocksNode>(std::move(inbound));
    }

    explicit SocksNode(std::unique_ptr<SocksInbound> inbound) : inbound_(std::move(inbound)) {}

    SocksInbound* raw() { return inbound_.get(); }

private:
    std::unique_ptr<SocksInbound> inbound_;
};

std::string protocol_setting(const NodeConfig& node, const char* key) {
    json settings = json::parse(node.settings_json, nullptr, false);
    if (!settings.is_object()) return {};
    auto it = settings.find(key);
    if (it == settings.end() || !it->is_string()) return {};
    return it->get<std::string>();
}

struct ProtocolAccount {
    std::string email;
    std::string password;
    json fields;
};

std::vector<ProtocolAccount> protocol_accounts(const NodeConfig& node) {
    std::vector<ProtocolAccount> accounts;
    if (node.accounts_json.empty()) return accounts;
    json users = json::parse(node.accounts_json, nullptr, false);
    if (!users.is_array()) return accounts;
    for (const auto& user : users) {
        if (!user.is_object()) continue;
        ProtocolAccount account;
        account.email = user.value("email", std::string());
        if (auto it = user.find("password"); it != user.end() && it->is_string()) {
            account.password = it->get<std::string>();
        }
        account.fields = user;
        accounts.push_back(std::move(account));
    }
    return accounts;
}

std::string account_user_key(const ProtocolAccount& account, const char* key) {
    auto it = account.fields.find(key);
    if (it == account.fields.end() || !it->is_string()) return {};
    return it->get<std::string>();
}

std::vector<std::string> split_list(const std::string& text) {
    std::vector<std::string> out;
    std::string current;
    for (char c : text) {
        if (c == ',') {
            if (!current.empty()) out.push_back(std::move(current));
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    if (!current.empty()) out.push_back(std::move(current));
    return out;
}

std::optional<std::array<uint8_t, 8>> parse_short_id_hex(const std::string& text) {
    if (text.size() != 16) return std::nullopt;
    std::array<uint8_t, 8> out{};
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 8; ++i) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = uint8_t((hi << 4) | lo);
    }
    return out;
}

}  // namespace

Server::Server() = default;
Server::~Server() = default;

void Server::register_inbound(const std::string& protocol, InboundFactory factory) {
    factories_[protocol] = std::move(factory);
}

void Server::register_user_ops(
    const std::string& node_tag,
    std::function<bool(const std::string& email, const Settings& settings)> add_fn,
    std::function<bool(const std::string& email)> remove_fn) {
    std::lock_guard<std::mutex> lock(user_ops_mutex_);
    user_ops_[node_tag] = NodeUserOps{std::move(add_fn), std::move(remove_fn)};
}

bool Server::add_user(const std::string& node_tag, const std::string& email,
                      const Settings& settings) {
    if (node_tag.empty() || email.empty() || email.find('>') != std::string::npos) return false;
    std::function<bool(const std::string&, const Settings&)> fn;
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        auto it = user_ops_.find(node_tag);
        if (it == user_ops_.end()) return false;
        fn = it->second.add;
    }
    return fn && fn(email, settings);
}

bool Server::remove_user(const std::string& node_tag, const std::string& email) {
    if (node_tag.empty() || email.empty()) return false;
    std::function<bool(const std::string&)> fn;
    {
        std::lock_guard<std::mutex> lock(user_ops_mutex_);
        auto it = user_ops_.find(node_tag);
        if (it == user_ops_.end()) return false;
        fn = it->second.remove;
    }
    return fn && fn(email);
}

void Server::install_landings(const ServerConfig& config, std::string& error) {
    for (const auto& endpoint : config.landing_endpoints) {
        if (endpoint.protocol != "socks") {
            error = "landing protocol not compiled: " + endpoint.protocol;
            return;
        }
    }
    for (const auto& policy : config.landing_policies) {
        outbound_.add_landing_policy({policy.name, policy.targets});
    }
    if (config.default_landing_policy.has_value()) {
        outbound_.set_default_landing_policy(*config.default_landing_policy);
    }
}

bool Server::start(const ServerConfig& config, std::string& error) {
    // 1. Install standalone DNS module (invoked by default across all nodes).
    auto resolver = std::make_shared<DnsResolver>(config.dns);
    outbound_.set_dns(resolver);
    if (config.dns.listen.has_value()) {
        auto listener = std::make_unique<DnsListener>(resolver);
        uint16_t lport = config.dns.listen_port.value_or(53);
        if (!listener->start(*config.dns.listen, lport)) {
            error = "dns listener failed to bind " + *config.dns.listen + ":" +
                    std::to_string(lport);
            return false;
        }
        dns_listener_ = std::move(listener);
    }

    // 2. Register per-node routing & default DNS invocation before starting nodes.
    for (const auto& node : config.nodes) {
        NodeRoute route;
        route.rules = node.rules;
        route.default_choice = node.outbound_choice;
        route.landing_policy = node.landing_policy;
        route.sniff = node.sniff;
        if (node.dns.has_value()) {
            route.dns = std::make_shared<DnsResolver>(*node.dns);
        } else {
            route.dns = resolver;
        }
        outbound_.set_node_route(node.tag, std::move(route));
    }

    // 3. Start inbound nodes.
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

    // 4. Start optional gRPC management API over HTTP/2.
    if (config.api.has_value()) {
        auto api = std::make_unique<GrpcApiServer>(
            stats_,
            [this](const std::string& tag, const std::string& email, const Settings& s) {
                return this->add_user(tag, email, s);
            },
            [this](const std::string& tag, const std::string& email) {
                return this->remove_user(tag, email);
            });
        if (!api->start(config.api->listen, config.api->port)) {
            error = "api failed to bind " + config.api->listen + ":" +
                    std::to_string(config.api->port);
            return false;
        }
        api_server_ = std::move(api);
    }

    return true;
}

bool Server::run(const std::string& config_text, std::string& error) {
    auto config = ServerConfig::parse(config_text, error);
    if (!config.has_value()) return false;

    install_landings(*config, error);
    if (!error.empty()) return false;

    register_inbound("socks", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        bool is_password = false;
        auto created = SocksNode::create(node, outbound, stats, is_password);
        if (!created) return false;
        SocksInbound* ptr = created->raw();
        if (is_password) {
            register_user_ops(
                node.tag,
                [ptr](const std::string& email, const Settings& s) {
                    std::string u = setting_of(s, "user", "username");
                    std::string p = setting_of(s, "pass", "password");
                    if (u.empty() || p.empty()) return false;
                    ptr->add_user(SocksAccount{email, std::move(u), std::move(p)});
                    return true;
                },
                [ptr](const std::string& email) { return ptr->remove_user(email); });
        }
        own_node(std::move(created));
        return true;
    });

    register_inbound("ss2022", [this](const NodeConfig& node, Outbound& outbound,
                                      Stats& stats) {
        auto inbound = std::make_unique<Ss2022Inbound>(node.tag, outbound, stats,
                                                       protocol_setting(node, "method"));
        for (const auto& account : protocol_accounts(node)) {
            std::string pw = account.password.empty() ? account_user_key(account, "key")
                                                      : account.password;
            inbound->add_user({account.email, pw});
        }
        if (!inbound->listen(node.listen, node.port)) return false;
        Ss2022Inbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& s) {
                std::string pw = setting_of(s, "password", "key");
                return ptr->add_user({email, pw});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    register_inbound("anytls", [this](const NodeConfig& node, Outbound& outbound,
                                      Stats& stats) {
        auto cert = load_pem_or_file(protocol_setting(node, "certificate"));
        auto key = load_pem_or_file(protocol_setting(node, "privateKey"));
        if (cert.empty() || key.empty()) return false;
        auto inbound = std::make_unique<AnyTlsInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            inbound->add_user({account.email, account.password});
        }
        if (!inbound->listen(node.listen, node.port, cert, key)) return false;
        AnyTlsInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& s) {
                return ptr->add_user({email, setting_of(s, "password")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    register_inbound("mieru", [this](const NodeConfig& node, Outbound& outbound,
                                    Stats& stats) {
        auto inbound = std::make_unique<MieruInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            auto username = account_user_key(account, "username");
            auto password = account_user_key(account, "password");
            if (username.empty() || password.empty()) return false;
            inbound->add_user({account.email, username, password});
        }
        if (!inbound->listen(node.listen, node.port)) return false;
        MieruInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& s) {
                return ptr->add_user({email, setting_of(s, "username"), setting_of(s, "password")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    register_inbound("hy2", [this](const NodeConfig& node, Outbound& outbound,
                                  Stats& stats) {
        auto cert = load_pem_or_file(protocol_setting(node, "certificate"));
        auto key = load_pem_or_file(protocol_setting(node, "privateKey"));
        if (cert.empty() || key.empty()) return false;
        auto inbound = std::make_unique<Hy2Inbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            inbound->add_user({account.email, account.password});
        }
        if (!inbound->listen(node.listen, node.port, cert, key)) return false;
        Hy2Inbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& s) {
                return ptr->add_user({email, setting_of(s, "password")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    register_inbound("vless", [this](const NodeConfig& node, Outbound& outbound,
                                    Stats& stats) {
        auto private_key = protocol_setting(node, "privateKey");
        auto server_name_text = protocol_setting(node, "serverNames");
        auto short_id_text = protocol_setting(node, "shortIds");
        auto target = protocol_setting(node, "target");
        if (private_key.empty() || target.empty()) return false;
        std::set<std::string> server_names;
        for (auto& name : split_list(server_name_text)) {
            server_names.insert(std::move(name));
        }
        std::set<std::array<uint8_t, 8>> short_ids;
        for (auto& id : split_list(short_id_text)) {
            if (auto parsed = parse_short_id_hex(id)) short_ids.insert(*parsed);
        }
        if (short_ids.empty()) {
            // Allow empty shortId ("") when shortIds is omitted or empty.
            short_ids.insert(std::array<uint8_t, 8>{});
        }
        auto colon = target.rfind(':');
        if (colon == std::string::npos) return false;
        auto dest_host = target.substr(0, colon);
        uint16_t dest_port = uint16_t(std::stoi(target.substr(colon + 1)));
        if (server_names.empty() || dest_port == 0) return false;

        std::string node_flow = protocol_setting(node, "flow");
        auto inbound = std::make_unique<VlessInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            std::string flow = account_user_key(account, "flow");
            if (flow.empty()) flow = node_flow;
            inbound->add_user({account.email, account_user_key(account, "id"), flow});
        }
        if (!inbound->listen(node.listen, node.port, private_key, server_names,
                              short_ids, dest_host, dest_port)) {
            return false;
        }
        VlessInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr, node_flow](const std::string& email, const Settings& s) {
                std::string flow = setting_of(s, "flow");
                if (flow.empty()) flow = node_flow;
                return ptr->add_user({email, setting_of(s, "id"), flow});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    return start(*config, error);
}

}  // namespace kerlico
