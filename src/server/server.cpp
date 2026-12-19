#include "server.hpp"

#include "../inbound/socks.hpp"
#include "../protocols/anytls/anytls.hpp"
#include "../protocols/hy2/hy2.hpp"
#include "../protocols/mieru/inbound.hpp"
#include "../protocols/openvpn/openvpn.hpp"
#include "../protocols/ss2022/inbound.hpp"
#include "../protocols/vless/inbound.hpp"
#include "../protocols/vless/reality.hpp"
#include "../protocols/wg/wg.hpp"

#include <nlohmann/json.hpp>

#include <cctype>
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

std::string json_str(const json& obj, const char* key, const char* alt = nullptr) {
    if (!obj.is_object()) return {};
    if (auto it = obj.find(key); it != obj.end() && it->is_string()) {
        return it->get<std::string>();
    }
    if (alt != nullptr) {
        if (auto it = obj.find(alt); it != obj.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    return {};
}

bool json_bool(const json& obj, const char* key, bool fallback = false) {
    if (!obj.is_object()) return fallback;
    auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_boolean()) return it->get<bool>();
    if (it->is_string()) {
        std::string v = it->get<std::string>();
        if (v == "true" || v == "1") return true;
        if (v == "false" || v == "0") return false;
    }
    return fallback;
}

uint16_t json_u16(const json& obj, const char* key, uint16_t fallback) {
    if (!obj.is_object()) return fallback;
    auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_number_unsigned()) {
        uint64_t v = it->get<uint64_t>();
        return (v <= 65535) ? static_cast<uint16_t>(v) : fallback;
    }
    if (it->is_string()) {
        try {
            int v = std::stoi(it->get<std::string>());
            if (v >= 0 && v <= 65535) return static_cast<uint16_t>(v);
        } catch (...) {
        }
    }
    return fallback;
}

std::vector<std::string> split_list(const std::string& text) {
    std::vector<std::string> out;
    std::string current;
    for (char c : text) {
        if (c == ',') {
            size_t a = current.find_first_not_of(" \t");
            size_t b = current.find_last_not_of(" \t");
            if (a != std::string::npos) out.push_back(current.substr(a, b - a + 1));
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    size_t a = current.find_first_not_of(" \t");
    size_t b = current.find_last_not_of(" \t");
    if (a != std::string::npos) out.push_back(current.substr(a, b - a + 1));
    return out;
}

std::vector<std::string> json_str_list(const json& obj, const char* key, const char* alt = nullptr) {
    std::vector<std::string> out;
    if (!obj.is_object()) return out;
    auto it = obj.find(key);
    if (it == obj.end() && alt != nullptr) it = obj.find(alt);
    if (it == obj.end()) return out;
    if (it->is_string()) {
        return split_list(it->get<std::string>());
    }
    if (it->is_array()) {
        for (const auto& item : *it) {
            if (item.is_string()) out.push_back(item.get<std::string>());
        }
    }
    return out;
}

bool split_host_port(const std::string& target, std::string& host, uint16_t& port) {
    if (target.empty()) return false;
    if (target.front() == '[') {
        auto rb = target.find(']');
        if (rb == std::string::npos || rb + 2 > target.size() || target[rb + 1] != ':') {
            return false;
        }
        host = target.substr(1, rb - 1);
        try {
            int p = std::stoi(target.substr(rb + 2));
            if (p <= 0 || p > 65535) return false;
            port = static_cast<uint16_t>(p);
            return !host.empty();
        } catch (...) {
            return false;
        }
    }
    auto colon = target.rfind(':');
    if (colon == std::string::npos) return false;
    host = target.substr(0, colon);
    try {
        int p = std::stoi(target.substr(colon + 1));
        if (p <= 0 || p > 65535) return false;
        port = static_cast<uint16_t>(p);
        return !host.empty();
    } catch (...) {
        return false;
    }
}

std::string strip_cidr_prefix(const std::string& ip_or_cidr) {
    auto slash = ip_or_cidr.find('/');
    return (slash == std::string::npos) ? ip_or_cidr : ip_or_cidr.substr(0, slash);
}

class SocksNode {
public:
    static std::unique_ptr<SocksNode> create(const NodeConfig& node, Outbound& outbound,
                                             Stats& stats, bool& is_password) {
        json settings = json::parse(node.settings_json, nullptr, false);
        is_password =
            settings.is_object() && settings.value("auth", std::string()) == "password";

        auto inbound = std::make_unique<SocksInbound>(node.tag, outbound, stats, is_password);

        auto load_users_array = [&](const json& users) {
            if (!users.is_array()) return;
            size_t idx = 1;
            for (const auto& user : users) {
                if (!user.is_object()) continue;
                SocksAccount account;
                account.email = user.value("email", std::string());
                if (account.email.empty()) {
                    account.email = "socks-user-" + std::to_string(idx);
                }
                ++idx;
                account.user = json_str(user, "user", "username");
                account.pass = json_str(user, "pass", "password");
                if (account.user.empty() || account.pass.empty()) continue;
                inbound->add_user(account);
            }
        };

        if (!node.accounts_json.empty()) {
            load_users_array(json::parse(node.accounts_json, nullptr, false));
        } else if (settings.is_object()) {
            if (settings.contains("accounts")) load_users_array(settings["accounts"]);
            else if (settings.contains("users")) load_users_array(settings["users"]);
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

struct ProtocolAccount {
    std::string email;
    std::string password;
    json fields;
};

std::vector<ProtocolAccount> protocol_accounts(const NodeConfig& node) {
    std::vector<ProtocolAccount> accounts;
    auto ingest = [&](const json& users) {
        if (!users.is_array()) return;
        for (const auto& user : users) {
            if (!user.is_object()) continue;
            ProtocolAccount account;
            account.email = user.value("email", std::string());
            account.password = json_str(user, "password", "pass");
            account.fields = user;
            accounts.push_back(std::move(account));
        }
    };
    if (!node.accounts_json.empty()) {
        ingest(json::parse(node.accounts_json, nullptr, false));
    } else {
        json settings = json::parse(node.settings_json, nullptr, false);
        if (settings.is_object() && settings.contains("users")) {
            ingest(settings["users"]);
        } else if (settings.is_object() && settings.contains("clients")) {
            ingest(settings["clients"]);
        } else if (settings.is_object() && settings.contains("peers")) {
            ingest(settings["peers"]);
        }
    }
    return accounts;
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
    auto resolver = std::make_shared<DnsResolver>(config.dns);
    outbound_.set_dns(resolver);

    for (const auto& endpoint : config.landing_endpoints) {
        json s = json::parse(endpoint.settings_json, nullptr, false);
        if (!s.is_object()) s = json::object();
        const std::string& proto = endpoint.protocol;
        LandFn dialer;

        if (proto == "socks" || proto == "socks5") {
            SocksLandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.user = json_str(s, "user", "username");
            lcfg.pass = json_str(s, "pass", "password");
            lcfg.dns = resolver;
            dialer = make_socks_landing(std::move(lcfg));
        } else if (proto == "ss2022" || proto == "ss" || proto == "shadowsocks") {
            Ss2022LandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.method = json_str(s, "method");
            lcfg.password = json_str(s, "password", "key");
            lcfg.dns = resolver;
            auto parsed_m = ss2022::parse_method(lcfg.method);
            if (!parsed_m.has_value() || lcfg.password.empty() ||
                (proto == "ss2022" && parsed_m->is_classic())) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_ss2022_landing(std::move(lcfg));
        } else if (proto == "anytls") {
            AnyTlsLandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.password = json_str(s, "password", "pass");
            lcfg.server_name = json_str(s, "serverName", "sni");
            lcfg.insecure = json_bool(s, "insecure", false);
            lcfg.ca_pem = load_pem_or_file(json_str(s, "ca", "caCertificate"));
            lcfg.alpn = json_str_list(s, "alpn");
            lcfg.dns = resolver;

            if (s.contains("shadowtls") && s["shadowtls"].is_object()) {
                const auto& st = s["shadowtls"];
                lcfg.shadowtls_version =
                    static_cast<uint8_t>(json_u16(st, "version", 3));
                lcfg.shadowtls_password = json_str(st, "password", "pass");
                lcfg.shadowtls_sni = json_str(st, "serverName", "sni");
            } else if (s.contains("shadowTlsVersion") ||
                       json_str(s, "security") == "shadowtls") {
                lcfg.shadowtls_version =
                    static_cast<uint8_t>(json_u16(s, "shadowTlsVersion", 3));
                lcfg.shadowtls_password =
                    json_str(s, "shadowTlsPassword", "handshakePassword");
                lcfg.shadowtls_sni = json_str(s, "shadowTlsServerName", "serverName");
            }

            if (lcfg.password.empty()) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_anytls_landing(std::move(lcfg));
        } else if (proto == "vless") {
            VlessLandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.uuid = json_str(s, "id", "uuid");
            lcfg.network = json_str(s, "network", "transport");
            if (lcfg.network.empty()) lcfg.network = "tcp";
            lcfg.flow = json_str(s, "flow");
            if (lcfg.flow.empty() && (lcfg.network == "tcp" || lcfg.network == "raw")) {
                lcfg.flow = "xtls-rprx-vision";
            }
            lcfg.xhttp_path = json_str(s, "path", "xhttpPath");
            if (lcfg.xhttp_path.empty()) lcfg.xhttp_path = "/";
            lcfg.xhttp_mode = json_str(s, "mode", "xhttpMode");
            if (lcfg.xhttp_mode.empty()) lcfg.xhttp_mode = "stream-one";
            lcfg.server_name = json_str(s, "serverName", "sni");
            lcfg.public_key = json_str(s, "publicKey");
            lcfg.short_id = json_str(s, "shortId");
            lcfg.dns = resolver;
            if (lcfg.uuid.empty() || lcfg.public_key.empty()) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_vless_landing(std::move(lcfg));
        } else if (proto == "mieru") {
            MieruLandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            std::string tr = json_str(s, "transport", "network");
            lcfg.transport = (tr == "udp" || tr == "UDP") ? Transport::Udp : Transport::Tcp;
            lcfg.username = json_str(s, "username", "user");
            lcfg.password = json_str(s, "password", "pass");
            lcfg.dns = resolver;
            if (lcfg.username.empty() || lcfg.password.empty()) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_mieru_landing(std::move(lcfg));
        } else if (proto == "hy2" || proto == "hysteria2") {
            auto parse_hy2_cc = [](const std::string& v) {
                if (v == "bbr" || v == "bbr1") return Hy2Congestion::Bbr;
                if (v == "cubic") return Hy2Congestion::Cubic;
                return Hy2Congestion::Bbr3;
            };
            auto parse_hy2_loss = [](const std::string& v) {
                if (v == "regular" || v == "low") return Hy2LossMode::Regular;
                if (v == "high") return Hy2LossMode::High;
                return Hy2LossMode::Medium;
            };
            Hy2LandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.password = json_str(s, "password", "auth");
            lcfg.server_name = json_str(s, "serverName", "sni");
            lcfg.insecure = json_bool(s, "insecure", false);
            lcfg.ca_pem = load_pem_or_file(json_str(s, "ca", "caCertificate"));
            lcfg.obfs_password = json_str(s, "obfsPassword", "obfs");
            lcfg.congestion = parse_hy2_cc(json_str(s, "congestion", "cc"));
            lcfg.loss_mode = parse_hy2_loss(json_str(s, "lossMode", "bbr3LossMode"));
            lcfg.dns = resolver;
            if (lcfg.password.empty()) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_hy2_landing(std::move(lcfg));
        } else if (proto == "wg" || proto == "wireguard") {
            WgLandingConfig lcfg;
            lcfg.address = endpoint.address;
            lcfg.port = endpoint.port;
            lcfg.private_key = json_str(s, "privateKey", "secretKey");
            lcfg.peer_public_key = json_str(s, "publicKey", "peerPublicKey");
            lcfg.preshared_key = json_str(s, "presharedKey", "psk");
            std::string v4 = strip_cidr_prefix(json_str(s, "localAddress", "localIpv4"));
            if (!v4.empty()) lcfg.local_ipv4 = std::move(v4);
            lcfg.local_ipv6 = strip_cidr_prefix(json_str(s, "localIpv6"));
            lcfg.mtu = json_u16(s, "mtu", 1420);
            if (s.contains("reserved") && s["reserved"].is_array() && s["reserved"].size() == 3) {
                for (size_t i = 0; i < 3; ++i) {
                    if (s["reserved"][i].is_number_unsigned()) {
                        lcfg.reserved[i] = static_cast<uint8_t>(s["reserved"][i].get<unsigned>());
                    }
                }
            }
            lcfg.dns = resolver;
            if (lcfg.private_key.empty() || lcfg.peer_public_key.empty()) {
                error = "landing dial setup failed: " + endpoint.name;
                return;
            }
            dialer = make_wg_landing(std::move(lcfg));
        } else {
            error = "landing protocol not compiled: " + proto;
            return;
        }

        outbound_.add_landing_endpoint(LandingEndpoint{endpoint.name, std::move(dialer)});
    }

    for (const auto& policy : config.landing_policies) {
        outbound_.add_landing_policy({policy.name, policy.targets});
    }
    if (config.default_landing_policy.has_value()) {
        outbound_.set_default_landing_policy(*config.default_landing_policy);
    }
}

bool Server::start(const ServerConfig& config, std::string& error) {
    // 1. Ensure standalone DNS module is installed (reusing the instance created
    //    during install_landings if already configured).
    auto resolver = outbound_.dns();
    if (!resolver) {
        resolver = std::make_shared<DnsResolver>(config.dns);
        outbound_.set_dns(resolver);
    }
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

    // 1b. Enforce built-in post-rule private/loopback IP bypass in production Server
    //     (docs/project.md §2.3 & §4.2: private/loopback IP literals never leak to landings).
    outbound_.set_bypass_private_ip(true);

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
    error.clear();
    auto config = ServerConfig::parse(config_text, error);
    if (!config.has_value()) return false;

    auto resolver = std::make_shared<DnsResolver>(config->dns);
    outbound_.set_dns(resolver);

    install_landings(*config, error);
    if (!error.empty()) return false;

    // 1. SOCKS5 (noauth / password, TCP + UDP ASSOCIATE)
    auto socks_factory = [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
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
    };
    register_inbound("socks", socks_factory);
    register_inbound("socks5", socks_factory);

    // 2. Shadowsocks 2022 (SIP022) & Classic Shadowsocks AEAD (SIP004: aes-128-gcm,
    //    aes-256-gcm, chacha20-ietf-poly1305; TCP or UDP)
    auto ss_factory = [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        std::string method = json_str(s, "method");
        auto parsed_m = ss2022::parse_method(method);
        if (!parsed_m.has_value()) return false;
        if (node.protocol == "ss2022" && parsed_m->is_classic()) return false;

        std::string tr_str = json_str(s, "transport", "network");
        Transport tr = (tr_str == "udp" || tr_str == "UDP") ? Transport::Udp : Transport::Tcp;

        auto inbound = std::make_unique<Ss2022Inbound>(node.tag, outbound, stats, method);
        std::string srv_key = json_str(s, "serverKey", "password");
        if (!srv_key.empty() && !node.accounts_json.empty()) {
            inbound->set_server_key(srv_key);
        } else if (!srv_key.empty() && node.accounts_json.empty()) {
            inbound->add_user({node.tag + "@" + node.protocol, srv_key});
        }
        for (const auto& account : protocol_accounts(node)) {
            std::string pw =
                account.password.empty() ? json_str(account.fields, "key") : account.password;
            inbound->add_user({account.email, pw});
        }
        if (!inbound->listen(node.listen, node.port, tr)) return false;
        Ss2022Inbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                return ptr->add_user({email, setting_of(us, "password", "key")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    };
    register_inbound("ss2022", ss_factory);
    register_inbound("ss", ss_factory);
    register_inbound("shadowsocks", ss_factory);

    // 3. AnyTLS (`AnyTLS + TLS` and `AnyTLS + ShadowTLS v1/v2/v3`)
    register_inbound("anytls", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        auto inbound = std::make_unique<AnyTlsInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            inbound->add_user({account.email, account.password});
        }

        bool use_shadowtls = (json_str(s, "security") == "shadowtls") ||
                             s.contains("shadowtls") ||
                             !json_str(s, "handshakeServer", "target").empty();
        if (use_shadowtls) {
            ShadowTlsServerConfig scfg;
            const json& st_obj =
                (s.contains("shadowtls") && s["shadowtls"].is_object()) ? s["shadowtls"] : s;
            scfg.version = static_cast<uint8_t>(json_u16(st_obj, "version",
                                                         json_u16(s, "shadowTlsVersion", 3)));
            scfg.password = json_str(st_obj, "password", "shadowTlsPassword");
            if (scfg.password.empty()) {
                scfg.password = json_str(s, "handshakePassword", "shadowTlsPassword");
            }
            scfg.passwords = json_str_list(st_obj, "passwords");
            std::string target = json_str(st_obj, "handshakeServer", "target");
            if (target.empty()) target = json_str(s, "handshakeServer", "target");
            if (!split_host_port(target, scfg.handshake_host, scfg.handshake_port)) {
                scfg.handshake_host = target;
                scfg.handshake_port = json_u16(st_obj, "handshakePort", 443);
            }
            scfg.strict_sni = json_str_list(st_obj, "strictSni", "serverNames");
            if (scfg.handshake_host.empty() ||
                ((scfg.version == 2 || scfg.version == 3) && scfg.password.empty() &&
                 scfg.passwords.empty())) {
                return false;
            }
            if (!inbound->listen_shadowtls(node.listen, node.port, scfg)) return false;
        } else {
            auto cert = load_pem_or_file(json_str(s, "certificate", "certificateFile"));
            auto key = load_pem_or_file(json_str(s, "privateKey", "keyFile"));
            if (cert.empty() || key.empty()) return false;
            if (!inbound->listen(node.listen, node.port, cert, key)) return false;
        }

        AnyTlsInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                return ptr->add_user({email, setting_of(us, "password", "pass")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    // 4. mieru (TCP or UDP outer carrier)
    register_inbound("mieru", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        std::string tr_str = json_str(s, "transport", "network");
        Transport tr = (tr_str == "udp" || tr_str == "UDP") ? Transport::Udp : Transport::Tcp;
        uint16_t mtu = json_u16(s, "mtu", 1400);

        auto inbound = std::make_unique<MieruInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            auto username = json_str(account.fields, "username", "user");
            auto password = json_str(account.fields, "password", "pass");
            if (username.empty() || password.empty()) return false;
            inbound->add_user({account.email, username, password});
        }
        if (!inbound->listen(node.listen, node.port, tr, mtu)) return false;
        MieruInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                return ptr->add_user(
                    {email, setting_of(us, "username", "user"), setting_of(us, "password", "pass")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    // 5. Hysteria 2 (`hy2` / `hysteria2`)
    auto hy2_factory = [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        auto cert = load_pem_or_file(json_str(s, "certificate", "certificateFile"));
        auto key = load_pem_or_file(json_str(s, "privateKey", "keyFile"));
        if (cert.empty() || key.empty()) return false;
        bool allow_udp = json_bool(s, "allowUdp", true);
        std::string obfs = json_str(s, "obfsPassword", "obfs");

        auto inbound = std::make_unique<Hy2Inbound>(node.tag, outbound, stats);
        if (!obfs.empty()) inbound->set_obfs_password(obfs);
        {
            std::string cc_str = json_str(s, "congestion", "cc");
            std::string loss_str = json_str(s, "lossMode", "bbr3LossMode");
            Hy2Congestion cc = Hy2Congestion::Bbr3;
            if (cc_str == "bbr" || cc_str == "bbr1") cc = Hy2Congestion::Bbr;
            else if (cc_str == "cubic") cc = Hy2Congestion::Cubic;
            Hy2LossMode lm = Hy2LossMode::Medium;
            if (loss_str == "regular" || loss_str == "low") lm = Hy2LossMode::Regular;
            else if (loss_str == "high") lm = Hy2LossMode::High;
            inbound->set_congestion(cc, lm);
        }
        for (const auto& account : protocol_accounts(node)) {
            std::string pw =
                account.password.empty() ? json_str(account.fields, "auth") : account.password;
            inbound->add_user({account.email, pw});
        }
        if (!inbound->listen(node.listen, node.port, cert, key, allow_udp)) return false;
        Hy2Inbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                return ptr->add_user({email, setting_of(us, "password", "auth")});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    };
    register_inbound("hy2", hy2_factory);
    register_inbound("hysteria2", hy2_factory);

    // 6. VLESS (`vless + tcp + XTLS-Vision + REALITY` and `vless + xhttp + REALITY`)
    register_inbound("vless", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        auto private_key = json_str(s, "privateKey");
        auto target = json_str(s, "target", "dest");
        if (private_key.empty() || target.empty()) return false;

        std::set<std::string> server_names;
        for (auto& name : json_str_list(s, "serverNames", "serverName")) {
            if (!name.empty()) server_names.insert(std::move(name));
        }

        std::set<std::array<uint8_t, 8>> short_ids;
        auto sid_list = json_str_list(s, "shortIds", "shortId");
        if (sid_list.empty()) {
            short_ids.insert(std::array<uint8_t, 8>{});
        } else {
            for (const auto& sid_txt : sid_list) {
                auto parsed = vless::reality::parse_short_id(sid_txt);
                if (!parsed.has_value()) return false;
                short_ids.insert(*parsed);
            }
        }

        std::string dest_host;
        uint16_t dest_port = 0;
        if (!split_host_port(target, dest_host, dest_port) || server_names.empty()) {
            return false;
        }

        VlessListenOptions opts;
        opts.network = json_str(s, "network", "transport");
        if (opts.network.empty()) opts.network = "tcp";
        opts.xhttp_path = json_str(s, "path", "xhttpPath");
        if (opts.xhttp_path.empty()) opts.xhttp_path = "/";
        opts.xhttp_mode = json_str(s, "mode", "xhttpMode");
        if (opts.xhttp_mode.empty()) opts.xhttp_mode = "auto";

        bool is_xhttp = (opts.network == "xhttp" || opts.network == "splithttp");
        std::string node_flow = json_str(s, "flow");
        if (node_flow.empty() && !is_xhttp) {
            node_flow = "xtls-rprx-vision";
        }

        auto inbound = std::make_unique<VlessInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            std::string flow = json_str(account.fields, "flow");
            if (flow.empty()) flow = node_flow;
            std::string id = json_str(account.fields, "id", "uuid");
            if (!inbound->add_user({account.email, id, flow})) return false;
        }
        if (!inbound->listen_ex(node.listen, node.port, private_key, server_names, short_ids,
                                dest_host, dest_port, opts)) {
            return false;
        }
        VlessInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr, node_flow](const std::string& email, const Settings& us) {
                std::string flow = setting_of(us, "flow");
                if (flow.empty()) flow = node_flow;
                return ptr->add_user({email, setting_of(us, "id", "uuid"), flow});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    // 7. WireGuard (`wg` / `wireguard`)
    auto wg_factory = [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        std::string priv = json_str(s, "privateKey", "secretKey");
        uint16_t mtu = json_u16(s, "mtu", 1420);
        if (priv.empty()) return false;

        auto inbound = std::make_unique<WgInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            WgPeerAccount peer;
            peer.email = account.email;
            peer.public_key = json_str(account.fields, "publicKey");
            peer.preshared_key = json_str(account.fields, "presharedKey", "psk");
            peer.allowed_ips = json_str_list(account.fields, "allowedIPs", "allowedIps");
            if (!inbound->add_user(peer)) return false;
        }
        if (!inbound->listen(node.listen, node.port, priv, mtu)) return false;
        WgInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                WgPeerAccount peer;
                peer.email = email;
                peer.public_key = setting_of(us, "publicKey");
                peer.preshared_key = setting_of(us, "presharedKey", "psk");
                peer.allowed_ips = split_list(setting_of(us, "allowedIPs", "allowedIps"));
                return ptr->add_user(peer);
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    };
    register_inbound("wg", wg_factory);
    register_inbound("wireguard", wg_factory);

    // 8. OpenVPN (`openvpn + tcp`)
    register_inbound("openvpn", [this](const NodeConfig& node, Outbound& outbound, Stats& stats) {
        json s = json::parse(node.settings_json, nullptr, false);
        OpenVpnServerConfig ocfg;
        ocfg.ca_pem = load_pem_or_file(json_str(s, "ca", "caCertificate"));
        ocfg.cert_pem = load_pem_or_file(json_str(s, "certificate", "certificateFile"));
        ocfg.key_pem = load_pem_or_file(json_str(s, "privateKey", "keyFile"));
        std::string subnet = json_str(s, "subnet", "subnetV4");
        if (!subnet.empty()) ocfg.subnet_v4 = std::move(subnet);
        ocfg.mtu = json_u16(s, "mtu", 1400);
        if (ocfg.ca_pem.empty() || ocfg.cert_pem.empty() || ocfg.key_pem.empty()) {
            return false;
        }

        auto inbound = std::make_unique<OpenVpnInbound>(node.tag, outbound, stats);
        for (const auto& account : protocol_accounts(node)) {
            std::string cn = json_str(account.fields, "commonName", "cn");
            if (cn.empty()) cn = account.email;
            if (!inbound->add_user({account.email, cn})) return false;
        }
        if (!inbound->listen(node.listen, node.port, ocfg)) return false;
        OpenVpnInbound* ptr = inbound.get();
        register_user_ops(
            node.tag,
            [ptr](const std::string& email, const Settings& us) {
                std::string cn = setting_of(us, "commonName", "cn");
                if (cn.empty()) cn = email;
                return ptr->add_user({email, cn});
            },
            [ptr](const std::string& email) { return ptr->remove_user(email); });
        own_node(std::move(inbound));
        return true;
    });

    return start(*config, error);
}

}  // namespace kerlico
