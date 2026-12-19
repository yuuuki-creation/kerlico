#include "config.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <set>

namespace kerlico {

using json = nlohmann::json;

std::optional<ServerConfig> ServerConfig::parse(const std::string& text,
                                                std::string& error) {
    json root = json::parse(text, nullptr, /*allow_exceptions=*/false, /*ignore_comments=*/true);
    if (root.is_discarded() || !root.is_object()) {
        error = "config is not a JSON object";
        return std::nullopt;
    }

    ServerConfig config;

    // Named landing endpoints. Names are unique and never collide with a
    // policy name (docs/project.md §3.2).
    std::set<std::string> endpoint_names;
    if (root.contains("landings") && root["landings"].is_object()) {
        for (auto it = root["landings"].begin(); it != root["landings"].end(); ++it) {
            const json& item = it.value();
            if (!it.key().empty() && endpoint_names.insert(it.key()).second == false) {
                error = "duplicate landing name " + it.key();
                return std::nullopt;
            }
            if (!item.is_object()) {
                error = "bad landing " + it.key();
                return std::nullopt;
            }
            LandingEndpointConfig endpoint;
            endpoint.name = it.key();
            endpoint.protocol = item.value("protocol", std::string());
            endpoint.address = item.value("address", std::string());
            endpoint.port = item.value("port", uint16_t(0));
            if (endpoint.protocol.empty() || endpoint.address.empty() || endpoint.port == 0) {
                error = "bad landing " + endpoint.name;
                return std::nullopt;
            }
            if (item.contains("settings") && !item["settings"].is_object()) {
                error = "bad landing settings " + endpoint.name;
                return std::nullopt;
            }
            endpoint.settings_json = item.contains("settings") ? item["settings"].dump() : "{}";
            config.landing_endpoints.push_back(std::move(endpoint));
        }
    }

    // Policies: ordered, non-empty, every target exists.
    std::set<std::string> policy_names;
    if (root.contains("landingPolicies") && root["landingPolicies"].is_object()) {
        for (auto it = root["landingPolicies"].begin(); it != root["landingPolicies"].end(); ++it) {
            if (!policy_names.insert(it.key()).second) {
                error = "duplicate policy name " + it.key();
                return std::nullopt;
            }
            if (endpoint_names.count(it.key()) != 0) {
                error = "policy name collides with landing name " + it.key();
                return std::nullopt;
            }
            LandingPolicyConfig policy;
            policy.name = it.key();
            if (!it.value().is_object() || !it.value().contains("targets") ||
                !it.value()["targets"].is_array()) {
                error = "policy " + policy.name + " needs targets";
                return std::nullopt;
            }
            for (const auto& target : it.value()["targets"]) {
                if (!target.is_string() || endpoint_names.count(target.get<std::string>()) == 0) {
                    error = "policy " + policy.name + " names unknown landing " +
                            (target.is_string() ? target.get<std::string>() : std::string("?"));
                    return std::nullopt;
                }
                policy.targets.push_back(target.get<std::string>());
            }
            if (policy.targets.empty()) {
                error = "policy " + policy.name + " has no targets";
                return std::nullopt;
            }
            config.landing_policies.push_back(std::move(policy));
        }
    }

    if (root.contains("defaultLandingPolicy")) {
        const auto& name = root["defaultLandingPolicy"];
        if (!name.is_string() || policy_names.count(name.get<std::string>()) == 0) {
            error = "bad defaultLandingPolicy";
            return std::nullopt;
        }
        config.default_landing_policy = name.get<std::string>();
    }

    auto validate_dns_landings = [&](const DnsConfig& dns_cfg) -> bool {
        for (const auto& srv : dns_cfg.servers) {
            if (srv.outbound == "landing") {
                if (!config.default_landing_policy.has_value()) {
                    error = "dns server uses bare landing without defaultLandingPolicy";
                    return false;
                }
            } else if (srv.outbound.rfind("landing:", 0) == 0) {
                std::string name = srv.outbound.substr(8);
                if (policy_names.count(name) == 0 && endpoint_names.count(name) == 0) {
                    error = "dns server names unknown landing " + name;
                    return false;
                }
            }
        }
        return true;
    };

    // Optional top-level standalone DNS configuration.
    if (root.contains("dns")) {
        auto parsed_dns = DnsConfig::parse(root["dns"].dump(), error);
        if (!parsed_dns.has_value()) return std::nullopt;
        if (!validate_dns_landings(*parsed_dns)) return std::nullopt;
        config.dns = std::move(*parsed_dns);
    }

    // Optional gRPC management API configuration.
    if (root.contains("api")) {
        if (!root["api"].is_object()) {
            error = "api is not a JSON object";
            return std::nullopt;
        }
        const auto& api_obj = root["api"];
        ApiConfig api;
        api.listen = api_obj.value("listen", std::string("127.0.0.1"));
        if (dns_wire::ip_literal_family(api.listen) == 0) {
            error = "bad api listen address";
            return std::nullopt;
        }
        if (!api_obj.contains("port") || !api_obj["port"].is_number_unsigned()) {
            error = "bad api port";
            return std::nullopt;
        }
        uint64_t p = api_obj["port"].get<uint64_t>();
        if (p == 0 || p > 65535) {
            error = "bad api port";
            return std::nullopt;
        }
        api.port = static_cast<uint16_t>(p);
        config.api = std::move(api);
    }

    // Nodes.
    if (!root.contains("inbounds") || !root["inbounds"].is_array()) {
        error = "config needs an inbounds array";
        return std::nullopt;
    }
    std::set<std::string> node_tags;
    for (const auto& item : root["inbounds"]) {
        if (!item.is_object()) {
            error = "bad inbound entry";
            return std::nullopt;
        }
        NodeConfig node;
        node.tag = item.value("tag", std::string());
        node.protocol = item.value("protocol", std::string());
        node.listen = item.value("listen", std::string());
        node.port = item.value("port", uint16_t(0));
        node.outbound = item.value("outbound", std::string("default"));
        if (node_tags.insert(node.tag).second == false) {
            error = "duplicate node tag " + node.tag;
            return std::nullopt;
        }
        if (node.tag.empty() || node.protocol.empty() || node.port == 0) {
            error = "bad node " + node.tag;
            return std::nullopt;
        }
        if (node.listen != "0.0.0.0" && node.listen != "::" &&
            node.listen != "127.0.0.1" && node.listen != "::1") {
            error = "bad listen " + node.listen;
            return std::nullopt;
        }

        if (item.contains("sniff")) {
            if (!item["sniff"].is_boolean()) {
                error = "node " + node.tag + " has non-boolean sniff";
                return std::nullopt;
            }
            node.sniff = item["sniff"].get<bool>();
        }

        if (item.contains("dns")) {
            auto node_dns = DnsConfig::parse(item["dns"].dump(), error);
            if (!node_dns.has_value()) return std::nullopt;
            if (!validate_dns_landings(*node_dns)) return std::nullopt;
            node.dns = std::move(*node_dns);
        }

        if (item.contains("landingPolicy")) {
            const auto& policy = item["landingPolicy"];
            if (!policy.is_string() || policy_names.count(policy.get<std::string>()) == 0) {
                error = "node " + node.tag + " names unknown landing policy";
                return std::nullopt;
            }
            node.landing_policy = policy.get<std::string>();
        }
        if (item.contains("landingAccess")) {
            const auto& access = item["landingAccess"];
            if (!access.is_array()) {
                error = "node " + node.tag + " has a non-array landingAccess";
                return std::nullopt;
            }
            std::vector<std::string> allowed;
            for (const auto& name : access) {
                if (!name.is_string()) {
                    error = "node " + node.tag + " has a non-string landingAccess entry";
                    return std::nullopt;
                }
                const std::string& value = name.get<std::string>();
                if (policy_names.count(value) == 0 && endpoint_names.count(value) == 0) {
                    error = "node " + node.tag + " grants unknown landing " + value;
                    return std::nullopt;
                }
                allowed.push_back(value);
            }
            node.landing_access = std::move(allowed);
        }

        auto check_node_landing = [&](const std::string& name) -> bool {
            if (policy_names.count(name) == 0 && endpoint_names.count(name) == 0) {
                error = "node " + node.tag + " names unknown landing " + name;
                return false;
            }
            if (node.landing_access.has_value() &&
                std::find(node.landing_access->begin(), node.landing_access->end(), name) ==
                    node.landing_access->end()) {
                error =
                    "node " + node.tag + " names landing " + name + " outside its landingAccess";
                return false;
            }
            return true;
        };

        // Validate node default outbound (`default`, `native-*`, `warp-*`,
        // `landing`, or `landing:<name>`).
        if (node.outbound.rfind("landing:", 0) == 0) {
            std::string name = node.outbound.substr(8);
            if (!check_node_landing(name)) return std::nullopt;
            node.outbound_choice = OutboundChoice::Landing;
            node.landing_policy = name;
        } else if (node.outbound == "landing") {
            node.outbound_choice = OutboundChoice::Landing;
            std::string resolved =
                node.landing_policy.value_or(config.default_landing_policy.value_or(""));
            if (resolved.empty()) {
                error = "node " + node.tag + " uses bare landing without a policy";
                return std::nullopt;
            }
            if (!check_node_landing(resolved)) return std::nullopt;
        } else if (auto choice = parse_outbound(node.outbound)) {
            node.outbound_choice = *choice;
        } else {
            error = "bad outbound " + node.outbound + " on node " + node.tag;
            return std::nullopt;
        }

        if (item.contains("rules")) {
            if (!item["rules"].is_array()) {
                error = "node " + node.tag + " has a non-array rules";
                return std::nullopt;
            }
            for (const auto& rule : item["rules"]) {
                if (!rule.is_object() || !rule.contains("outbound") ||
                    !rule["outbound"].is_string()) {
                    error = "node " + node.tag + " has a bad rule";
                    return std::nullopt;
                }
                Rule parsed;
                auto push = [&](const char* key, const char* prefix) {
                    if (!rule.contains(key) || !rule[key].is_array()) return;
                    for (const auto& line : rule[key]) {
                        if (!line.is_string()) return;
                        parsed.lines.push_back(prefix + line.get<std::string>());
                    }
                };
                push("domain", "");
                push("geosite", "geosite:");
                push("geoip", "geoip:");
                push("ip", "ip:");
                std::string outbound = rule["outbound"].get<std::string>();
                if (outbound.rfind("landing:", 0) == 0) {
                    parsed.choice = OutboundChoice::Landing;
                    std::string name = outbound.substr(8);
                    if (!check_node_landing(name)) return std::nullopt;
                    parsed.landing_name = name;
                } else if (outbound == "landing") {
                    parsed.choice = OutboundChoice::Landing;
                    std::string resolved =
                        node.landing_policy.value_or(config.default_landing_policy.value_or(""));
                    if (node.landing_access.has_value()) {
                        if (resolved.empty() ||
                            std::find(node.landing_access->begin(), node.landing_access->end(),
                                      resolved) == node.landing_access->end()) {
                            error = "node " + node.tag + " bare landing outside its landingAccess";
                            return std::nullopt;
                        }
                    }
                } else if (auto choice = parse_outbound(outbound)) {
                    parsed.choice = *choice;
                } else {
                    error = "bad outbound " + outbound + " on node " + node.tag;
                    return std::nullopt;
                }
                node.rules.push_back(std::move(parsed));
            }
        }

        if (item.contains("settings") && !item["settings"].is_object()) {
            error = "node " + node.tag + " has non-object settings";
            return std::nullopt;
        }
        node.settings_json = item.contains("settings") ? item["settings"].dump() : "{}";
        if (item.contains("users")) {
            if (!item["users"].is_array()) {
                error = "node " + node.tag + " has a non-array users";
                return std::nullopt;
            }
            for (const auto& user : item["users"]) {
                if (!user.is_object() || !user.contains("email") ||
                    !user["email"].is_string()) {
                    error = "node " + node.tag + " has a user without an email";
                    return std::nullopt;
                }
            }
            node.accounts_json = item["users"].dump();
        }
        config.nodes.push_back(std::move(node));
    }

    return config;
}

}  // namespace kerlico
