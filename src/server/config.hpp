#pragma once

/// Server JSON configuration: DNS, nodes, landings, policies. See
/// docs/project.md §3 for the multi-landing model and §4.0 for node granularity.

#include "../core/domain.hpp"
#include "../dns/dns.hpp"
#include "../outbound/outbound.hpp"
#include "api.hpp"

#include <optional>
#include <string>
#include <vector>

namespace kerlico {

struct NodeConfig {
    std::string tag;
    std::string protocol;
    std::string listen;      // "0.0.0.0" or "::"
    uint16_t port{};
    std::string outbound;    // textual OutboundChoice or "landing:<name>"
    OutboundChoice outbound_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    std::optional<std::vector<std::string>> landing_access;
    bool sniff{false};
    std::optional<DnsConfig> dns;  // optional per-node DNS override; defaults to server DNS
    std::vector<Rule> rules;
    // Settings and accounts are protocol-specific; kept as JSON text.
    std::string settings_json;
    std::string accounts_json;  // array of {email, ...protocol fields}
};

struct LandingEndpointConfig {
    std::string name;
    std::string protocol;
    std::string address;
    uint16_t port{};
    std::string settings_json;
};

struct LandingPolicyConfig {
    std::string name;
    std::vector<std::string> targets;
};

struct ServerConfig {
    DnsConfig dns;  // standalone DNS config; default-initialized so nodes always invoke DNS
    std::optional<ApiConfig> api;
    std::vector<NodeConfig> nodes;
    std::vector<LandingEndpointConfig> landing_endpoints;
    std::vector<LandingPolicyConfig> landing_policies;
    std::optional<std::string> default_landing_policy;

    // Parses and validates. Returns nullopt with `error` filled on failure:
    // unknown names, duplicate names, empty policy targets, and nodes whose
    // landing references are not in their landing_access are all rejected
    // at startup (never silently falling back).
    static std::optional<ServerConfig> parse(const std::string& text,
                                              std::string& error);
};

}  // namespace kerlico
