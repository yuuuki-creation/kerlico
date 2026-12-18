#pragma once

/// The server DNS module: `hosts` exact matching first, then upstream queries
/// over the chosen exit. Landing-selected queries carry the domain to the
/// remote (no local resolution), matching docs/project.md §4.4.

#include "../core/domain.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace kerlico {

struct DnsUpstream {
    std::string address;  // IP literal
    uint16_t port{53};
    std::string outbound;  // textual OutboundChoice, default "default"
};

struct DnsConfig {
    std::map<std::string, std::vector<std::string>> hosts;  // name -> IPs
    std::vector<DnsUpstream> servers;
    // listen address + port when the server answers DNS queries itself
    std::optional<std::string> listen;
    std::optional<uint16_t> listen_port;

    static std::optional<DnsConfig> parse(const std::string& json_text, std::string& error);

    // Resolves a name through hosts then the upstreams, using `dial` to
    // exchange one query with an upstream. Returns IPv4/IPv6 addresses.
    std::vector<std::string> lookup(const std::string& host) const;
};

}  // namespace kerlico
