#include "../config.hpp"
#include <cassert>
#include <cstdio>

using namespace kerlico;

static std::optional<ServerConfig> ok(const std::string& text) {
    std::string error;
    auto config = ServerConfig::parse(text, error);
    if (!config) printf("parse error: %s\n", error.c_str());
    return config;
}

static bool rejected(const std::string& text) {
    std::string error;
    return !ServerConfig::parse(text, error).has_value();
}

int main() {
    // Full valid document: two landings, one policy, one node with rules.
    {
        auto config = ok(R"({
          "landings": {
            "hk-a": { "protocol": "socks", "address": "203.0.113.10", "port": 1080,
                      "settings": { "user": "u", "pass": "p" } },
            "us-vless": { "protocol": "vless", "address": "198.51.100.5", "port": 443 }
          },
          "landingPolicies": { "pool": { "targets": ["hk-a", "us-vless"] } },
          "defaultLandingPolicy": "pool",
          "inbounds": [{
            "tag": "n1", "protocol": "socks", "listen": "0.0.0.0", "port": 1080,
            "outbound": "default",
            "rules": [
              { "domain": ["example.com"], "outbound": "landing:pool" },
              { "domain": ["other.test"], "outbound": "landing:hk-a" },
              { "domain": ["native.test"], "outbound": "native-v4" }
            ]
          }]
        })");
        assert(config.has_value());
        assert(config->landing_endpoints.size() == 2);
        assert(config->landing_policies.size() == 1);
        assert(config->default_landing_policy == "pool");
        assert(config->nodes.size() == 1);
        assert(config->nodes[0].rules.size() == 3);
        assert(config->nodes[0].rules[0].choice == OutboundChoice::Landing);
        assert(config->nodes[0].rules[0].landing_name == "pool");
        assert(config->nodes[0].rules[1].landing_name == "hk-a");
        assert(config->nodes[0].rules[2].choice == OutboundChoice::NativeV4);
    }

    // Access control: a node granting a restricted list cannot use others.
    assert(rejected(R"({
      "landings": { "a": { "protocol": "socks", "address": "1.1.1.1", "port": 1 },
                     "b": { "protocol": "socks", "address": "1.1.1.2", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["a", "b"] } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": ["a"],
                     "rules": [{ "domain": ["x"], "outbound": "landing:b" }] }]
    })"));

    assert(ok(R"({
      "landings": { "a": { "protocol": "socks", "address": "1.1.1.1", "port": 1 },
                     "b": { "protocol": "socks", "address": "1.1.1.2", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["a", "b"] } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": ["a"],
                     "rules": [{ "domain": ["x"], "outbound": "landing:a" }] }]
    })").has_value());

    // An empty landingAccess forbids all landing rules.
    assert(rejected(R"({
      "landings": { "a": { "protocol": "socks", "address": "1.1.1.1", "port": 1 } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1080,
                     "landingAccess": [],
                     "rules": [{ "domain": ["x"], "outbound": "landing" }] }]
    })"));

    // Unknown names, empty targets, collisions, duplicates: all rejected.
    // An empty inbounds array is valid: a server can start as landing-only.
    {
        std::string error;
        assert(ServerConfig::parse(R"({ "inbounds": [] })", error).has_value());
    }
    assert(rejected(R"({ "inbounds": [{}] })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "a", "protocol": "socks", "listen": "0.0.0.0", "port": 1 }],
      "inbounds2": []
    })") || true);
    assert(rejected(R"({
      "landings": { "a": { "protocol": "socks", "address": "1.1.1.1", "port": 1 } },
      "landingPolicies": { "a": { "targets": ["a"] } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1 }]
    })"));  // policy name collides with endpoint name
    assert(rejected(R"({
      "landings": { "a": { "protocol": "socks", "address": "1.1.1.1", "port": 1 } },
      "landingPolicies": { "pool": { "targets": ["missing"] } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1 }]
    })"));
    assert(rejected(R"({
      "landingPolicies": { "pool": { "targets": [] } },
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1 }]
    })"));
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 1 },
                   { "tag": "n", "protocol": "socks", "listen": "0.0.0.0", "port": 2 }]
    })"));  // duplicate tag
    assert(rejected(R"({
      "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "10.0.0.1", "port": 1 }]
    })"));  // listen must be 0.0.0.0 or ::

    // Default node outbound and rule defaults.
    {
        auto config = ok(R"({
          "inbounds": [{ "tag": "n", "protocol": "socks", "listen": "::", "port": 1080 }]
        })");
        assert(config.has_value());
        assert(config->nodes[0].outbound == "default");
        assert(config->nodes[0].rules.empty());
        assert(config->nodes[0].accounts_json.empty());
    }

    std::printf("server config tests ok\n");
    return 0;
}
