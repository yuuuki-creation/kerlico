#include "../dns.hpp"
#include <cassert>
#include <cstdio>

using namespace kerlico;

int main() {
    std::string error;

    // hosts beat upstreams; validation rejects non-IP host entries.
    auto config = DnsConfig::parse(R"({
      "hosts": { "local.test": ["10.1.2.3", "fd00::1"], "alias.test": "192.0.2.9" },
      "servers": [ { "address": "1.1.1.1", "port": 53, "outbound": "default" } ]
    })", error);
    assert(config.has_value());
    auto addresses = config->lookup("local.test");
    assert(addresses.size() == 2 && addresses[0] == "10.1.2.3" && addresses[1] == "fd00::1");
    assert(config->lookup("Alias.Test.")[0] == "192.0.2.9");
    assert(config->lookup("127.0.0.1")[0] == "127.0.0.1");

    // A real name resolves through the fallback resolver.
    auto resolved = config->lookup("localhost");
    assert(!resolved.empty());

    // Invalid entries are rejected.
    assert(!DnsConfig::parse(R"({ "hosts": { "x.test": "not-an-ip" } })", error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "1.1.1.1", "port": 0 } ] })",
                            error).has_value());
    assert(!DnsConfig::parse(R"({ "servers": [ { "address": "name.test", "port": 53 } ] })",
                            error).has_value());
    assert(!DnsConfig::parse(R"({ "listen": "127.0.0.1", "port": 0 })", error).has_value());

    std::printf("dns tests ok\n");
    return 0;
}
