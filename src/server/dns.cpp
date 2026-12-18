#include "dns.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <nlohmann/json.hpp>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

using json = nlohmann::json;

std::optional<DnsConfig> DnsConfig::parse(const std::string& json_text,
                                          std::string& error) {
    json root = json::parse(json_text, nullptr, false, true);
    if (root.is_discarded() || !root.is_object()) {
        error = "dns is not a JSON object";
        return std::nullopt;
    }
    DnsConfig config;
    if (root.contains("hosts") && root["hosts"].is_object()) {
        for (auto it = root["hosts"].begin(); it != root["hosts"].end(); ++it) {
            std::vector<std::string> addresses;
            if (it.value().is_string()) {
                addresses.push_back(it.value().get<std::string>());
            } else if (it.value().is_array()) {
                for (const auto& address : it.value()) {
                    if (!address.is_string()) {
                        error = "bad host entry " + it.key();
                        return std::nullopt;
                    }
                    addresses.push_back(address.get<std::string>());
                }
            }
            if (addresses.empty()) {
                error = "empty host entry " + it.key();
                return std::nullopt;
            }
            for (const auto& address : addresses) {
                sockaddr_in probe{};
                if (::inet_pton(AF_INET, address.c_str(), &probe.sin_addr) != 1 &&
                    ::inet_pton(AF_INET6, address.c_str(), &probe.sin_addr) != 1) {
                    error = "bad host address " + address;
                    return std::nullopt;
                }
            }
            std::string key = it.key();
            for (char& c : key) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
            config.hosts[key] = std::move(addresses);
        }
    }
    if (root.contains("servers") && root["servers"].is_array()) {
        for (const auto& item : root["servers"]) {
            if (!item.is_object()) {
                error = "bad dns server entry";
                return std::nullopt;
            }
            DnsUpstream upstream;
            upstream.address = item.value("address", std::string());
            upstream.port = item.value("port", uint16_t(53));
            upstream.outbound = item.value("outbound", std::string("default"));
            sockaddr_in probe{};
            if (upstream.address.empty() || upstream.port == 0 ||
                (::inet_pton(AF_INET, upstream.address.c_str(), &probe.sin_addr) != 1 &&
                 ::inet_pton(AF_INET6, upstream.address.c_str(), &probe.sin_addr) != 1)) {
                error = "bad dns server " + upstream.address;
                return std::nullopt;
            }
            if (auto choice = parse_outbound(upstream.outbound)) {
                (void)choice;
            } else {
                error = "bad dns outbound " + upstream.outbound;
                return std::nullopt;
            }
            config.servers.push_back(std::move(upstream));
        }
    }
    if (root.contains("listen")) {
        if (!root["listen"].is_string() || !root.contains("port") ||
            !root["port"].is_number_unsigned() || root["port"].get<uint16_t>() == 0) {
            error = "bad dns listen";
            return std::nullopt;
        }
        sockaddr_in probe{};
        if (::inet_pton(AF_INET, root["listen"].get<std::string>().c_str(), &probe.sin_addr) != 1) {
            error = "bad dns listen address";
            return std::nullopt;
        }
        config.listen = root["listen"].get<std::string>();
        config.listen_port = root["port"].get<uint16_t>();
    }
    return config;
}

// The baseline resolver: hosts first, then a threaded getaddrinfo for
// upstream-style resolution. Wire-format DNS exchange arrives with the
// landing-aware upstream path.
std::vector<std::string> DnsConfig::lookup(const std::string& host) const {
    std::string key = host;
    if (!key.empty() && key.back() == '.') key.pop_back();
    for (char& c : key) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));

    if (auto it = hosts.find(key); it != hosts.end()) {
        return it->second;
    }
    if (key.find_first_not_of("0123456789.:abcdef") == std::string::npos) {
        // Already an address literal.
        return {key};
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    std::vector<std::string> addresses;
    if (::getaddrinfo(key.c_str(), "80", &hints, &result) == 0) {
        for (addrinfo* item = result; item != nullptr; item = item->ai_next) {
            char text[INET6_ADDRSTRLEN];
            if (item->ai_family == AF_INET) {
                ::inet_ntop(AF_INET,
                            &reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr, text,
                            sizeof(text));
            } else {
                ::inet_ntop(AF_INET6,
                            &reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr, text,
                            sizeof(text));
            }
            addresses.push_back(text);
        }
        ::freeaddrinfo(result);
    }
    return addresses;
}

}  // namespace kerlico
