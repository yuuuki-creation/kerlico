#include "outbound.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

// ---------------------------------------------------------------- Stats ----

void Stats::add(const std::string& name, uint64_t bytes) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& slot = counts_[name];
    if (!slot) slot = std::make_shared<std::atomic<uint64_t>>(0);
    slot->fetch_add(bytes);
}

uint64_t Stats::get(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = counts_.find(name);
    return it == counts_.end() ? 0 : it->second->load();
}

TrafficCounters Stats::bind(const std::string& user, const std::string& node,
                            const std::string& exit_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto counter = [&](const std::string& name) {
        auto& slot = counts_[name];
        if (!slot) slot = std::make_shared<std::atomic<uint64_t>>(0);
        return slot;
    };
    TrafficCounters counters;
    counters.uplink[0] = counter("user>>>" + user + ">>>traffic>>>uplink");
    counters.uplink[1] = counter("inbound>>>" + node + ">>>traffic>>>uplink");
    counters.uplink[2] = counter("outbound>>>" + exit_name + ">>>traffic>>>uplink");
    counters.downlink[0] = counter("user>>>" + user + ">>>traffic>>>downlink");
    counters.downlink[1] = counter("inbound>>>" + node + ">>>traffic>>>downlink");
    counters.downlink[2] = counter("outbound>>>" + exit_name + ">>>traffic>>>downlink");
    return counters;
}

// -------------------------------------------------------- landing model ----

void Outbound::add_landing_endpoint(LandingEndpoint endpoint) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    endpoints_[endpoint.name] = std::move(endpoint);
}

void Outbound::add_landing_policy(LandingPolicy policy) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    policies_[policy.name] = std::move(policy);
}

void Outbound::set_default_landing_policy(const std::string& name) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    default_policy_ = name;
}

std::optional<LandingSelection> Outbound::resolve_landing(
    const std::optional<std::string>& name) const {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    LandingSelection selection;
    if (name.has_value()) {
        // A named policy wins over a same-named endpoint; the server layer
        // rejects configs where both exist (see docs/project.md §3.2).
        if (auto policy = policies_.find(*name); policy != policies_.end()) {
            for (const auto& endpoint : policy->second.endpoints) {
                auto it = endpoints_.find(endpoint);
                if (it == endpoints_.end()) return std::nullopt;
                selection.endpoints.push_back(&it->second);
            }
            return selection.endpoints.empty() ? std::nullopt
                                               : std::optional{std::move(selection)};
        }
        if (auto endpoint = endpoints_.find(*name); endpoint != endpoints_.end()) {
            selection.endpoints.push_back(&endpoint->second);
            return selection;
        }
        return std::nullopt;
    }
    if (!default_policy_.has_value()) return std::nullopt;
    auto policy = policies_.find(*default_policy_);
    if (policy == policies_.end()) return std::nullopt;
    for (const auto& endpoint : policy->second.endpoints) {
        auto it = endpoints_.find(endpoint);
        if (it == endpoints_.end()) return std::nullopt;
        selection.endpoints.push_back(&it->second);
    }
    return selection.endpoints.empty() ? std::nullopt : std::optional{std::move(selection)};
}

// ------------------------------------------------------------- dispatch ----

bool Outbound::dispatch(Handoff flow, const std::vector<Rule>& rules,
                        OutboundChoice node_default, Stats& stats,
                        const std::optional<std::string>& node_landing_policy) {
    std::optional<std::string> landing_name;
    Exit exit = choose_exit(std::nullopt, rules, node_default, flow.destination, landing_name);

    // A bare `landing` uses the node's own policy, then the global default.
    std::optional<std::string> requested = landing_name;
    if (!requested.has_value() && exit == Exit::Landing) {
        requested = node_landing_policy;
    }
    std::optional<LandingSelection> selection;
    if (exit == Exit::Landing) {
        selection = resolve_landing(requested);
        if (!selection.has_value()) {
            flow.stream->report_connect(false);
            return false;
        }
    }

    std::string tag = exit_tag(exit);
    TrafficCounters counters = stats.bind(flow.user, flow.node, tag);

    switch (exit) {
        case Exit::NativeV4:
        case Exit::NativeV6:
            return dial_native(flow.destination, flow, exit, counters);
        case Exit::WarpV4:
        case Exit::WarpV6:
            // WARP is not wired yet in the C++ baseline; treat as failure.
            flow.stream->report_connect(false);
            return false;
        case Exit::Landing:
            return dial_landing(*selection, flow, counters, flow.destination);
    }
    return false;
}

// The Default table from docs/project.md §2.3: prefer IPv4, fall back to the
// v6 family only when the target has no IPv4. A target with no address at
// all fails the flow. (WARP substitution for a missing native family is a
// WARP-engine concern and arrives with that engine.)
std::optional<Exit> Outbound::default_exit_for(const Destination& destination) {
    // The destination may be a name; the baseline resolves it right here.
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    bool has_v4 = false, has_v6 = false;
    if (::getaddrinfo(destination.host.c_str(), nullptr, &hints, &result) == 0) {
        for (addrinfo* item = result; item != nullptr; item = item->ai_next) {
            has_v4 |= item->ai_family == AF_INET;
            has_v6 |= item->ai_family == AF_INET6;
        }
        ::freeaddrinfo(result);
    }
    if (has_v4) return Exit::NativeV4;
    if (has_v6) return Exit::NativeV6;
    return std::nullopt;
}

Exit Outbound::choose_exit(const std::optional<std::string>& rule_host,
                           const std::vector<Rule>& rules, OutboundChoice node_default,
                           const Destination& destination,
                           std::optional<std::string>& landing_name) const {
    // Domain rules match against the rule host (sniffed or destination host).
    // The C++ baseline implements the plain-text prefixes; geosite/geoip
    // loaders arrive with the server layer.
    std::string host = rule_host ? *rule_host : destination.host;

    for (const auto& rule : rules) {
        for (const auto& line : rule.lines) {
            std::string trimmed = line;
            size_t start = trimmed.find_first_not_of(" \t");
            if (start == std::string::npos || trimmed[start] == '#') continue;
            trimmed = trimmed.substr(start);

            bool hit = false;
            if (trimmed.rfind("full:", 0) == 0) {
                std::string rest = trimmed.substr(5);
                std::transform(rest.begin(), rest.end(), rest.begin(), ::tolower);
                std::string lower_host = host;
                std::transform(lower_host.begin(), lower_host.end(), lower_host.begin(), ::tolower);
                hit = lower_host == rest;
            } else if (trimmed.rfind("domain:", 0) == 0) {
                std::string rest = trimmed.substr(7);
                std::transform(rest.begin(), rest.end(), rest.begin(), ::tolower);
                std::string lower_host = host;
                std::transform(lower_host.begin(), lower_host.end(), lower_host.begin(), ::tolower);
                hit = lower_host == rest ||
                      (lower_host.size() > rest.size() &&
                       lower_host.compare(lower_host.size() - rest.size() - 1, rest.size() + 1,
                                          "." + rest) == 0);
            } else if (trimmed.rfind("keyword:", 0) == 0) {
                std::string rest = trimmed.substr(8);
                std::string lower_host = host;
                std::transform(lower_host.begin(), lower_host.end(), lower_host.begin(), ::tolower);
                hit = lower_host.find(rest) != std::string::npos;
            } else {
                std::string lower_host = host;
                std::transform(lower_host.begin(), lower_host.end(), lower_host.begin(), ::tolower);
                hit = lower_host.find(trimmed) != std::string::npos;
            }
            if (!hit) continue;

            switch (rule.choice) {
                case OutboundChoice::Default:
                    return default_exit_for(destination).value_or(Exit::NativeV4);
                case OutboundChoice::NativeV4: return Exit::NativeV4;
                case OutboundChoice::NativeV6: return Exit::NativeV6;
                case OutboundChoice::WarpV4: return Exit::WarpV4;
                case OutboundChoice::WarpV6: return Exit::WarpV6;
                case OutboundChoice::Landing:
                    landing_name = rule.landing_name;
                    return Exit::Landing;
            }
        }
    }

    switch (node_default) {
        case OutboundChoice::Default:
            return default_exit_for(destination).value_or(Exit::NativeV4);
        case OutboundChoice::NativeV4: return Exit::NativeV4;
        case OutboundChoice::NativeV6: return Exit::NativeV6;
        case OutboundChoice::WarpV4: return Exit::WarpV4;
        case OutboundChoice::WarpV6: return Exit::WarpV6;
        case OutboundChoice::Landing: return Exit::Landing;
    }
    return Exit::NativeV4;
}

bool Outbound::dial_native(const Destination& destination, Handoff& flow, Exit exit,
                           TrafficCounters& counters) const {
    // Resolve: an IP literal dials directly; a name needs DNS (server layer
    // supplies it later; the baseline uses getaddrinfo).
    addrinfo hints{};
    hints.ai_family = exit == Exit::NativeV4 ? AF_INET : AF_INET6;
    hints.ai_socktype = destination.transport == Transport::Tcp ? SOCK_STREAM : SOCK_DGRAM;
    addrinfo* result = nullptr;
    if (getaddrinfo(destination.host.c_str(), std::to_string(destination.port).c_str(), &hints,
                    &result) != 0 ||
        result == nullptr) {
        flow.stream->report_connect(false);
        return false;
    }

    int fd = ::socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(result);
        flow.stream->report_connect(false);
        return false;
    }
    if (::connect(fd, result->ai_addr, result->ai_addrlen) < 0) {
        ::close(fd);
        freeaddrinfo(result);
        flow.stream->report_connect(false);
        return false;
    }
    freeaddrinfo(result);

    flow.stream->report_connect(true);

    // Copy loop: two directions in two threads (the Rust copy::bridge shape).
    // The down thread processes one read before checking `done`, so data the
    // up thread delivered right before finishing is never dropped.
    std::atomic<bool> down_done{false};
    std::thread down([&]() {
        uint8_t buffer[64 * 1024];
        for (;;) {
            ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            size_t written = flow.stream->write(buffer, static_cast<size_t>(n));
            counters.downlink[0]->fetch_add(written);
            counters.downlink[1]->fetch_add(written);
            counters.downlink[2]->fetch_add(written);
            if (written < static_cast<size_t>(n)) break;
            if (down_done.load()) break;
        }
        down_done.store(true);
    });

    uint8_t buffer[64 * 1024];
    while (!down_done.load()) {
        size_t n = 0;
        try {
            n = flow.stream->read(buffer, sizeof(buffer));
        } catch (...) {
            break;
        }
        if (n == 0) break;
        size_t sent = 0;
        while (sent < n) {
            ssize_t w = ::send(fd, buffer + sent, n - sent, 0);
            if (w <= 0) {
                down_done.store(true);
                break;
            }
            sent += static_cast<size_t>(w);
        }
        counters.uplink[0]->fetch_add(sent);
        counters.uplink[1]->fetch_add(sent);
        counters.uplink[2]->fetch_add(sent);
    }
    // TCP half-close: the user side is done sending, so the target receives
    // FIN. The down thread keeps relaying until the target closes too.
    if (destination.transport == Transport::Tcp) {
        ::shutdown(fd, SHUT_WR);
    }
    down_done.store(true);
    down.join();
    ::close(fd);
    return true;
}

bool Outbound::dial_landing(const LandingSelection& selection, Handoff& flow,
                            TrafficCounters& counters, const Destination& destination) const {
    // Failover: fixed order, only before user data is committed. The first
    // successful dial binds this flow; later failures end it (no replay).
    for (const LandingEndpoint* endpoint : selection.endpoints) {
        std::shared_ptr<InboundStream> remote;
        try {
            remote = endpoint->dial(destination);
        } catch (...) {
            continue;
        }
        if (!remote) continue;
        flow.stream->report_connect(true);

        uint8_t buffer[64 * 1024];
        std::atomic<bool> down_done{false};
        std::thread down([&]() {
            for (;;) {
                size_t n = 0;
                try {
                    n = remote->read(buffer, sizeof(buffer));
                } catch (...) {
                    break;
                }
                if (n == 0) break;
                size_t written = flow.stream->write(buffer, n);
                counters.downlink[0]->fetch_add(written);
                counters.downlink[1]->fetch_add(written);
                counters.downlink[2]->fetch_add(written);
                if (written < n) break;
                if (down_done.load()) break;
            }
            down_done.store(true);
        });

        while (!down_done.load()) {
            size_t n = 0;
            try {
                n = flow.stream->read(buffer, sizeof(buffer));
            } catch (...) {
                break;
            }
            if (n == 0) break;
            size_t sent = 0;
            while (sent < n) {
                size_t w = 0;
                try {
                    w = remote->write(buffer + sent, n - sent);
                } catch (...) {
                    down_done.store(true);
                    break;
                }
                if (w == 0) {
                    down_done.store(true);
                    break;
                }
                sent += w;
            }
            counters.uplink[0]->fetch_add(sent);
            counters.uplink[1]->fetch_add(sent);
            counters.uplink[2]->fetch_add(sent);
        }
        down_done.store(true);
        down.join();
        return true;
    }
    // Every endpoint refused the dial before any user data moved.
    flow.stream->report_connect(false);
    return false;
}

}  // namespace kerlico
