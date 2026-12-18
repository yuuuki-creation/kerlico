#pragma once

/// The single dialing module. Inbounds hand off flows; only this module picks
/// an exit and dials. Supports the five exits, node rules, and the multi-
/// landing failover model from docs/project.md §3.

#include "../core/domain.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico {

struct TrafficCounters {
    std::shared_ptr<std::atomic<uint64_t>> uplink[3];
    std::shared_ptr<std::atomic<uint64_t>> downlink[3];
};

class Stats {
public:
    void add(const std::string& name, uint64_t bytes);
    uint64_t get(const std::string& name) const;
    TrafficCounters bind(const std::string& user, const std::string& node, const std::string& exit_tag);

private:
    mutable std::mutex mutex_;
    std::map<std::string, std::shared_ptr<std::atomic<uint64_t>>> counts_;
};

/// The byte stream an inbound hands to the outbound. Blocking reads/writes;
/// UDP semantics are one read/write per datagram.
class InboundStream {
public:
    virtual ~InboundStream() = default;
    // Reads from the user connection. Returns 0 on EOF (TCP), throws
    // OpenError on failure.
    virtual size_t read(uint8_t* buffer, size_t capacity) = 0;
    // Writes to the user connection. Returns bytes accepted.
    virtual size_t write(const uint8_t* data, size_t length) = 0;
    // Reports the dial result to the client protocol before copying starts.
    virtual void report_connect(bool ok) { (void)ok; }
};

/// One flow handed from an inbound node to the outbound module.
struct Handoff {
    std::string node;
    std::string user;
    Destination destination;
    std::shared_ptr<InboundStream> stream;
};

/// A landing endpoint: a remote proxy the outbound dials with this callback.
using LandFn = std::function<std::shared_ptr<InboundStream>(const Destination&)>;

struct LandingEndpoint {
    std::string name;
    LandFn dial;
};

/// An ordered landing policy: try endpoints in order until one lands.
struct LandingPolicy {
    std::string name;
    std::vector<std::string> endpoints;  // endpoint names, fixed order
};

/// The resolved target of a landing reference (bare `landing` or
/// `landing:<name>`): an ordered endpoint list to fail over.
struct LandingSelection {
    std::vector<const LandingEndpoint*> endpoints;
};

struct Rule {
    std::vector<std::string> lines;
    OutboundChoice choice{OutboundChoice::Default};
    // For `landing:<name>` rules: the named policy or endpoint.
    std::optional<std::string> landing_name;
};

class Outbound {
public:
    Outbound() = default;

    // --- landing registry ---
    void add_landing_endpoint(LandingEndpoint endpoint);
    void add_landing_policy(LandingPolicy policy);
    void set_default_landing_policy(const std::string& name);
    // Resolves `landing` (default policy) or `landing:<name>`.
    // Returns nullopt when the name is unknown or the default is unset.
    std::optional<LandingSelection> resolve_landing(const std::optional<std::string>& name) const;

    // --- dispatch ---
    // Picks the exit via rules (then node default), dials once, and copies
    // until the flow ends. Returns false when the dial failed.
    bool dispatch(Handoff flow, const std::vector<Rule>& rules, OutboundChoice node_default,
                  Stats& stats, const std::optional<std::string>& node_landing_policy);

private:
    // Resolves an address family for a Default choice: any IPv4 → v4,
    // IPv6-only → v6, none → failure. Landing keeps the name untouched.
    static std::optional<Exit> default_exit_for(const Destination& destination);
    Exit choose_exit(const std::optional<std::string>& rule_host, const std::vector<Rule>& rules,
                     OutboundChoice node_default, const Destination& destination,
                     std::optional<std::string>& landing_name) const;
    bool dial_native(const Destination& destination, Handoff& flow, Exit exit,
                     TrafficCounters& counters) const;
    bool dial_landing(const LandingSelection& selection, Handoff& flow, TrafficCounters& counters,
                     const Destination& destination) const;

    mutable std::mutex landing_mutex_;
    std::map<std::string, LandingEndpoint> endpoints_;
    std::map<std::string, LandingPolicy> policies_;
    std::optional<std::string> default_policy_;
};

}  // namespace kerlico
