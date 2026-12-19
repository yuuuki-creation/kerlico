#pragma once

/// The single dialing module. Inbounds hand off flows; only this module picks
/// an exit, resolves domains via the standalone DNS module (`libkerlico-dns`),
/// and dials. Supports the five exits, node rules, sniffing/FakeDNS restore,
/// and the multi-landing failover model from docs/project.md §3.

#include "../core/domain.hpp"
#include "../dns/dns.hpp"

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
    // Optional 4th counter for `outbound>>>landing>>>endpoint>>><name>>>>...`
    std::shared_ptr<std::atomic<uint64_t>> endpoint_uplink;
    std::shared_ptr<std::atomic<uint64_t>> endpoint_downlink;
};

class Stats {
public:
    void add(const std::string& name, uint64_t bytes);
    uint64_t get(const std::string& name) const;
    std::map<std::string, uint64_t> snapshot(const std::string& pattern = "") const;
    TrafficCounters bind(const std::string& user, const std::string& node,
                         const std::string& exit_tag);
    std::shared_ptr<std::atomic<uint64_t>> counter_handle(const std::string& name);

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
    // Signals TCP write half-close (EOF on outgoing direction) while keeping reads open.
    virtual void close_write() {}
    // Optional zero-copy kernel splice hooks: when a TCP direction is in raw
    // unencrypted passthrough with zero buffered user-space bytes (e.g. SOCKS5 TCP,
    // XTLS-Vision after kCommandDirect, ShadowTLS v1 post-handshake), returning
    // fd >= 0 lets Outbound splice() directly in kernel space on Linux.
    virtual int splice_read_fd() const { return -1; }
    virtual int splice_write_fd() const { return -1; }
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

/// Per-node routing and DNS configuration registered by Server at startup.
struct NodeRoute {
    std::vector<Rule> rules;
    OutboundChoice default_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    bool sniff{false};
    // Optional node-specific DNS resolver; defaults to Outbound::dns().
    std::shared_ptr<DnsResolver> dns;
};

class Outbound {
public:
    Outbound();

    // --- standalone DNS module integration (invoked by default for nodes) ---
    void set_dns(std::shared_ptr<DnsResolver> resolver);
    std::shared_ptr<DnsResolver> dns() const;

    // --- per-node routing registration ---
    void set_node_route(const std::string& node_tag, NodeRoute route);
    std::optional<NodeRoute> get_node_route(const std::string& node_tag) const;

    // --- landing registry ---
    void add_landing_endpoint(LandingEndpoint endpoint);
    void add_landing_policy(LandingPolicy policy);
    void set_default_landing_policy(const std::string& name);
    // Resolves `landing` (default policy) or `landing:<name>`.
    // Returns nullopt when the name is unknown or the default is unset.
    std::optional<LandingSelection> resolve_landing(const std::optional<std::string>& name) const;

    // --- dispatch ---
    // Dispatches using the registered NodeRoute for `flow.node` (or defaults).
    bool dispatch_node(Handoff flow, Stats& stats);

    // Picks the exit via rules (then node default), dials once, and copies
    // until the flow ends. Returns false when the dial failed.
    bool dispatch(Handoff flow, const std::vector<Rule>& rules, OutboundChoice node_default,
                  Stats& stats, const std::optional<std::string>& node_landing_policy);

private:
    bool dispatch_with_dns(Handoff flow, const std::vector<Rule>& rules,
                           OutboundChoice node_default, Stats& stats,
                           const std::optional<std::string>& node_landing_policy,
                           bool sniff, const std::shared_ptr<DnsResolver>& resolver);

    void attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver);
    std::optional<std::vector<uint8_t>> exchange_dns_upstream(const DnsUpstream& upstream,
                                                              Transport transport,
                                                              const uint8_t* query,
                                                              size_t length) const;

    static std::optional<Exit> default_exit_for(const ResolvedAddresses& resolved);
    Exit choose_exit(const std::optional<std::string>& rule_host, const std::vector<Rule>& rules,
                     OutboundChoice node_default, const Destination& destination,
                     const DnsResolver& resolver,
                     std::optional<ResolvedAddresses>& resolved_cache,
                     std::optional<std::string>& landing_name) const;
    bool dial_native(const Destination& destination, Handoff& flow, Exit exit,
                     TrafficCounters& counters, const DnsResolver& resolver,
                     std::optional<ResolvedAddresses>& resolved_cache) const;
    bool dial_landing(const LandingSelection& selection, Handoff& flow, TrafficCounters& counters,
                      Stats& stats, const Destination& destination) const;

    mutable std::mutex dns_mutex_;
    std::shared_ptr<DnsResolver> dns_;

    mutable std::mutex route_mutex_;
    std::unordered_map<std::string, NodeRoute> node_routes_;

    mutable std::mutex landing_mutex_;
    std::map<std::string, LandingEndpoint> endpoints_;
    std::map<std::string, LandingPolicy> policies_;
    std::optional<std::string> default_policy_;
};

}  // namespace kerlico
