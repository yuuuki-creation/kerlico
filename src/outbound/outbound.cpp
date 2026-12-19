#include "outbound.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <regex>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace {

thread_local bool g_in_landing_dial = false;

struct LandingRecursionGuard {
    bool active{false};
    LandingRecursionGuard() {
        if (!g_in_landing_dial) {
            g_in_landing_dial = true;
            active = true;
        }
    }
    ~LandingRecursionGuard() {
        if (active) g_in_landing_dial = false;
    }
};

void set_socket_defaults(int fd, Transport transport) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (transport == Transport::Tcp) {
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool is_private_ip(const std::string& ip) {
    in_addr v4{};
    if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        uint32_t h = ntohl(v4.s_addr);
        if ((h & 0xFF000000u) == 0x0A000000u) return true;  // 10.0.0.0/8
        if ((h & 0xFFF00000u) == 0xAC100000u) return true;  // 172.16.0.0/12
        if ((h & 0xFFFF0000u) == 0xC0A80000u) return true;  // 192.168.0.0/16
        if ((h & 0xFF000000u) == 0x7F000000u) return true;  // 127.0.0.0/8
        if ((h & 0xFFFF0000u) == 0xA9FE0000u) return true;  // 169.254.0.0/16
        return false;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        // ::1
        bool all_zero_prefix = true;
        for (int i = 0; i < 15; ++i) all_zero_prefix &= (v6.s6_addr[i] == 0);
        if (all_zero_prefix && v6.s6_addr[15] == 1) return true;
        // fc00::/7 (ULA) or fe80::/10 (link-local)
        if ((v6.s6_addr[0] & 0xFE) == 0xFC) return true;
        if (v6.s6_addr[0] == 0xFE && (v6.s6_addr[1] & 0xC0) == 0x80) return true;
        return false;
    }
    return false;
}

bool match_cidr(const std::string& ip, const std::string& cidr) {
    auto slash = cidr.find('/');
    if (slash == std::string::npos) {
        return ip == cidr;
    }
    std::string net = cidr.substr(0, slash);
    int prefix = -1;
    try {
        prefix = std::stoi(cidr.substr(slash + 1));
    } catch (...) {
        return false;
    }
    in_addr ip4{}, net4{};
    if (::inet_pton(AF_INET, ip.c_str(), &ip4) == 1 &&
        ::inet_pton(AF_INET, net.c_str(), &net4) == 1) {
        if (prefix < 0 || prefix > 32) return false;
        if (prefix == 0) return true;
        uint32_t mask = (~uint32_t(0)) << (32 - prefix);
        return (ntohl(ip4.s_addr) & mask) == (ntohl(net4.s_addr) & mask);
    }
    in6_addr ip6{}, net6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &ip6) == 1 &&
        ::inet_pton(AF_INET6, net.c_str(), &net6) == 1) {
        if (prefix < 0 || prefix > 128) return false;
        int full_bytes = prefix / 8;
        int rem_bits = prefix % 8;
        if (full_bytes > 0 && std::memcmp(ip6.s6_addr, net6.s6_addr, full_bytes) != 0) {
            return false;
        }
        if (rem_bits > 0) {
            uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
            if ((ip6.s6_addr[full_bytes] & mask) != (net6.s6_addr[full_bytes] & mask)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool domain_suffix_hit(const std::string& lower_host, const std::string& lower_domain) {
    if (lower_domain.empty()) return false;
    if (lower_host == lower_domain) return true;
    if (lower_host.size() > lower_domain.size() &&
        lower_host[lower_host.size() - lower_domain.size() - 1] == '.' &&
        lower_host.compare(lower_host.size() - lower_domain.size(), lower_domain.size(),
                           lower_domain) == 0) {
        return true;
    }
    return false;
}

// Extracts TLS ClientHello SNI or HTTP Host header from the first payload bytes.
std::optional<std::string> sniff_hostname(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 5) return std::nullopt;
    // TLS record: ContentType=22 (Handshake), Version 0x0301..0x0304
    if (data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04) {
        size_t rec_len = (size_t(data[3]) << 8) | size_t(data[4]);
        size_t limit = std::min(len, 5 + rec_len);
        if (limit > 43 && data[5] == 0x01) {  // ClientHello
            size_t pos = 5 + 4 + 2 + 32;      // type(1)+len(3)+ver(2)+random(32)
            if (pos < limit) {
                size_t sid_len = data[pos];
                pos += 1 + sid_len;
                if (pos + 2 <= limit) {
                    size_t cs_len = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                    pos += 2 + cs_len;
                    if (pos + 1 <= limit) {
                        size_t comp_len = data[pos];
                        pos += 1 + comp_len;
                        if (pos + 2 <= limit) {
                            size_t ext_total = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                            pos += 2;
                            size_t ext_end = std::min(limit, pos + ext_total);
                            while (pos + 4 <= ext_end) {
                                uint16_t etype =
                                    static_cast<uint16_t>((uint16_t(data[pos]) << 8) | data[pos + 1]);
                                uint16_t elen = static_cast<uint16_t>(
                                    (uint16_t(data[pos + 2]) << 8) | data[pos + 3]);
                                pos += 4;
                                if (pos + elen > ext_end) break;
                                if (etype == 0 && elen >= 5) {  // server_name
                                    size_t sni_pos = pos + 2;
                                    while (sni_pos + 3 <= pos + elen) {
                                        uint8_t ntype = data[sni_pos];
                                        uint16_t nlen = static_cast<uint16_t>(
                                            (uint16_t(data[sni_pos + 1]) << 8) | data[sni_pos + 2]);
                                        sni_pos += 3;
                                        if (sni_pos + nlen > pos + elen) break;
                                        if (ntype == 0 && nlen > 0) {
                                            std::string sni(
                                                reinterpret_cast<const char*>(data + sni_pos),
                                                nlen);
                                            if (dns_wire::ip_literal_family(sni) == 0) {
                                                return dns_wire::normalize_host(sni);
                                            }
                                        }
                                        sni_pos += nlen;
                                    }
                                }
                                pos += elen;
                            }
                        }
                    }
                }
            }
        }
    }

    // Plain HTTP method check: GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, 4096));
    if (sv.rfind("GET ", 0) == 0 || sv.rfind("POST ", 0) == 0 || sv.rfind("HEAD ", 0) == 0 ||
        sv.rfind("PUT ", 0) == 0 || sv.rfind("OPTIONS ", 0) == 0 || sv.rfind("DELETE ", 0) == 0 ||
        sv.rfind("PATCH ", 0) == 0) {
        size_t pos = 0;
        while (pos < sv.size()) {
            size_t eol = sv.find('\n', pos);
            std::string_view line =
                (eol == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty() && pos > 0) break;
            if (line.size() > 5 &&
                (line[0] == 'H' || line[0] == 'h') &&
                (line[1] == 'O' || line[1] == 'o') &&
                (line[2] == 'S' || line[2] == 's') &&
                (line[3] == 'T' || line[3] == 't') && line[4] == ':') {
                std::string_view val = line.substr(5);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                if (!val.empty() && val.front() != '[') {
                    auto colon = val.find(':');
                    if (colon != std::string_view::npos) val = val.substr(0, colon);
                    std::string host(val);
                    if (!host.empty() && dns_wire::ip_literal_family(host) == 0) {
                        return dns_wire::normalize_host(host);
                    }
                }
                break;
            }
            if (eol == std::string_view::npos) break;
            pos = eol + 1;
        }
    }
    return std::nullopt;
}

class PrebufferedStream : public InboundStream {
public:
    PrebufferedStream(std::shared_ptr<InboundStream> inner, std::vector<uint8_t> head)
        : inner_(std::move(inner)), head_(std::move(head)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (head_pos_ < head_.size()) {
            size_t n = std::min(capacity, head_.size() - head_pos_);
            std::memcpy(buffer, head_.data() + head_pos_, n);
            head_pos_ += n;
            if (head_pos_ == head_.size()) {
                head_.clear();
                head_.shrink_to_fit();
            }
            return n;
        }
        return inner_->read(buffer, capacity);
    }

    size_t write(const uint8_t* data, size_t length) override {
        return inner_->write(data, length);
    }

    void close_write() override { inner_->close_write(); }

    void report_connect(bool ok) override { inner_->report_connect(ok); }

private:
    std::shared_ptr<InboundStream> inner_;
    std::vector<uint8_t> head_;
    size_t head_pos_{0};
};

}  // namespace

// ---------------------------------------------------------------- Stats ----

std::shared_ptr<std::atomic<uint64_t>> Stats::counter_handle(const std::string& name) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& slot = counts_[name];
    if (!slot) slot = std::make_shared<std::atomic<uint64_t>>(0);
    return slot;
}

void Stats::add(const std::string& name, uint64_t bytes) {
    counter_handle(name)->fetch_add(bytes, std::memory_order_relaxed);
}

uint64_t Stats::get(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = counts_.find(name);
    return it == counts_.end() ? 0 : it->second->load(std::memory_order_relaxed);
}

std::map<std::string, uint64_t> Stats::snapshot(const std::string& pattern) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<std::string, uint64_t> out;
    for (const auto& [name, val] : counts_) {
        if (!pattern.empty() && name.find(pattern) == std::string::npos) continue;
        out[name] = val->load(std::memory_order_relaxed);
    }
    return out;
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

// ------------------------------------------------------------- Outbound ----

Outbound::Outbound() : dns_(std::make_shared<DnsResolver>()) {
    attach_dns_hook(dns_);
}

void Outbound::set_dns(std::shared_ptr<DnsResolver> resolver) {
    if (!resolver) resolver = std::make_shared<DnsResolver>();
    attach_dns_hook(resolver);
    std::lock_guard<std::mutex> lock(dns_mutex_);
    dns_ = std::move(resolver);
}

std::shared_ptr<DnsResolver> Outbound::dns() const {
    std::lock_guard<std::mutex> lock(dns_mutex_);
    return dns_;
}

void Outbound::attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver) {
    if (!resolver) return;
    // Outbound owns the server lifecycle; bind exchange_dns_upstream.
    resolver->set_exchange_fn(
        [this](const DnsUpstream& upstream, Transport transport, const uint8_t* query,
               size_t length) {
            return this->exchange_dns_upstream(upstream, transport, query, length);
        });
}

std::optional<std::vector<uint8_t>> Outbound::exchange_dns_upstream(
    const DnsUpstream& upstream, Transport transport, const uint8_t* query, size_t length) const {
    if (upstream.outbound == "default" || upstream.outbound == "native-v4" ||
        upstream.outbound == "native-v6") {
        int fam = dns_wire::ip_literal_family(upstream.address);
        if (upstream.outbound == "native-v4" && fam != 4) return std::nullopt;
        if (upstream.outbound == "native-v6" && fam != 6) return std::nullopt;
        return dns_wire::native_exchange(upstream.address, upstream.port, transport, query, length);
    }

    if (upstream.outbound == "landing" || upstream.outbound.rfind("landing:", 0) == 0) {
        if (g_in_landing_dial) return std::nullopt;
        LandingRecursionGuard guard;
        std::optional<std::string> lname;
        if (upstream.outbound.size() > 8) lname = upstream.outbound.substr(8);
        auto sel = resolve_landing(lname);
        if (!sel.has_value()) return std::nullopt;

        Destination dst{upstream.address, upstream.port, transport};
        for (const LandingEndpoint* endpoint : sel->endpoints) {
            std::shared_ptr<InboundStream> remote;
            try {
                remote = endpoint->dial(dst);
            } catch (...) {
                continue;
            }
            if (!remote) continue;

            try {
                if (transport == Transport::Udp) {
                    if (remote->write(query, length) != length) continue;
                    std::vector<uint8_t> resp(4096);
                    size_t n = remote->read(resp.data(), resp.size());
                    if (n < 12) continue;
                    resp.resize(n);
                    return resp;
                } else {
                    std::vector<uint8_t> framed(2 + length);
                    framed[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
                    framed[1] = static_cast<uint8_t>(length & 0xFF);
                    std::memcpy(framed.data() + 2, query, length);
                    size_t sent = 0;
                    while (sent < framed.size()) {
                        size_t w = remote->write(framed.data() + sent, framed.size() - sent);
                        if (w == 0) break;
                        sent += w;
                    }
                    if (sent != framed.size()) continue;
                    uint8_t hdr[2];
                    size_t hgot = 0;
                    while (hgot < 2) {
                        size_t r = remote->read(hdr + hgot, 2 - hgot);
                        if (r == 0) break;
                        hgot += r;
                    }
                    if (hgot < 2) continue;
                    uint16_t rlen =
                        static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
                    if (rlen < 12) continue;
                    std::vector<uint8_t> resp(rlen);
                    size_t rgot = 0;
                    while (rgot < rlen) {
                        size_t r = remote->read(resp.data() + rgot, rlen - rgot);
                        if (r == 0) break;
                        rgot += r;
                    }
                    if (rgot == rlen) return resp;
                }
            } catch (...) {
                continue;
            }
        }
        return std::nullopt;
    }

    // warp-v4 / warp-v6 not yet active.
    return std::nullopt;
}

// ------------------------------------------------------------ node route ---

void Outbound::set_node_route(const std::string& node_tag, NodeRoute route) {
    if (route.dns) attach_dns_hook(route.dns);
    std::lock_guard<std::mutex> lock(route_mutex_);
    node_routes_[node_tag] = std::move(route);
}

std::optional<NodeRoute> Outbound::get_node_route(const std::string& node_tag) const {
    std::lock_guard<std::mutex> lock(route_mutex_);
    auto it = node_routes_.find(node_tag);
    if (it == node_routes_.end()) return std::nullopt;
    return it->second;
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

bool Outbound::dispatch_node(Handoff flow, Stats& stats) {
    if (auto route = get_node_route(flow.node)) {
        auto resolver = route->dns ? route->dns : dns();
        return dispatch_with_dns(std::move(flow), route->rules, route->default_choice, stats,
                                 route->landing_policy, route->sniff, resolver);
    }
    return dispatch_with_dns(std::move(flow), {}, OutboundChoice::Default, stats, std::nullopt,
                             false, dns());
}

bool Outbound::dispatch(Handoff flow, const std::vector<Rule>& rules,
                        OutboundChoice node_default, Stats& stats,
                        const std::optional<std::string>& node_landing_policy) {
    // When an inbound passes unconfigured placeholder defaults, automatically
    // apply any registered NodeRoute for `flow.node`.
    if (rules.empty() && node_default == OutboundChoice::Default &&
        !node_landing_policy.has_value()) {
        if (auto route = get_node_route(flow.node)) {
            auto resolver = route->dns ? route->dns : dns();
            return dispatch_with_dns(std::move(flow), route->rules, route->default_choice, stats,
                                     route->landing_policy, route->sniff, resolver);
        }
    }
    return dispatch_with_dns(std::move(flow), rules, node_default, stats, node_landing_policy,
                             false, dns());
}

bool Outbound::dispatch_with_dns(Handoff flow, const std::vector<Rule>& rules,
                                 OutboundChoice node_default, Stats& stats,
                                 const std::optional<std::string>& node_landing_policy,
                                 bool sniff, const std::shared_ptr<DnsResolver>& resolver) {
    const DnsResolver& active_dns = resolver ? *resolver : *dns();

    // 1. FakeDNS restoration before rule matching (docs/project.md §2.2 & §4.2).
    if (auto restored = active_dns.restore_fake_ip(flow.destination.host)) {
        flow.destination.host = *restored;
    }

    // 2. Optional protocol sniffing when target is an IP literal and node has rules.
    std::optional<std::string> rule_host;
    if (sniff && !rules.empty() && flow.destination.transport == Transport::Tcp &&
        dns_wire::ip_literal_family(flow.destination.host) != 0) {
        std::vector<uint8_t> peek(2048);
        size_t got = 0;
        try {
            got = flow.stream->read(peek.data(), peek.size());
        } catch (...) {
            flow.stream->report_connect(false);
            return false;
        }
        if (got > 0) {
            peek.resize(got);
            rule_host = sniff_hostname(peek.data(), peek.size());
            flow.stream = std::make_shared<PrebufferedStream>(std::move(flow.stream),
                                                              std::move(peek));
        }
    }

    // 3. Rule evaluation and exit selection, sharing one DNS lookup per flow.
    std::optional<ResolvedAddresses> resolved_cache;
    std::optional<std::string> landing_name;
    Exit exit = choose_exit(rule_host, rules, node_default, flow.destination, active_dns,
                            resolved_cache, landing_name);

    // Recursion guard: a landing dialer's carrier stream must never pick Landing.
    if (exit == Exit::Landing && g_in_landing_dial) {
        flow.stream->report_connect(false);
        return false;
    }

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
            return dial_native(flow.destination, flow, exit, counters, active_dns, resolved_cache);
        case Exit::WarpV4:
        case Exit::WarpV6:
            flow.stream->report_connect(false);
            return false;
        case Exit::Landing:
            return dial_landing(*selection, flow, counters, stats, flow.destination);
    }
    return false;
}

std::optional<Exit> Outbound::default_exit_for(const ResolvedAddresses& resolved) {
    if (!resolved.v4.empty()) return Exit::NativeV4;
    if (!resolved.v6.empty()) return Exit::NativeV6;
    return std::nullopt;
}

Exit Outbound::choose_exit(const std::optional<std::string>& rule_host,
                           const std::vector<Rule>& rules, OutboundChoice node_default,
                           const Destination& destination, const DnsResolver& resolver,
                           std::optional<ResolvedAddresses>& resolved_cache,
                           std::optional<std::string>& landing_name) const {
    std::string host = rule_host ? *rule_host : destination.host;
    std::string lower_host = dns_wire::normalize_host(host);

    auto ensure_ips = [&]() -> const ResolvedAddresses& {
        if (!resolved_cache.has_value()) {
            resolved_cache = resolver.resolve(destination.host);
        }
        return *resolved_cache;
    };

    auto apply_choice = [&](OutboundChoice choice,
                            const std::optional<std::string>& lname) -> Exit {
        switch (choice) {
            case OutboundChoice::Default:
                return default_exit_for(ensure_ips()).value_or(Exit::NativeV4);
            case OutboundChoice::NativeV4: return Exit::NativeV4;
            case OutboundChoice::NativeV6: return Exit::NativeV6;
            case OutboundChoice::WarpV4: return Exit::WarpV4;
            case OutboundChoice::WarpV6: return Exit::WarpV6;
            case OutboundChoice::Landing:
                landing_name = lname;
                return Exit::Landing;
        }
        return Exit::NativeV4;
    };

    for (const auto& rule : rules) {
        for (const auto& line : rule.lines) {
            size_t start = line.find_first_not_of(" \t");
            if (start == std::string::npos || line[start] == '#') continue;
            size_t end = line.find_last_not_of(" \t\r\n");
            std::string trimmed = line.substr(start, end - start + 1);

            bool hit = false;
            if (trimmed.rfind("full:", 0) == 0) {
                hit = (lower_host == dns_wire::normalize_host(trimmed.substr(5)));
            } else if (trimmed.rfind("domain:", 0) == 0) {
                hit = domain_suffix_hit(lower_host, dns_wire::normalize_host(trimmed.substr(7)));
            } else if (trimmed.rfind("keyword:", 0) == 0) {
                hit = (lower_host.find(to_lower(trimmed.substr(8))) != std::string::npos);
            } else if (trimmed.rfind("regexp:", 0) == 0) {
                try {
                    std::regex re(trimmed.substr(7), std::regex::ECMAScript | std::regex::icase);
                    hit = std::regex_search(host, re);
                } catch (...) {
                    hit = false;
                }
            } else if (trimmed.rfind("geosite:", 0) == 0) {
                std::string cat = to_lower(trimmed.substr(8));
                if (cat == "private" || cat == "localhost") {
                    hit = (lower_host == "localhost" || domain_suffix_hit(lower_host, "local") ||
                           domain_suffix_hit(lower_host, "lan"));
                } else if (cat == "cn") {
                    hit = domain_suffix_hit(lower_host, "cn") ||
                          domain_suffix_hit(lower_host, "baidu.com") ||
                          domain_suffix_hit(lower_host, "qq.com") ||
                          domain_suffix_hit(lower_host, "bilibili.com");
                } else {
                    hit = domain_suffix_hit(lower_host, cat) ||
                          (lower_host.find(cat) != std::string::npos);
                }
            } else if (trimmed.rfind("geoip:", 0) == 0 || trimmed.rfind("ip:", 0) == 0) {
                std::string spec =
                    trimmed.substr(trimmed.rfind("geoip:", 0) == 0 ? 6 : 3);
                bool negate = false;
                if (!spec.empty() && spec[0] == '!') {
                    negate = true;
                    spec.erase(0, 1);
                }
                std::string lower_spec = to_lower(spec);
                const auto& ips = ensure_ips().all();
                for (const auto& ip : ips) {
                    bool ip_hit = false;
                    if (lower_spec == "private") {
                        ip_hit = is_private_ip(ip);
                    } else {
                        ip_hit = match_cidr(ip, spec);
                    }
                    if (ip_hit) {
                        hit = true;
                        break;
                    }
                }
                if (negate && !ips.empty()) hit = !hit;
            } else if (trimmed.find('/') != std::string::npos &&
                       dns_wire::ip_literal_family(trimmed.substr(0, trimmed.find('/'))) != 0) {
                for (const auto& ip : ensure_ips().all()) {
                    if (match_cidr(ip, trimmed)) {
                        hit = true;
                        break;
                    }
                }
            } else {
                // Bare entry in `domain` array: matches domain and its subdomains.
                hit = domain_suffix_hit(lower_host, dns_wire::normalize_host(trimmed));
            }
            if (!hit) continue;
            return apply_choice(rule.choice, rule.landing_name);
        }
    }

    return apply_choice(node_default, std::nullopt);
}

bool Outbound::dial_native(const Destination& destination, Handoff& flow, Exit exit,
                           TrafficCounters& counters, const DnsResolver& resolver,
                           std::optional<ResolvedAddresses>& resolved_cache) const {
    if (!resolved_cache.has_value()) {
        QueryStrategy strat =
            (exit == Exit::NativeV4) ? QueryStrategy::UseIPv4 : QueryStrategy::UseIPv6;
        resolved_cache = resolver.resolve(destination.host, strat);
    }
    const auto& candidates =
        (exit == Exit::NativeV4) ? resolved_cache->v4 : resolved_cache->v6;
    if (candidates.empty()) {
        flow.stream->report_connect(false);
        return false;
    }

    int family = (exit == Exit::NativeV4) ? AF_INET : AF_INET6;
    int socktype = (destination.transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = -1;

    for (const auto& ip : candidates) {
        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        if (family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(destination.port);
            if (::inet_pton(AF_INET, ip.c_str(), &sin->sin_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(destination.port);
            if (::inet_pton(AF_INET6, ip.c_str(), &sin6->sin6_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in6);
        }

        int candidate_fd = ::socket(family, socktype, 0);
        if (candidate_fd < 0) continue;
        set_socket_defaults(candidate_fd, destination.transport);
        if (::connect(candidate_fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) == 0) {
            fd = candidate_fd;
            break;
        }
        ::close(candidate_fd);
    }

    if (fd < 0) {
        flow.stream->report_connect(false);
        return false;
    }

    flow.stream->report_connect(true);

    std::atomic<bool> down_done{false};
    std::thread down([&]() {
        uint8_t buffer[64 * 1024];
        for (;;) {
            ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            size_t written = 0;
            try {
                written = flow.stream->write(buffer, static_cast<size_t>(n));
            } catch (...) {
                break;
            }
            counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
            if (written < static_cast<size_t>(n)) break;
            if (down_done.load(std::memory_order_relaxed)) break;
        }
        down_done.store(true, std::memory_order_relaxed);
        if (destination.transport == Transport::Tcp) {
            flow.stream->close_write();
        }
    });

    uint8_t buffer[64 * 1024];
    while (!down_done.load(std::memory_order_relaxed)) {
        size_t n = 0;
        try {
            n = flow.stream->read(buffer, sizeof(buffer));
        } catch (...) {
            break;
        }
        if (n == 0) break;
        size_t sent = 0;
        while (sent < n) {
            ssize_t w = ::send(fd, buffer + sent, n - sent, send_flags());
            if (w <= 0) {
                down_done.store(true, std::memory_order_relaxed);
                break;
            }
            sent += static_cast<size_t>(w);
        }
        counters.uplink[0]->fetch_add(sent, std::memory_order_relaxed);
        counters.uplink[1]->fetch_add(sent, std::memory_order_relaxed);
        counters.uplink[2]->fetch_add(sent, std::memory_order_relaxed);
    }
    if (destination.transport == Transport::Tcp) {
        ::shutdown(fd, SHUT_WR);
    } else {
        ::shutdown(fd, SHUT_RDWR);
    }
    down_done.store(true, std::memory_order_relaxed);
    down.join();
    ::close(fd);
    return true;
}

bool Outbound::dial_landing(const LandingSelection& selection, Handoff& flow,
                            TrafficCounters& counters, Stats& stats,
                            const Destination& destination) const {
    LandingRecursionGuard guard;
    if (!guard.active) {
        flow.stream->report_connect(false);
        return false;
    }

    for (const LandingEndpoint* endpoint : selection.endpoints) {
        std::shared_ptr<InboundStream> remote;
        try {
            remote = endpoint->dial(destination);
        } catch (...) {
            continue;
        }
        if (!remote) continue;

        counters.endpoint_uplink = stats.counter_handle(
            "outbound>>>landing>>>endpoint>>>" + endpoint->name + ">>>traffic>>>uplink");
        counters.endpoint_downlink = stats.counter_handle(
            "outbound>>>landing>>>endpoint>>>" + endpoint->name + ">>>traffic>>>downlink");

        flow.stream->report_connect(true);

        std::atomic<bool> down_done{false};
        std::thread down([&]() {
            uint8_t down_buf[64 * 1024];
            for (;;) {
                size_t n = 0;
                try {
                    n = remote->read(down_buf, sizeof(down_buf));
                } catch (...) {
                    break;
                }
                if (n == 0) break;
                size_t written = 0;
                try {
                    written = flow.stream->write(down_buf, n);
                } catch (...) {
                    break;
                }
                counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
                if (counters.endpoint_downlink) {
                    counters.endpoint_downlink->fetch_add(written, std::memory_order_relaxed);
                }
                if (written < n) break;
                if (down_done.load(std::memory_order_relaxed)) break;
            }
            down_done.store(true, std::memory_order_relaxed);
            if (destination.transport == Transport::Tcp) {
                flow.stream->close_write();
            }
        });

        uint8_t up_buf[64 * 1024];
        while (!down_done.load(std::memory_order_relaxed)) {
            size_t n = 0;
            try {
                n = flow.stream->read(up_buf, sizeof(up_buf));
            } catch (...) {
                break;
            }
            if (n == 0) break;
            size_t sent = 0;
            while (sent < n) {
                size_t w = 0;
                try {
                    w = remote->write(up_buf + sent, n - sent);
                } catch (...) {
                    down_done.store(true, std::memory_order_relaxed);
                    break;
                }
                if (w == 0) {
                    down_done.store(true, std::memory_order_relaxed);
                    break;
                }
                sent += w;
            }
            counters.uplink[0]->fetch_add(sent, std::memory_order_relaxed);
            counters.uplink[1]->fetch_add(sent, std::memory_order_relaxed);
            counters.uplink[2]->fetch_add(sent, std::memory_order_relaxed);
            if (counters.endpoint_uplink) {
                counters.endpoint_uplink->fetch_add(sent, std::memory_order_relaxed);
            }
        }
        if (destination.transport == Transport::Tcp) {
            remote->close_write();
        }
        down_done.store(true, std::memory_order_relaxed);
        down.join();
        return true;
    }
    flow.stream->report_connect(false);
    return false;
}

}  // namespace kerlico
