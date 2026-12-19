#include "../outbound.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>

using namespace kerlico;

namespace {

class EchoStream : public InboundStream {
public:
    explicit EchoStream(bool alive) : alive_(alive) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || !more_; });
        if (pending_.empty() && !more_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!alive_) throw OpenError(OpenError::Kind::Transport);
        received_.insert(received_.end(), data, data + length);
        pending_.insert(pending_.end(), data, data + length);
        ready_.notify_all();
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(mutex_);
        more_ = false;
        ready_.notify_all();
    }

    void finish() {
        close_write();
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    std::string received_;
    bool more_{true};
    bool alive_;
};

class UserStream : public InboundStream {
public:
    size_t read(uint8_t* buffer, size_t capacity) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (at_end_) return 0;
        std::string payload = "ping";
        size_t n = std::min(capacity, payload.size());
        std::memcpy(buffer, payload.data(), n);
        at_end_ = true;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        received_.insert(received_.end(), data, data + length);
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    bool connected{false};

    void report_connect(bool ok) override { connected = ok; }

private:
    std::mutex mutex_;
    std::string received_;
    bool at_end_{false};
};

int g_dial_attempts = 0;

}  // namespace

int main() {
    // Policy [bad, good]: the first dial throws, failover reaches the second.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"bad", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_endpoint({"good", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"bad", "good"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(user->connected);
        assert(user->received() == "ping");
    }

    // All endpoints fail: the dial fails once per endpoint, then the flow ends.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"a", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return nullptr;
        }});
        outbound.add_landing_endpoint({"b", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(!outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(!user->connected);
    }

    // A named endpoint rule picks that endpoint exactly, not the whole policy.
    {
        Outbound outbound;
        int dialed_a = 0, dialed_b = 0;
        outbound.add_landing_endpoint({"a", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_a;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"b", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_b;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule rule;
        rule.lines = {"keyword:example"};
        rule.choice = OutboundChoice::Landing;
        rule.landing_name = "b";
        std::vector<Rule> rules{rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(dialed_a == 0 && dialed_b == 1);
    }

    // The node default landing uses the node's own policy before the global one.
    {
        Outbound outbound;
        int global_dials = 0, node_dials = 0;
        outbound.add_landing_endpoint({"g", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++global_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"n", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++node_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"global-pool", {"g"}});
        outbound.add_landing_policy({"node-pool", {"n"}});
        outbound.set_default_landing_policy("global-pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        std::vector<Rule> no_rules;

        Stats stats;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Landing, stats,
                                 std::string("node-pool")));
        assert(global_dials == 0 && node_dials == 1);
    }

    std::printf("landing failover tests ok\n");
    return 0;
}
