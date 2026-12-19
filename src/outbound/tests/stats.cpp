#include "../outbound.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico;

// A stream pair used in-memory for tests.
class LoopStream : public InboundStream {
public:
    explicit LoopStream(std::string initial = "") : pending_(std::move(initial)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty() && closed_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        written_.insert(written_.end(), data, data + length);
        return length;
    }

    void push(std::string data) {
        std::lock_guard<std::mutex> lock(mutex_);
        pending_.insert(pending_.end(), data.begin(), data.end());
        ready_.notify_all();
    }

    void close_input() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        ready_.notify_all();
    }

    std::string take_written() {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::move(written_);
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    bool closed_{false};
    std::string written_;
};

int main() {
    Stats stats;
    stats.add("user>>>alice>>>traffic>>>uplink", 12);
    stats.add("user>>>alice>>>traffic>>>uplink", 7);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 19);
    assert(stats.get("user>>>bob>>>traffic>>>uplink") == 0);

    auto counters = stats.bind("alice", "node-a", "native-v4");
    counters.uplink[0]->fetch_add(5);
    counters.uplink[2]->fetch_add(5);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 24);
    assert(stats.get("outbound>>>native-v4>>>traffic>>>uplink") == 5);
    assert(stats.get("inbound>>>node-a>>>traffic>>>uplink") == 0);

    // The landing registry resolves default and named policies.
    Outbound outbound;
    outbound.add_landing_endpoint({"e1", [](const Destination&) { return nullptr; }});
    outbound.add_landing_endpoint({"e2", [](const Destination&) { return nullptr; }});
    outbound.add_landing_policy({"pool", {"e1", "e2"}});
    outbound.set_default_landing_policy("pool");

    auto bare = outbound.resolve_landing(std::nullopt);
    assert(bare.has_value() && bare->endpoints.size() == 2);
    assert(bare->endpoints[0]->name == "e1" && bare->endpoints[1]->name == "e2");

    auto named = outbound.resolve_landing(std::string("e2"));
    assert(named.has_value() && named->endpoints.size() == 1 && named->endpoints[0]->name == "e2");

    auto missing = outbound.resolve_landing(std::string("nope"));
    assert(!missing.has_value());

    std::printf("stats and landing registry tests ok\n");
    return 0;
}
