#include "server.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>

#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

namespace {

constexpr const char* kKerlicoVersion = "2.0.0";
std::atomic<bool> g_stop_requested{false};

void on_signal(int) {
    g_stop_requested.store(true);
}

std::optional<std::string> read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void print_usage(const char* argv0) {
    std::fprintf(stderr,
                 "Usage: %s [-c|--config <config.json>] [-t|--check] [-v|--version]\n",
                 argv0);
}

}  // namespace

int main(int argc, char** argv) {
#if defined(__linux__) && defined(__GLIBC__)
    ::mallopt(M_ARENA_MAX, 2);
    ::mallopt(M_TRIM_THRESHOLD, 64 * 1024);
#endif
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    std::string config_path;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--version") {
            std::printf("kerlico-server %s\n", kKerlicoVersion);
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "-t" || arg == "--test" || arg == "--check") {
            check_only = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (!arg.empty() && arg[0] != '-' && config_path.empty()) {
            config_path = std::move(arg);
            continue;
        }
        print_usage(argv[0]);
        return 2;
    }

    if (config_path.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    auto text = read_file_text(config_path);
    if (!text.has_value()) {
        std::fprintf(stderr, "failed to read config file: %s\n", config_path.c_str());
        return 1;
    }

    std::string error;
    auto parsed = kerlico::ServerConfig::parse(*text, error);
    if (!parsed.has_value()) {
        std::fprintf(stderr, "config invalid: %s\n", error.c_str());
        return 1;
    }
    if (check_only) {
        std::printf("config ok\n");
        return 0;
    }

    kerlico::Server server;
    if (!server.run(*text, error)) {
        std::fprintf(stderr, "server start failed: %s\n", error.c_str());
        return 1;
    }

    while (!g_stop_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return 0;
}
