#pragma once

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

namespace kerlico {

// Uniform low-latency, high-throughput TCP socket tuning applied to all
// inbound-accepted and outbound-connected TCP sockets:
//   - SO_NOSIGPIPE = 1 (macOS/BSD)
//   - TCP_NODELAY = 1
//   - TCP_CONGESTION = "bbr" (Linux: enables kernel BBR per socket whenever
//     tcp_bbr is available, even if sysctl defaults to cubic; silently falls
//     back to kernel default if unsupported)
//   - TCP_NOTSENT_LOWAT = 128 KiB (caps kernel unsent queue bufferbloat while
//     keeping high-BDP / splice() pipelines fed)
inline void tune_tcp_socket(int fd) noexcept {
    if (fd < 0) return;
#ifdef SO_NOSIGPIPE
    int nosig = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef TCP_CONGESTION
    static constexpr char kBbr[] = "bbr";
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, kBbr, sizeof(kBbr) - 1);
#endif
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 131072;  // 128 KiB
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

}  // namespace kerlico
