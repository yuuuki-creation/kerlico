#include "api.hpp"

#include "lshpack.h"

#include <arpa/inet.h>
#include <cstring>
#include <map>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace kerlico {

namespace {

constexpr char kH2Preface[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T',
                                 'T', 'P', '/', '2', '.', '0', '\r', '\n',
                                 '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

constexpr size_t kMaxFrameSize = 16384;
constexpr size_t kMaxMessageSize = 1024 * 1024;
constexpr size_t kMaxHeadersSize = 64 * 1024;
constexpr size_t kMaxStreams = 64;
constexpr int64_t kInitialWindow = 65535;

void set_socket_opts(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

bool read_exact(int fd, uint8_t* out, size_t len, int timeout_ms = 30000) {
    size_t got = 0;
    while (got < len) {
        pollfd pfd{fd, POLLIN, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
        ssize_t n = ::recv(fd, out + got, len - got, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t len, int timeout_ms = 30000) {
    size_t sent = 0;
    while (sent < len) {
        pollfd pfd{fd, POLLOUT, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
        ssize_t n = ::send(fd, data + sent, len - sent, send_flags());
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

std::vector<uint8_t> build_h2_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                    const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out(9 + length);
    out[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(length & 0xFF);
    out[3] = type;
    out[4] = flags;
    uint32_t sid = stream_id & 0x7FFFFFFFu;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (length > 0 && payload != nullptr) {
        std::memcpy(out.data() + 9, payload, length);
    }
    return out;
}

struct H2Frame {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    std::vector<uint8_t> payload;
};

std::optional<H2Frame> read_h2_frame(int fd) {
    uint8_t hdr[9];
    if (!read_exact(fd, hdr, 9)) return std::nullopt;
    uint32_t len = (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
    if (len > kMaxFrameSize) return std::nullopt;
    H2Frame f;
    f.type = hdr[3];
    f.flags = hdr[4];
    f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                   (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                  0x7FFFFFFFu;
    if (len > 0) {
        f.payload.resize(len);
        if (!read_exact(fd, f.payload.data(), len)) return std::nullopt;
    }
    return f;
}

void hpack_encode_pair(lshpack_enc& enc, std::vector<uint8_t>& out, std::string_view name,
                       std::string_view val) {
    std::string scratch;
    scratch.reserve(name.size() + val.size());
    scratch.append(name);
    scratch.append(val);
    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, name.size(), name.size(), val.size());
    uint8_t tmp[1024];
    unsigned char* end = lshpack_enc_encode(&enc, tmp, tmp + sizeof(tmp), &xhdr);
    if (end > tmp) {
        out.insert(out.end(), tmp, end);
    }
}

bool send_grpc_headers(int fd, lshpack_enc& enc, uint32_t stream_id, bool initial,
                       const char* grpc_status) {
    std::vector<uint8_t> block;
    block.reserve(128);
    if (initial) {
        hpack_encode_pair(enc, block, ":status", "200");
        hpack_encode_pair(enc, block, "content-type", "application/grpc");
    }
    if (grpc_status != nullptr) {
        hpack_encode_pair(enc, block, "grpc-status", grpc_status);
    }
    uint8_t flags = (grpc_status != nullptr) ? 0x05 : 0x04;  // END_HEADERS (+ END_STREAM)
    auto frame = build_h2_frame(1, flags, stream_id, block.data(), block.size());
    return write_all(fd, frame.data(), frame.size());
}

// --- Minimal protobuf wire helpers ---

std::optional<std::pair<uint64_t, size_t>> read_varint(const uint8_t* buf, size_t len,
                                                       size_t offset) {
    uint64_t val = 0;
    unsigned shift = 0;
    size_t pos = offset;
    while (pos < len && shift < 64) {
        uint8_t b = buf[pos++];
        if (shift == 63 && b > 1) return std::nullopt;
        val |= uint64_t(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return std::make_pair(val, pos);
        shift += 7;
    }
    return std::nullopt;
}

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

void push_proto_bytes(std::vector<uint8_t>& out, uint32_t field, const uint8_t* data, size_t len) {
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, len);
    out.insert(out.end(), data, data + len);
}

void push_proto_varint(std::vector<uint8_t>& out, uint32_t field, uint64_t val) {
    push_varint(out, (uint64_t(field) << 3) | 0);
    push_varint(out, val);
}

std::optional<std::pair<const uint8_t*, size_t>> unwrap_grpc_message(
    const std::vector<uint8_t>& raw) {
    if (raw.size() < 5 || raw[0] != 0) return std::nullopt;
    uint32_t mlen = (uint32_t(raw[1]) << 24) | (uint32_t(raw[2]) << 16) |
                    (uint32_t(raw[3]) << 8) | uint32_t(raw[4]);
    if (5 + size_t(mlen) != raw.size()) return std::nullopt;
    return std::make_pair(raw.data() + 5, size_t(mlen));
}

std::vector<uint8_t> wrap_grpc_message(const std::vector<uint8_t>& msg) {
    std::vector<uint8_t> out(5 + msg.size());
    out[0] = 0;
    uint32_t mlen = static_cast<uint32_t>(msg.size());
    out[1] = static_cast<uint8_t>((mlen >> 24) & 0xFF);
    out[2] = static_cast<uint8_t>((mlen >> 16) & 0xFF);
    out[3] = static_cast<uint8_t>((mlen >> 8) & 0xFF);
    out[4] = static_cast<uint8_t>(mlen & 0xFF);
    if (!msg.empty()) std::memcpy(out.data() + 5, msg.data(), msg.size());
    return out;
}

bool parse_kv_entry(const uint8_t* data, size_t len, Settings& out) {
    std::string k, v;
    size_t pos = 0;
    while (pos < len) {
        auto tag = read_varint(data, len, pos);
        if (!tag.has_value()) return false;
        pos = tag->second;
        uint64_t wire = tag->first & 0x07;
        uint64_t field = tag->first >> 3;
        if (wire != 2) return false;
        auto slen = read_varint(data, len, pos);
        if (!slen.has_value() || pos + slen->first > len) return false;
        pos = slen->second;
        if (pos + slen->first > len) return false;
        std::string text(reinterpret_cast<const char*>(data + pos), slen->first);
        pos += slen->first;
        if (field == 1) {
            k = std::move(text);
        } else if (field == 2) {
            v = std::move(text);
        } else {
            return false;
        }
    }
    if (k.empty()) return false;
    out[k] = std::move(v);
    return true;
}

struct ParsedGrpcFields {
    std::string f1;
    std::string f2;
    Settings settings;
};

std::optional<ParsedGrpcFields> parse_unary_proto(const uint8_t* buf, size_t len,
                                                  size_t max_text_field, bool allow_settings) {
    ParsedGrpcFields res;
    size_t pos = 0;
    while (pos < len) {
        auto tag = read_varint(buf, len, pos);
        if (!tag.has_value()) return std::nullopt;
        pos = tag->second;
        uint64_t wire = tag->first & 0x07;
        uint64_t field = tag->first >> 3;
        if (wire != 2) return std::nullopt;
        auto slen = read_varint(buf, len, pos);
        if (!slen.has_value()) return std::nullopt;
        pos = slen->second;
        if (pos + slen->first > len) return std::nullopt;
        if (field == 1 && max_text_field >= 1) {
            res.f1.assign(reinterpret_cast<const char*>(buf + pos), slen->first);
        } else if (field == 2 && max_text_field >= 2) {
            res.f2.assign(reinterpret_cast<const char*>(buf + pos), slen->first);
        } else if (field == 3 && allow_settings) {
            if (!parse_kv_entry(buf + pos, slen->first, res.settings)) return std::nullopt;
        } else {
            return std::nullopt;
        }
        pos += slen->first;
    }
    return res;
}

enum class GrpcMethod { Unknown, StatsGet, UsersAdd, UsersRemove };

struct H2StreamState {
    GrpcMethod method{GrpcMethod::Unknown};
    size_t header_bytes{0};
    int64_t send_window{kInitialWindow};
    std::vector<uint8_t> recv_data;
    bool sending{false};
    std::vector<uint8_t> send_data;
    size_t sent_offset{0};
};

}  // namespace

GrpcApiServer::GrpcApiServer(Stats& stats, UserAddHandler on_add, UserRemoveHandler on_remove)
    : stats_(stats), on_add_(std::move(on_add)), on_remove_(std::move(on_remove)) {}

GrpcApiServer::~GrpcApiServer() { stop(); }

bool GrpcApiServer::start(const std::string& address, uint16_t port) {
    stop();
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, address.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, address.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    listen_fd_ = ::socket(family, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        ::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(listen_fd_, 64) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        bound_port_ = ntohs(family == AF_INET
                                ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                                : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }
    stopping_.store(false);
    accept_thread_ = std::thread(&GrpcApiServer::accept_loop, this);
    return true;
}

void GrpcApiServer::stop() {
    stopping_.store(true);
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (accept_thread_.joinable()) accept_thread_.join();
}

void GrpcApiServer::accept_loop() {
    while (!stopping_.load()) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (::poll(&pfd, 1, 200) <= 0) continue;
        int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) {
            if (stopping_.load()) break;
            continue;
        }
        set_socket_opts(client);
        std::thread(&GrpcApiServer::serve_connection, this, client).detach();
    }
}

void GrpcApiServer::serve_connection(int fd) {
    uint8_t preface[24];
    if (!read_exact(fd, preface, 24) || std::memcmp(preface, kH2Preface, 24) != 0) {
        ::close(fd);
        return;
    }

    // Send server SETTINGS (SETTINGS_MAX_CONCURRENT_STREAMS = 64).
    const uint8_t srv_settings[6] = {0x00, 0x03, 0x00, 0x00, 0x00,
                                     static_cast<uint8_t>(kMaxStreams)};
    auto settings_frame = build_h2_frame(4, 0, 0, srv_settings, sizeof(srv_settings));
    if (!write_all(fd, settings_frame.data(), settings_frame.size())) {
        ::close(fd);
        return;
    }

    lshpack_dec dec;
    lshpack_dec_init(&dec);
    lshpack_enc enc;
    if (lshpack_enc_init(&enc) != 0) {
        lshpack_dec_cleanup(&dec);
        ::close(fd);
        return;
    }
    // Disable dynamic encoder table so responses never depend on peer table state.
    lshpack_enc_set_max_capacity(&enc, 0);

    std::map<uint32_t, H2StreamState> streams;
    int64_t conn_window = kInitialWindow;
    int64_t initial_stream_window = kInitialWindow;
    uint32_t last_stream_id = 0;

    auto flush_sending = [&]() -> bool {
        std::vector<uint32_t> done_ids;
        for (auto& [sid, st] : streams) {
            if (!st.sending) continue;
            while (st.sent_offset < st.send_data.size() && conn_window > 0 &&
                   st.send_window > 0) {
                size_t credit = static_cast<size_t>(std::min(conn_window, st.send_window));
                size_t chunk =
                    std::min({kMaxFrameSize, credit, st.send_data.size() - st.sent_offset});
                auto df = build_h2_frame(0, 0, sid, st.send_data.data() + st.sent_offset, chunk);
                if (!write_all(fd, df.data(), df.size())) return false;
                st.sent_offset += chunk;
                conn_window -= static_cast<int64_t>(chunk);
                st.send_window -= static_cast<int64_t>(chunk);
            }
            if (st.sent_offset == st.send_data.size()) {
                if (!send_grpc_headers(fd, enc, sid, /*initial=*/false, "0")) return false;
                done_ids.push_back(sid);
            }
        }
        for (uint32_t sid : done_ids) streams.erase(sid);
        return true;
    };

    auto finish_request = [&](uint32_t sid) -> bool {
        auto it = streams.find(sid);
        if (it == streams.end() || it->second.sending) return false;
        H2StreamState& st = it->second;

        const char* status = "0";
        std::vector<uint8_t> reply_proto;

        if (st.method == GrpcMethod::Unknown) {
            status = "12";
        } else {
            auto msg = unwrap_grpc_message(st.recv_data);
            if (!msg.has_value()) {
                status = "3";
            } else if (st.method == GrpcMethod::StatsGet) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 1, false);
                if (!parsed.has_value()) {
                    status = "3";
                } else {
                    uint64_t val = stats_.get(parsed->f1);
                    push_proto_bytes(reply_proto, 1,
                                     reinterpret_cast<const uint8_t*>(parsed->f1.data()),
                                     parsed->f1.size());
                    push_proto_varint(reply_proto, 2, val);
                }
            } else if (st.method == GrpcMethod::UsersAdd) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 2, true);
                if (!parsed.has_value() || parsed->f1.empty() || parsed->f2.empty()) {
                    status = "3";
                } else {
                    bool ok = on_add_ && on_add_(parsed->f1, parsed->f2, parsed->settings);
                    status = ok ? "0" : "5";
                }
            } else if (st.method == GrpcMethod::UsersRemove) {
                auto parsed = parse_unary_proto(msg->first, msg->second, 2, false);
                if (!parsed.has_value() || parsed->f1.empty() || parsed->f2.empty()) {
                    status = "3";
                } else {
                    bool ok = on_remove_ && on_remove_(parsed->f1, parsed->f2);
                    status = ok ? "0" : "5";
                }
            }
        }

        if (std::strcmp(status, "0") != 0) {
            if (!send_grpc_headers(fd, enc, sid, /*initial=*/true, status)) return false;
            streams.erase(it);
            return true;
        }
        if (!send_grpc_headers(fd, enc, sid, /*initial=*/true, nullptr)) return false;
        st.sending = true;
        st.send_data = wrap_grpc_message(reply_proto);
        st.sent_offset = 0;
        st.recv_data.clear();
        return flush_sending();
    };

    while (!stopping_.load()) {
        auto frame_opt = read_h2_frame(fd);
        if (!frame_opt.has_value()) break;
        H2Frame frame = std::move(*frame_opt);
        bool end_stream = (frame.flags & 0x01) != 0;

        if (frame.type == 4) {  // SETTINGS
            if (frame.stream_id != 0 || (frame.payload.size() % 6) != 0) break;
            if ((frame.flags & 0x01) != 0) {
                if (!frame.payload.empty()) break;
                continue;
            }
            bool bad_settings = false;
            for (size_t off = 0; off < frame.payload.size(); off += 6) {
                uint16_t key =
                    static_cast<uint16_t>((uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                               (uint32_t(frame.payload[off + 3]) << 16) |
                               (uint32_t(frame.payload[off + 4]) << 8) |
                               uint32_t(frame.payload[off + 5]);
                if (key == 4) {  // INITIAL_WINDOW_SIZE
                    if (val > 0x7FFFFFFFu) {
                        bad_settings = true;
                        break;
                    }
                    int64_t delta = int64_t(val) - initial_stream_window;
                    for (auto& [_, st] : streams) st.send_window += delta;
                    initial_stream_window = int64_t(val);
                } else if (key == 5) {  // MAX_FRAME_SIZE
                    if (val < 16384 || val > 16777215) {
                        bad_settings = true;
                        break;
                    }
                }
            }
            if (bad_settings) break;
            auto ack = build_h2_frame(4, 0x01, 0, nullptr, 0);
            if (!write_all(fd, ack.data(), ack.size())) break;
            if (!flush_sending()) break;
        } else if (frame.type == 6) {  // PING
            if (frame.stream_id != 0 || frame.payload.size() != 8) break;
            if ((frame.flags & 0x01) == 0) {
                auto pong = build_h2_frame(6, 0x01, 0, frame.payload.data(), 8);
                if (!write_all(fd, pong.data(), pong.size())) break;
            }
        } else if (frame.type == 8) {  // WINDOW_UPDATE
            if (frame.payload.size() != 4) break;
            uint32_t inc = ((uint32_t(frame.payload[0]) << 24) |
                            (uint32_t(frame.payload[1]) << 16) |
                            (uint32_t(frame.payload[2]) << 8) |
                            uint32_t(frame.payload[3])) &
                           0x7FFFFFFFu;
            if (inc == 0) break;
            if (frame.stream_id == 0) {
                conn_window += int64_t(inc);
            } else if (auto it = streams.find(frame.stream_id); it != streams.end()) {
                it->second.send_window += int64_t(inc);
            }
            if (!flush_sending()) break;
        } else if (frame.type == 3) {  // RST_STREAM
            if (frame.stream_id == 0 || frame.payload.size() != 4) break;
            streams.erase(frame.stream_id);
        } else if (frame.type == 7) {  // GOAWAY
            break;
        } else if (frame.type == 1) {  // HEADERS
            if (frame.stream_id == 0) break;
            bool initial = frame.stream_id > last_stream_id;
            if (initial) {
                if ((frame.stream_id % 2) == 0 || streams.size() >= kMaxStreams) break;
                last_stream_id = frame.stream_id;
                H2StreamState st;
                st.send_window = initial_stream_window;
                streams.emplace(frame.stream_id, std::move(st));
            } else if (!end_stream) {
                break;
            }
            auto it = streams.find(frame.stream_id);
            if (it == streams.end() || it->second.sending) break;

            // Strip optional PADDED / PRIORITY prefixes.
            size_t start = 0;
            size_t end = frame.payload.size();
            if ((frame.flags & 0x08) != 0) {
                if (end < 1) break;
                uint8_t pad = frame.payload[0];
                start += 1;
                if (start + pad > end) break;
                end -= pad;
            }
            if ((frame.flags & 0x20) != 0) {
                if (start + 5 > end) break;
                start += 5;
            }
            std::vector<uint8_t> block(frame.payload.begin() + static_cast<std::ptrdiff_t>(start),
                                       frame.payload.begin() + static_cast<std::ptrdiff_t>(end));
            uint8_t cur_flags = frame.flags;
            bool cont_ok = true;
            while ((cur_flags & 0x04) == 0) {  // END_HEADERS
                auto next = read_h2_frame(fd);
                if (!next.has_value() || next->type != 9 || next->stream_id != frame.stream_id ||
                    block.size() + next->payload.size() > kMaxHeadersSize) {
                    cont_ok = false;
                    break;
                }
                block.insert(block.end(), next->payload.begin(), next->payload.end());
                cur_flags = next->flags;
            }
            if (!cont_ok || it->second.header_bytes + block.size() > kMaxHeadersSize) break;
            it->second.header_bytes += block.size();

            if (!block.empty()) {
                const unsigned char* src = block.data();
                const unsigned char* src_end = src + block.size();
                std::vector<char> dec_buf(16384);
                bool hpack_ok = true;
                while (src < src_end) {
                    lsxpack_header_t xhdr;
                    lsxpack_header_prepare_decode(&xhdr, dec_buf.data(), 0, dec_buf.size());
                    if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) {
                        hpack_ok = false;
                        break;
                    }
                    std::string_view name(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                    std::string_view val(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                    if (initial && name == ":path") {
                        if (val == "/kerlico.Stats/Get") {
                            it->second.method = GrpcMethod::StatsGet;
                        } else if (val == "/kerlico.Users/Add") {
                            it->second.method = GrpcMethod::UsersAdd;
                        } else if (val == "/kerlico.Users/Remove") {
                            it->second.method = GrpcMethod::UsersRemove;
                        } else {
                            it->second.method = GrpcMethod::Unknown;
                        }
                    }
                }
                if (!hpack_ok) break;
            }
            if (end_stream && !finish_request(frame.stream_id)) break;
        } else if (frame.type == 0) {  // DATA
            auto it = streams.find(frame.stream_id);
            if (it == streams.end() || it->second.sending) break;
            size_t start = 0;
            size_t end = frame.payload.size();
            if ((frame.flags & 0x08) != 0) {
                if (end < 1) break;
                uint8_t pad = frame.payload[0];
                start += 1;
                if (start + pad > end) break;
                end -= pad;
            }
            size_t data_len = end - start;
            if (it->second.recv_data.size() + data_len > kMaxMessageSize) break;
            it->second.recv_data.insert(
                it->second.recv_data.end(),
                frame.payload.begin() + static_cast<std::ptrdiff_t>(start),
                frame.payload.begin() + static_cast<std::ptrdiff_t>(end));
            if (!frame.payload.empty()) {
                uint32_t credit = static_cast<uint32_t>(frame.payload.size());
                uint8_t cbytes[4] = {static_cast<uint8_t>((credit >> 24) & 0xFF),
                                     static_cast<uint8_t>((credit >> 16) & 0xFF),
                                     static_cast<uint8_t>((credit >> 8) & 0xFF),
                                     static_cast<uint8_t>(credit & 0xFF)};
                auto wu0 = build_h2_frame(8, 0, 0, cbytes, 4);
                if (!write_all(fd, wu0.data(), wu0.size())) break;
                if (!end_stream) {
                    auto wus = build_h2_frame(8, 0, frame.stream_id, cbytes, 4);
                    if (!write_all(fd, wus.data(), wus.size())) break;
                }
            }
            if (end_stream && !finish_request(frame.stream_id)) break;
        }
    }

    lshpack_enc_cleanup(&enc);
    lshpack_dec_cleanup(&dec);
    ::close(fd);
}

}  // namespace kerlico
