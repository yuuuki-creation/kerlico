# Kerlico

多协议代理**服务端**，C++20 从零实现（2026-12 起只做服务端，客户端不在范围内）。总体设计、支持协议范围与架构见 [docs/project.md](docs/project.md)。连入本服务端的客户端由外部任意实现（官方 mita、Xray、sing-box 等）。

## 分支

- `main`：C++ 重写进行中。
- `archive/rust`：完整 Rust 实现的历史归档（2026-12 冻结）。
- `archive/unsupported-combinations`：裁剪掉的协议组合的更早归档。
- `old`：永不参考。

## 当前状态

- `src/core`：领域类型（Destination/Exit/OutboundChoice/Settings）。
- `src/outbound`：统一出站模块——五种出口、节点规则、命名多落地与有序 failover、Xray 风格计数。
- `src/inbound`：SOCKS5 入站（noauth/password、CONNECT；UDP ASSOCIATE 为占位）。
- `third_party/boringssl`：TLS/加密栈源码（本机 cmake 构建）。

## 构建与测试

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S . -B build
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

路线图（协议移植顺序 ss2022 → wg → openvpn → anytls → mieru → hy2 → vless）见 `docs/project.md` §7。
