# Kerlico

多协议代理**服务端**，C++20 从零实现（只做服务端，唯一可执行程序 `kerlico-server`，客户端不在本仓库范围内）。总体设计、支持协议范围与架构图见 [docs/project.md](docs/project.md)。

连入本服务端的客户端由外部任意标准实现（`Xray`、`sing-box`、`Hysteria 2`、`shadowsocks-rust`、`mita`/`mihomo`、`WireGuard`、`OpenVPN` 等），各入站节点也可按节点级分流规则将流量转发至任意第三方服务端创建的远端落地节点。

## 支持协议矩阵

### 服务端入站（11 种组合）

1. `ss2022`（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`，TCP + UDP）
2. `ss` / `shadowsocks`（经典 AEAD：`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`，TCP + UDP）
3. `socks5`（`noauth` / `password`，CONNECT + UDP ASSOCIATE）
4. `vless + tcp + XTLS-Vision + REALITY`（含 `CommandMux` / `XUDP` 与 Linux 内核 `splice()` 零拷贝直通）
5. `vless + xhttp + REALITY`（HTTP/2 载体，`stream-one` / `packet-up` / `auto`）
6. `AnyTLS + TLS`（含 UoT v1/v2）
7. `AnyTLS + ShadowTLS v1/v2/v3`
8. `mieru`（TCP / UDP 外层载体，与官方 `mita` 互通）
9. `hy2`（Hysteria 2 QUIC/HTTP3 + UDP Datagram 分片重组 + Salamander 混淆）
10. `wg`（WireGuard Noise_IKpsk2 + 内置用户态 IPv4/IPv6 TCP/UDP 栈）
11. `openvpn + tcp`（OpenVPN 2.x TLS-Crypt / AEAD 数据面 + 内置用户态 TCP/UDP 栈）

### 落地拨号器（8 种协议）

`vless`、`anytls`、`socks`、`ss2022`、`ss`（`shadowsocks`）、`mieru`、`hy2`、`wg`（支持命名端点与固定顺序多落地 `landingPolicies` 故障自动转移，以及节点级 `landingAccess` 权限隔离）。

### 核心组件

- `src/dns`（`libkerlico-dns`）：独立 DNS 模块，节点通过出站模块默认调用；支持 `hosts`、`queryStrategy`、RFC 1035 上游（支持经指定出口/落地策略查询与 `TC=1` TCP 回退）、TTL 缓存、FakeDNS（规则匹配前自动还原）与 UDP/TCP 监听。
- `src/outbound`（`libkerlico-outbound`）：唯一拨号模块、预编译节点级分流规则、TLS SNI / HTTP `Host` 嗅探、有序多落地 failover 与无锁流量统计。
- `src/server`（`kerlico-server`）：配置校验（`-c <config.json>` / `-t`）与 gRPC over HTTP/2 管理接口（`Users/Add`、`Users/Remove`、`Stats/Get`）。

## 构建与测试

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

## 分支说明

- `main`：C++20 服务端实现。
- `archive/rust`：旧 Rust 实现历史归档（冻结，不再维护）。
- `archive/unsupported-combinations`：裁剪前的更早历史归档。
