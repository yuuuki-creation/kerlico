# Kerlico 项目总体设计

本文是整个项目的唯一总体设计文档：说明项目做什么、支持哪些协议组合、各部分架构与关键细节。所有架构图用 mermaid 表示。实现语言为 C++20。

> 分支约定：既有 Rust 实现已整体归档在分支 `archive/rust`（及更早的 `archive/unsupported-combinations`），`old` 分支永不参考。主分支从零开始 C++ 重写，以本文档为准。

> **范围（2026-12-18 起）：只做服务端。** 客户端（本机 SOCKS5/HTTP 入口、TUN 设备、代理上游入口）不在本仓库范围内。协议的"客户端"代码只在一种情况下存在：作为服务端的**落地**（服务端以该协议的客户端身份去拨远端代理）。

## 1. 项目做什么

Kerlico 服务端是一个多协议代理服务端：

- 一个进程同时运行多个入站节点（相同或不同协议、不同端口与凭据），每个节点可以配置自己的分流规则与默认出口；
- 统一出站模块负责拨号；
- 支持多落地（多上游出口节点）与故障自动转移（不做负载均衡）；
- 带 gRPC 管理 API（用户增删、流量统计）。

### 1.1 支持的协议组合（服务端入站 / 落地）

| # | 组合 | 说明 |
|---|------|------|
| 1 | ss2022 | Shadowsocks 2022（SIP022：`2022-blake3-aes-128-gcm` / `256-gcm` / `chacha20-poly1305`） |
| 2 | ss / shadowsocks | 经典 Shadowsocks AEAD（SIP004：`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`，TCP + UDP） |
| 3 | socks5 | 带密码与不带密码两种认证 |
| 4 | vless + tcp + XTLS-Vision + REALITY | tcp/raw 载体 |
| 5 | vless + xhttp + REALITY | XHTTP（H2）载体 |
| 6 | AnyTLS + TLS | |
| 7 | AnyTLS + ShadowTLS v1/v2/v3 | |
| 8 | mieru | 与官方 mita/mihomo 互通 |
| 9 | hy2 | Hysteria 2 |
| 10 | wg | WireGuard |
| 11 | openvpn + tcp | 仅 TCP 外层载体 |

其它组合一律不支持（历史实现归档于 `archive/unsupported-combinations`）。

落地（服务端把整条流交给远端代理）支持：VLESS、AnyTLS、SOCKS5、SS2022、SS（AEAD）、mieru、Hy2、WireGuard。OpenVPN 无落地能力。

## 2. 总体架构

### 2.1 进程与模块划分

```mermaid
flowchart TB
    subgraph SERVER["kerlico-server 进程（唯一可执行程序）"]
        subgraph NODES["入站节点（可多个，同/异协议）"]
            N1["节点A vless:443<br/>rules/outbound"]
            N2["节点B socks5:1080<br/>rules/outbound"]
            N3["节点C hy2:8443<br/>rules/outbound"]
        end
        SCHED["调度线程<br/>轮询各节点就绪流"]
        OUT["统一出站模块<br/>src/outbound"]
        DNS["DNS 模块<br/>hosts/上游/监听"]
        FAKE["FakeDNS / 嗅探"]
        STATS["Stats 计数"]
        API["gRPC 管理 API<br/>Users/Stats"]
        subgraph EXITS["五种出口 Exit"]
            E1["NativeV4/V6"]
            E2["WarpV4/V6"]
            E3["Landing → 多落地策略"]
        end
        LAND["落地客户端池<br/>vless/anytls/socks/ss2022/mieru/hy2/wg"]
    end
    PEER["远端代理客户端<br/>（外部任意实现）"] -->|"公网 协议握手"| NODES
    NODES --> SCHED --> OUT
    SCHED --> FAKE
    FAKE --> OUT
    OUT --> DNS
    OUT --> E1 & E2
    E3 --> LAND --> NET1["公网<br/>上游落地节点"]
    OUT --> STATS
    API --> STATS
```

要点：

1. **入站不拨号**：协议入站完成认证后交出 `Handoff`（节点、用户、目标、字节流），拨号只在出站模块。
2. **一个进程多个节点**：每个节点独立监听、独立凭据、独立规则与默认出口。
3. **落地是出站模块的出口之一**：`Landing` 出口后面是多落地策略与多个命名落地端点。

### 2.2 一条流的完整生命周期（服务端）

```mermaid
sequenceDiagram
    participant C as 外部代理客户端
    participant I as 入站节点
    participant S as 调度线程
    participant R as 路由(FakeDNS/嗅探/规则)
    participant O as 出站模块
    participant L as 落地策略
    participant T as 目标

    C->>I: 协议握手 + 请求目标
    I->>I: 认证、解析目标
    I->>S: Handoff(节点,用户,目标,流)
    S->>R: 取就绪流
    R->>R: FakeDNS还原(可选) / 嗅探主机名
    R->>R: 依序匹配节点规则(domain/full/keyword/regexp/geosite/geoip)
    R->>R: 未命中→节点默认出口; 内置私网规则
    R-->>O: Exit + DialTarget
    alt Exit = Native/Warp
        O->>T: 直接拨号(一次,失败即终止)
    else Exit = Landing
        O->>L: 按策略解析出的有序端点列表
        L->>L: 端点1失败→端点2…(仅提交用户数据前)
        L-->>O: 已建立的远端流
    end
    O->>T: 双向复制,计数
    T-->>C: 回程经同一节点写回
```

### 2.3 五种出口与默认选择

| 节点选择 | 目标 | 本机原生 | 出口 |
|---|---|---|---|
| Manual(任一) | 任意 | 任意 | 指定出口 |
| Default | 有 IPv4 | 有 v4 | NativeV4 |
| Default | 有 IPv4 | 无 v4 | WarpV4 |
| Default | 只有 IPv6 | 有 v6 | NativeV6 |
| Default | 只有 IPv6 | 无 v6 | WarpV6 |

选定出口后**只拨一次**，失败即结束该流；不做出口间自动兜底。`Landing` 只在规则或节点明确指定时使用。

```mermaid
flowchart LR
    F["Handoff"] --> P1{"目标为 IP 字面量?"}
    P1 -- 否/UDP会话 --> SN{"嗅探主机名?"}
    SN -- 是 --> RU["rule_host"]
    P1 -- 是 --> NR["无规则主机名"]
    SN -- 否 --> NR
    RU & NR --> M{"节点规则按序匹配"}
    M -- 命中 --> CH["规则 OutboundChoice"]
    M -- 未命中 --> FB["节点默认 OutboundChoice"]
    CH & FB --> PV{"私网/本机地址?"}
    PV -- 是 --> NAT["Native 同族"]
    PV -- 否 --> FIN["Exit"]
    FIN --> D{Exit?}
    D -- NativeV4/V6 --> DN["原生拨号"]
    D -- WarpV4/V6 --> DW["WARP 隧道"]
    D -- Landing --> DL["落地策略→命名端点→failover"]
```

## 3. 多落地扩展模式（核心新特性）

### 3.1 配置模型

```json
{
  "landings": {
    "hk-socks-a": { "protocol": "socks", "address": "203.0.113.10", "port": 1080, "settings": { "user": "u", "pass": "p" } },
    "hk-socks-b": { "protocol": "socks", "address": "203.0.113.11", "port": 1080, "settings": { } },
    "us-vless":   { "protocol": "vless", "address": "198.51.100.5", "port": 443, "settings": { "id": "...", "security": "reality", "flow": "xtls-rprx-vision", "serverName": "www.example.com", "publicKey": "...", "shortId": "12ab" } }
  },
  "landingPolicies": {
    "pool-a": { "targets": ["hk-socks-a", "hk-socks-b", "us-vless"] }
  },
  "defaultLandingPolicy": "pool-a"
}
```

节点级权限与默认：

```json
{
  "tag": "node1",
  "protocol": "socks",
  "listen": "0.0.0.0",
  "port": 1080,
  "outbound": "default",
  "landingPolicy": "pool-a",
  "landingAccess": ["pool-a", "hk-socks-b"],
  "rules": [
    { "geosite": ["netflix"], "outbound": "landing:pool-a" },
    { "domain": ["example.com"], "outbound": "landing:hk-socks-b" }
  ]
}
```

规则 `outbound` 取值扩展：

- `default` / `native-v4` / `native-v6` / `warp-v4` / `warp-v6`：同现有。
- `landing`：走节点 `landingPolicy`，未配置则全局 `defaultLandingPolicy`，都没有则失败。
- `landing:<name>`：按名字引用 landing policy 或单个落地端点；名字全局唯一（policy 与 endpoint 不允许重名）。

### 3.2 解析与权限体系

```mermaid
flowchart TB
    CFG["配置解析"] --> EP["landings: 命名端点注册表<br/>校验: 名字唯一、协议已编译、port≠0"]
    CFG --> POL["landingPolicies: 命名策略<br/>校验: targets 非空且都存在、与端点名不重名"]
    CFG --> DEF["defaultLandingPolicy: 全局默认<br/>校验: 必须指向已存在的 policy"]
    CFG --> NODE["每节点: landingPolicy / landingAccess"]
    NODE --> CHK1{"节点 landingPolicy<br/>存在?"}
    CHK1 -- 否且全局默认有 --> OK1["用全局默认"]
    CHK1 -- 否且无默认 --> BARE["节点裸 landing 失败"]
    NODE --> CHK2{"landingAccess 指定?"}
    CHK2 -- 未指定 --> ALL["允许全部 policy 与 endpoint"]
    CHK2 -- 指定 --> STRICT["只允许列表中的名字;<br>空列表=禁止一切 landing"]
    CHK2 -- 非法名字 --> REJECT["启动失败(不静默回退)"]
    EP & POL --> REG["出站模块内的注册表<br/>(端点→拨号函数+设置+关联池)"]
    DEF --> REG
```

权限边界：

1. **入站节点是认证边界**。用户只属于节点；API 增删用户只影响该节点。
2. **用户/协议设置不能指定 landing**。只有服务端管理员配置（节点级字段与规则）可以。
3. **落地凭据不外泄**：不进日志、不进 API、不回错误消息（错误只说 “landing dial failed”）。
4. **节点只能使用它被授权的 policy/endpoint**；未授权名字在启动时直接拒绝。
5. **递归保护**：落地客户端的载体拨号禁止再选择任何 `Landing`（沿用 `landing_allowed=false` 的 landing runtime，泛化到多 landing）。
6. **管理 API 只读流量、增删用户**，不改 landing/规则/DNS。

### 3.3 故障转移（failover，不做负载均衡）

```mermaid
flowchart TB
    subgraph POLICY["policy: [e1, e2, e3]（固定顺序）"]
        T1["TCP 每连接"] --> L1{"land(e1) 成功?"}
        L1 -- 是 --> C1["report_connect(成功)<br/>绑定 e1, 开始复制"]
        L1 -- 否 --> L2{"land(e2) 成功?"}
        L2 -- 是 --> C1
        L2 -- 否 --> L3{"land(e3) 成功?"}
        L3 -- 是 --> C1
        L3 -- 否 --> FAIL["全部失败<br/>report_connect(失败),流结束"]
        C1 --> MID["复制中失败: 不切换不重放<br/>直接结束流"]
    end
```

- **TCP**：`land()` 成功且向入站 `report_connect(成功)` 之后才提交用户数据；此前每个端点按序尝试。一旦开始复制，中途失败不再切换。
- **UDP（桥接型落地，无共享关联）**：同一 UDP 会话（node/user/源/目标键）首个成功 `land()` 后绑定该端点；绑定后不中途切换。会话空闲 300 秒重置，重新选择时仍按顺序（不记忆坏端点，不做主动健康检查）。
- **UDP（共享关联型落地：SOCKS5/AnyTLS/Hy2/SS2022/mieru/WireGuard）**：首个数据报提交前按序尝试建立关联；绑定后不中途切换。
- **始终固定顺序**，无轮询、无权重、无随机。
- **DNS over landing**：策略名解析为顺序端点，每个端点各试一次 DNS 交换。

### 3.4 统计口径

计数名沿用 Xray 风格：

```text
user>>>邮箱>>>traffic>>>uplink / downlink
inbound>>>节点>>>traffic>>>uplink / downlink
outbound>>>出口名>>>traffic>>>uplink / downlink      （native-v4/native-v6/warp-v4/warp-v6/landing）
outbound>>>landing>>>endpoint>>>名字>>>traffic>>>uplink / downlink   （每端点名额外细分）
```

每条流建立时由 `Traffic::bind` 取 6 个原子计数句柄，数据路径上无锁累加。

## 4. 服务端组件细节

### 4.0 节点粒度：一个节点 = 协议 × TCP/UDP × IPv4/IPv6 的一个组合

入站节点是最小的部署单元。一个节点只承载**一种**确定组合：

- **一种协议**（vless / socks5 / ss2022 / …）
- **一种传输**（TCP 或 UDP）——TCP 协议与 UDP 协议分开建节点
- **一个地址族**（只听 IPv4 或只听 IPv6，v6 监听设 `IPV6_V6ONLY`）

要两族都收、或同协议的 TCP/UDP 都收，就建多个节点。各节点独立端口、独立凭据、独立规则与默认出口；凭据不跨节点复用。下面所有"节点"均指这种单一组合节点。

出站不受此约束：五种出口对每个节点每条流单独选择，`Exit` 的 v4/v6 是**拨号地址族**，与入站监听的族无关。一个 v4 节点的流完全可以从 v6 出口出去，反之亦然。

```mermaid
flowchart LR
    subgraph IN["同一服务端进程"]
        direction TB
        A["节点: vless-tcp-v4<br/>listen 0.0.0.0:443"]
        B["节点: vless-tcp-v6<br/>listen [::]:443"]
        C["节点: hy2-udp-v4<br/>listen 0.0.0.0:8443"]
        D["节点: socks-tcp-v4<br/>listen 0.0.0.0:1080"]
    end
    A & B & C & D --> OUT["统一出站模块<br/>按各节点自己的规则/默认<br/>任意分配 NativeV4/V6、WARP、Landing"]
```

### 4.1 模块图

```mermaid
flowchart LR
    subgraph CORE["服务端核心"]
        SRV["Server"]
        SRV --> ND["Node{tag, protocol, transport,<br/>listen_family, inbound, rules,<br/>outbound, sniff, landing_policy,<br/>landing_access}"]
        SRV --> OB["Outbound"]
        SRV --> ST["Stats"]
        SRV --> DM["dns::Config"]
        SRV --> RT["runtime contexts<br/>(主 / landing)"]
    end
    subgraph PROTO["协议入站（每节点一个实例）"]
        direction TB
        V["vless"] & A["anytls"] & S["socks"] & M["mieru"] & H["hy2"] & SS["ss2022"] & WG["wireguard"] & OVPN["openvpn"]
    end
    ND -.->|"Accept::accept → Handoff"| PROTO
    PROTO -->|Handoff| SCHED["dispatch 调度"]
    SCHED --> OB
    OB --> NATX["原生 TCP/UDP"] & WARPX["WARP 隧道"] & LANDX["多落地注册表"]
```

### 4.2 节点与规则

- 一个节点只承载一种"协议 × TCP/UDP × v4/v6"组合（见 4.0）。同协议要覆盖更多组合就多建节点，各带独立端口与凭据。
- 规则只属于节点，按序匹配；`geosite:`、`geoip:`、`domain:`、`full:`、`keyword:`、`regexp:`、`geoip:!`、`ext:` 与 Xray 写法一致。
- 匹配目标是主机名/IP，不匹配 URL 路径、端口、来源。
- 未命中→节点默认 `OutboundChoice`；内置私网规则在用户规则之后。
- FakeDNS 假地址在规则之前还原；嗅探只补主机名，不改拨号 IP。

### 4.3 UDP 会话与出口粘性

```mermaid
flowchart TB
    U["UDP Handoff (node,user,peer,host,port)"] --> K["会话键"]
    K --> T["udp::Table"]
    T --> FST{"首次选路?"}
    FST -- 是 --> SEL["规则/默认选 Exit(+Landing端点)<br/>OnceLock 共享给并发包"]
    FST -- 否 --> KEEP["沿用该会话第一次的选择<br/>空闲300s后重置"]
    SEL & KEEP --> DP["出站按 Exit 拨号<br/>Native: 共享本地socket<br/>Landing: 共享关联"]
```

### 4.4 独立 DNS 模块（`src/dns`）

- DNS 为独立模块 `libkerlico-dns`（`src/dns`），每个入站节点通过 `Outbound` 默认调用它（节点亦可单独覆盖 `dns` 配置）。
- `queryStrategy`：`UseIP` / `UseIPv4` / `UseIPv6`；`hosts` 精确匹配优先，命中后不再查上游。
- RFC 1035 线格式引擎（EDNS0、CNAME 链追踪、压缩指针回跳校验、UDP `TC=1` 自动 TCP 回退、TTL 缓存）。
- 上游带各自 `OutboundChoice`（含 `landing` / `landing:<name>` 顺序 failover）；支持监听 UDP+TCP 对外提供 DNS 服务；FakeDNS 打开时 A/AAAA 从假地址池（`198.18.0.0/15` / `fc00::/18`）确定性分配，并在节点规则匹配前自动还原。
- 落地不解析：规则/节点选 `Landing` 时不再发起本地 DNS 查询（目标主机名原样交给远端，WireGuard 落地除外——它用服务端 DNS 解析为 IP）；同一条流的选路和拨号复用一次 DNS 查询结果。

### 4.5 管理 API（gRPC over HTTP/2）

仅三个方法：`Users/Add`、`Users/Remove`、`Stats/Get`。手写 HTTP/2 + HPACK，不做 TLS；建议只监听 loopback。不能修改 landing/规则/DNS/节点。

## 5. C++ 工程结构（只做服务端）

```mermaid
flowchart TB
    subgraph TREE["CMake 工程"]
        ROOT["CMakeLists.txt (root)"] --> LIBCORE["libkerlico-core<br/>领域类型: Destination/Exit/OutboundChoice"]
        ROOT --> LIBDNS["libkerlico-dns<br/>独立 DNS 模块: hosts/RFC1035 上游/<br/>TTL 缓存/FakeDNS/UDP+TCP 监听"]
        ROOT --> LIBOUT["libkerlico-outbound<br/>唯一拨号: 原生/多落地 failover/<br/>节点默认调用 DNS/复制循环"]
        ROOT --> LIBSERVER["libkerlico-server<br/>JSON 配置校验/节点工厂/路由装载"]
        ROOT --> LIBINBOUND["libkerlico-inbound<br/>SOCKS5 入站(CONNECT/UDP)"]
        ROOT --> LIBIPSTACK["libkerlico-ipstack<br/>共享用户态 TCP/IP 栈(WG/OpenVPN)"]
        ROOT --> LIBPROTO["src/protocols/<proto><br/>每协议密码/协议层 + 入站/落地"]
        ROOT --> BINSERVER["kerlico-server（唯一可执行程序）"]
        ROOT --> BSSL["third_party/boringssl<br/>(CMake 内联构建)"]
        ROOT --> LSQUIC["third_party/lsquic<br/>(QUIC/HTTP3, hy2)"]
    end
    LIBCORE --> LIBDNS --> LIBOUT --> LIBSERVER
    LIBOUT --> LIBIPSTACK --> LIBPROTO
    LIBINBOUND --> LIBSERVER
    LIBPROTO --> LIBSERVER
    BSSL --> LIBPROTO
    LSQUIC --> LIBPROTO
    LIBSERVER --> BINSERVER
```

- 模块边界与 Rust 版一致：协议入站不拨号、出站唯一、落地客户端仅由服务端链接。
- 不做客户端：没有本机 SOCKS5/HTTP 前端、没有 TUN 入口、没有 `kerlico-client` 可执行程序。连入本服务端的客户端由外部任意实现（官方 mita、Xray、sing-box 等）。
- TLS/加密栈：BoringSSL（CMake 构建期内联构建为 imported target）；BLAKE2s（WireGuard）按 RFC 7693 自实现（BoringSSL 无 blake2s）；lsquic（MIT）作 hy2 的 QUIC/HTTP3 栈。
- 构建系统 CMake ≥ 3.20，C++20，AppleClang 21 已验证可用。

## 6. 当前实现状态与数据面优化

```mermaid
flowchart LR
    P1["阶段1: 核心骨架与独立 DNS<br/>libkerlico-core / libkerlico-dns /<br/>libkerlico-outbound"] --> P2["阶段2: 十种入站 + 七种落地<br/>全部接入 Server 工厂与 gRPC API"]
    P2 --> P3["阶段3: 海外多机跨实现互通<br/>Xray / sing-box / Hysteria2 /<br/>ss-rust / mita / WG / OpenVPN"]
    P3 --> P4["阶段4: 全协议数据面性能优化<br/>Linux splice 零拷贝 / 零分配 AEAD /<br/>recvmmsg 批处理 / 环形缓冲"]
```

全部 11 种服务端入站组合、8 种落地拨号器、VLESS `CommandMux (0x03 / XUDP)`、独立 `libkerlico-dns`（含 FakeDNS 与 UDP/TCP 监听）、嗅探与 gRPC 管理接口均已完成并通过本机 `ctest`（28/28）及海外多机跨实现分流测试。

### 6.1 协议保真与数据面性能架构

每一种协议组合的**线格式、握手、凭据语义都以官方实现为准，内部数据面针对高吞吐低 CPU/内存占用深度优化**：

| 协议 | 权威线格式参考 | 数据面关键优化 |
|---|---|---|
| ss2022 / ss | Shadowsocks 2022（SIP022）与经典 AEAD（SIP004）规范 / shadowsocks-rust | 预分配帧缓冲单次 `send()`、32 KiB 预读直接解密至调用方、BLAKE3 上下文复用与 SIMD（AVX2/SSE4.1/NEON）、HKDF-SHA1 经典子密钥派生、CoW 用户快照、原地零拷贝 UDP 封装；SIP022 统一 `SO_LINGER` 关流与 60s 双代窗，经典 SS 失败静默排空抗探测、落地首包合并（含服务端先发包 50ms 兜底）、独立容量驱动 Ping-Pong Bloom TCP 防重放与 `reply_salt != request_salt` 防反射 |
| socks5 | RFC 1928 / RFC 1929 | `InboundStream` 暴露底层 fd，Linux 下走内核 `splice()` 零拷贝管道；UDP `sendmsg` 双段 `iovec` 零拷贝封装、控制连接同源 IP 校验与可回收工作线程 |
| vless | Xray-core（VLESS / XUDP / REALITY / Vision / XHTTP） | Vision 进入 `kCommandDirect` 后自动切换至内核 `splice()` 零拷贝直通（含跨块 TLS 状态机）；REALITY 24B 加密 TLS 1.3 Fatal Alert 与启动期目标站 Post-Handshake 探测；XHTTP H2 流/线程即时回收、`stream-one` 与未鉴权 POST 限额；XUDP `GlobalID` FullCone 保持 |
| anytls | enfein/anytls、shadow-tls（v1/v2/v3） | `[7B 帧头 + 负载]` 合并单 TLS 记录写出、非阻塞 Mux 防队头死锁、拨号完成延后 `CmdSynAck` 与 Landing 会话池复用；ShadowTLS v3 支持 TLS 1.3 `HelloRetryRequest` 与 TLS 1.2 降级无篡改回落 |
| mieru | enfein/mieru 官方 `docs/protocol.md` | 单 `HMAC_CTX` PBKDF2 与 2 分钟时间窗 AEAD 会话缓存、连续环形重组缓冲、TCP 段合并写出、AEAD 后双代防重放、UDP 零窗口恢复主动 ACK、用户态 BBR 拥塞控制与平滑 pacing（不依赖 VPS 内核，弱网丢包不砍半窗口）、自适应 RTT/RTO + 1.5x 退避与重复 ACK 快速重传、UDP 优雅关流排空全部在途数据后再发 `CloseSessionRequest`（同步上游 `#332` / `44524e35` / `b99dde99`） |
| hy2 | apernet/hysteria 官方协议文档 | 默认启用 `lsquic` 用户态 **BBRv3**（`LSQUIC_CC_BBR3` + `Medium` 丢包档位 + pacing，支持配置 `congestion`/`lossMode`），连续 2-span `RingBuffer`（空闲自动回收）+ `lsquic_stream_wantread` 真流控背压 + `lsquic_stream_writev` 零拷贝刷写、2 MiB/512 KiB 低驻留流控窗口、Linux `recvmmsg`/`sendmmsg` 批量收发、Salamander `-8B` MTU 适配与未知 H3 流隔离 |
| wg | RFC 8436 / WireGuard 白皮书 | 共享 `libkerlico-ipstack`（RFC 9293 零窗口持久探测、`SND.WL1/WL2`、三次握手后派发、RFC 6298 1s 初始 RTO）、`TransportKeys` 常驻缓存 `EVP_AEAD_CTX`、120s 主动 Rekey / 180s 密钥过期 / 双密钥槽 / Type 3 `CookieReply` 与 `MAC2` |
| openvpn | OpenVPN 2.x TCP 载体与 control/data 帧格式 | 共享 `libkerlico-ipstack`、`EVP_AEAD_CTX_seal_scatter` 写入复用发送缓冲、1 小时 `key_id` 软重置无缝重协商与双槽数据密钥、控制通道 8 帧滑动重传窗口、内层 IPv4/IPv6 源地址防伪造 |

核心出站与 DNS 热路径保证：

1. **字节级互通**：外部任意官方客户端（`Xray`、`sing-box`、`Hysteria 2`、`shadowsocks-rust`、`mita`、`WireGuard`、`OpenVPN`）均可直连入站，且任意入站节点可按节点规则分流至第三方服务端创建的远端落地节点。
2. **零拷贝与低内存驻留**：`Outbound` 在 Linux 上对支持直通描述符的 TCP 流启用 256 KiB 管道 `splice()` 零拷贝转发，并完整保留 TCP 半关闭（`close_write` / `SHUT_WR`）下行排空语义；所有入站/出站 TCP 套接字通过统一 `tune_tcp_socket()` 自动启用 `TCP_NODELAY`、`TCP_CONGESTION=bbr`（Linux 有 `tcp_bbr` 即生效，无需改 sysctl，不支持静默回退）与 `TCP_NOTSENT_LOWAT=128 KiB` 抗 bufferbloat；采用非阻塞 10s `connect`、TCP Keepalive 与 300s 转发空闲回收，嗅探采用 200ms 有界读（不死锁 SOCKS5 IP 直连与服务端先发包协议）；用户态回退缓冲采用惰性 `thread_local` 复用。
3. **无锁热路径与安全边界**：节点规则在装载时预编译为二进制 CIDR、预编译正则与小写域名视图（`std::shared_mutex` 读共享），生产服务端默认开启规则后置私网/环回 IP 防泄漏拦截；流量统计通过 `thread_local` 8 槽 MRU 缓存无锁绑定原子计数器；DNS 使用 CSPRNG 随机 TXID、完整 EDNS0 `OPT` 回应与 `SERVFAIL` 语义，FakeDNS 遵循 `hosts` 优先、LRU 淘汰与未映射假地址拦截。

## 7. 环境备忘（本机与跨平台构建）

- AppleClang 21.0.0（macOS arm64）与 GCC 11+（Linux x86_64 / aarch64，glibc ≥ 2.34）、C++20；本机 cmake 装在 `/tmp/kerlico-cmake`（先 `export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH`）。
- BoringSSL 位于 `third_party/boringssl`，`cmake/BuildBoringSSL.cmake` 构建期内联构建并导出 `kerlico-crypto`/`kerlico-ssl`。
- lsquic（含 ls-qpack/ls-hpack）位于 `third_party/lsquic`，`cmake/BuildLsquic.cmake` 以 BoringSSL 后端构建为 `kerlico-quic`；BLAKE3 位于 `third_party/blake3`（按目标架构自动启用 x86 SIMD 或 ARM NEON）。
- 验证：`cmake -S . -B build && cmake --build build -j8 && ctest --test-dir build --output-on-failure`（当前 28/28 通过）。
- 测试用证书由 configure 阶段 openssl 生成到 `build/testdata/`。
