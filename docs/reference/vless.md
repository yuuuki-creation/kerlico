# VLESS

仓库现在只保留两种 VLESS 组合：`tcp` / `raw` 加 `xtls-rprx-vision` 和 REALITY；`xhttp` / `splithttp` 加 H2 和 REALITY。目标是在本仓库的节点、`Handoff` 和出站边界内实现这两种组合，并与 Xray 互通。当前对照固定为 Xray **26.10.31，a4a3dff**，只读源码位于 `reference/.upstream/xray-core-v26.10.31`。不能用一次短消息、自身两端互通或编译成功代替与官方二进制的验证。移出主分支的组合见 README 的归档边界。

## 层次和账号

链路按套接字及 finalmask、REALITY、传输（TCP 或 XHTTP/H2）、VLESS 请求和 Vision（仅 TCP）的顺序组合。协议服务端完成握手后交出 `Handoff`，目标拨号仍由 `crates/outbound` 执行。分流、DNS、嗅探和 FakeDNS 使用 `server.md` 的规则。

版本字节是 0。请求依次带 UUID、addons、命令、端口、地址；响应带版本和 addons。addons 是 protobuf，字段 1 是 flow，字段 2 是 seed，未知字段按 protobuf 规则跳过。命令为 TCP(1)、UDP(2)、Mux(3)、Reverse(4)。Mux 和 Reverse 的请求在命令之后结束，没有目标字段。服务端与 Xray 的入站一样，不在读完请求后立即写响应，而是把响应和第一批下行字节放在同一次写入里：TCP 和 UDP 的首个回复、Vision 的首个填充帧、Mux 的首帧或门户的控制帧，交出原始套接字之前也先写出。流结束前没有下行字节时不发送响应。

UUID 可以写标准形式或 1 至 30 字节的自定义字符串。自定义 ID 按 Xray 的 UUID v5 映射；`我爱🍉老师1314` 对应 `5783a3e7-e373-51cd-8642-c83782b807c5`。认证比较时清零字节 6、7，保留线上的原始 UUID 给 Vision。路由字节不创建全局路由。

用户键是邮箱。用户设置为 `id`、`flow`、可选 `reverse`。空的用户 flow 继承节点 flow。重复添加同一邮箱替换旧 UUID；不同邮箱不能占用同一认证 UUID。删除或替换账号立即禁止旧反向连接接收新会话，握手注册也检查账号代际。

删除或替换账号时，尚未交给出站的请求失效。旧 Mux 连接能继续使用已经交付的流和 UDP 目标，不能再开新流或增加目标。节点同时清除这个账号的 XUDP 续接记录。即使重新添加相同的邮箱和 UUID，新连接也不会接管旧账号的流。同一账号正常续接时，旧载体在等待期间失去会话归属后收到的帧会被忽略。

## 组合和设置规则

节点必须写 `decryption`，只接受 `none`；客户端和落地必须写 `encryption`，只接受 `none`。`security` 必须写 `reality`，没有默认值。`network` 默认 `tcp`，只接受 `tcp`、`raw`、`xhttp`、`splithttp`；后两者相同。

`tcp` / `raw` 的节点 flow 必填且为 `xtls-rprx-vision`。用户 flow 为空时继承节点 flow，显式设置只接受 `xtls-rprx-vision`。客户端和落地还接受本地后缀 `xtls-rprx-vision-udp443`，线上仍写 `xtls-rprx-vision`；这个后缀只改变 UDP/443 的许可：不进 Mux 连接池的 Vision UDP/443 没有这个后缀就拒绝，进池的 UDP/443 只看 `xudpProxyUDP443`，与 Xray 一致。Vision UDP 自动改用 XUDP，不能发送带 Vision flow 的独立 UDP 命令。启用 Mux 连接池时 Vision 的 TCP 落地直接拒绝，因为 Xray 服务端会断开承载 TCP 的 Vision Mux 连接。Vision 用户可接收空 flow 的独立 UDP 和 id-0 XUDP，不能借空 flow 发普通 TCP；该账号的 Mux 始终只承载 UDP。

`xhttp` / `splithttp` 的 flow 必须为空。XHTTP 只承载在 H2 上，安全层只接受 REALITY。客户端 XHTTP 的 `downloadSettings` 只接受 `xhttp` / `splithttp` 网络和 REALITY 安全层，并把其中的 REALITY 字段作为独立下载连接的设置；它不能用 `none` 或 TLS。`xhttpSettings` / `splithttpSettings`、`realitySettings` 与 `sockopt`、`finalmask` 随下载设置一起解释。`downloadSettings` 不能与显式 `stream-one` 同时使用。

节点、用户和落地的 `Settings` 接受字符串、数字、布尔值、数组及对象；结构值序列化为 JSON 后由协议解释。协议设置不等于直接加载整份 Xray 配置。

REALITY 使用服务端 `privateKey`、客户端 `publicKey`，客户端 `shortId`，服务端 `shortIds` 数组或单个 `shortId`。服务端按 Xray 的 `xtls/reality` 选认证用的密钥：ClientHello 的 key_share 里必须先有一个 X25519MLKEM768 share，之后的第一个 X25519 share 用于认证，没有就用混合 share 里的 X25519 那一半；只有 X25519 share、X25519 在混合 share 之前或有两个混合 share 的 ClientHello 不算 REALITY 连接，按未认证交给 target。客户端照指纹原样发送 key_share，不替旧指纹补混合 share。服务端 `serverNames`、`minClientVer`、`maxClientVer`、毫秒单位的 `maxTimeDiff` 限制认证。`mldsa65Seed` / `mldsa65Verify` 增加 ML-DSA-65 验证。支持 X25519 和 X25519MLKEM768，严格验证证书结构、CertificateVerify、Finished 和协商套件。H2 载体接受 Xray REALITY 未发送 ALPN 的握手，明确协商其他协议则拒绝。`target`（旧名 `dest`）写 `host:port`、`[IPv6]:port` 或本机端口；裸端口按 `127.0.0.1:端口` 处理，不经服务端 DNS 解析 `localhost`。以 `/` 开头是 Unix 套接字路径，以 `@` 开头是 Linux 抽象套接字，`@@` 开头按 Xray 用零补满 `sun_path`。未认证的连接，包括读不出 ClientHello 的字节，按原样交给 target：TCP target 仍通过 `Handoff` 交出，节点规则和出口照常生效；Unix target 没有出口可选，协议经运行时上下文的 `connect_unix` 连接并在协议内双向转发（Xray 的 REALITY 层同样用 `net.Dialer` 直接连 target 并转发，这是 `AGENTS.md` 拨号规则的唯一例外），一侧 EOF 后对另一侧半关闭；两个方向都 300 秒没有字节时转发结束，与 `server.md` 的 TCP 空闲规则相同。`xver` 为 0、1、2，按 Xray 使用的 go-proxyproto 写 PROXY 头：两端都是 IPv4 才写 IPv4，否则两端都写 IPv6。`limitFallbackUpload` / `limitFallbackDownload` 是 `{afterBytes, bytesPerSec, burstBytesPerSec}`，键名不区分大小写，只限未认证回落：上传计探测方发往 target 的字节，下载计 target 发回的字节，target 第一次读到的数据不计量；`bytesPerSec` 为 0 或不写即不限。认证成功的握手也像 Xray 一样先连 target：经运行时上下文直连（TCP 用原生套接字，Unix 用 `connect_unix`），发送 PROXY 头和客户端的原始 ClientHello，读取 target 的 ServerHello、CCS 和加密握手记录，沿用它的套件、密钥组、ServerHello 和各记录长度。握手记录之后已经到达的一条记录（target 的 NewSessionTicket）也记下总长度，服务端在 Finished 之后发一条同样长度的记录，内容是空应用数据，用服务端应用密钥封装，序号从 0 起。target 的握手只有一条加密记录时（超过 512 字节，Xray 同样合并），没有这条记录。连接 target 和读完这些记录共用一个 10 秒期限。结果的处理与 xtls/reality 相同：连不上 target、target 中途断开或超过期限、ServerHello 之后的记录不合规，或无法按它的套件和密钥组套用时，直接关闭连接；target 的头几个字节不是合规的 ServerHello 时，把已读到的字节写给客户端，之后双向转发，上下行按 `limitFallback*` 限速，已读到的字节不计量。只有没有 `target`，或没有可拨号的运行时上下文时没有可模仿的对象，服务端才发合成的握手记录。

服务端在打开节点时就探测 target，与 Xray 随监听器启动一致。对每个 `serverNames` 和三种 ALPN 类别（不带 ALPN、`http/1.1`、`h2` 在前）各做两次真实的 TLS 1.3 握手，并像 Xray 的 TLS 客户端一样用系统根证书（或 `SSL_CERT_FILE`、`SSL_CERT_DIR` 指向的证书）验证 target 的证书链和服务器名，验证不过就什么也学不到：没有记录，也没有 ChangeCipherSpec 数目，认证连接不会为探测等待。一次在客户端 Finished 之后读 5 秒，记下 target 发来的应用数据记录的长度（OpenSSL 的 NewSessionTicket、HTTP/2 的 SETTINGS 等）；另一次在客户端 Finished 之前连发 ChangeCipherSpec，看 target 在 2、17、33 条之后是否 alert 或断开，得到它容忍的连续无效记录数 1、16、32 或不限。认证连接读完客户端 Finished 后，按记录长度逐条写空应用数据记录，序号接在上面那条之后；探测还没结束时最多等 35 秒，与 Xray 的第一批握手一样，探测失败就一条也不写。服务端到握手结束才断开与 target 的连接。读客户端 Finished 时容忍这个数目的 ChangeCipherSpec，多一条就发 unexpected_message alert 后关闭。读这一步的其他错误也按 xtls/reality 的记录层先发 alert 再关闭，alert 是致命级，用服务端应用密钥封装，序号接在已发的记录之后，整条 24 字节：无法认证的记录是 bad_record_mac，版本不对或 SSLv2 样的首字节是 protocol_version，记录超过 16640 字节是 record_overflow，畸形的 ChangeCipherSpec 是 decode_error，解密出来的内容类型不对、握手消息不是 Finished、握手消息把 ChangeCipherSpec 隔开是 unexpected_message，握手消息体超过 65536 字节是 internal_error，Finished 不符是 decrypt_error。读不到数据、对方 close_notify 不回 alert。握手完成后连续的空应用记录超过这个数目只关闭连接，不发 alert。探测还没有结果时这个数目取 32，与 OpenSSL 和 xtls/reality 的默认相同。

客户端 `serverName` 用于 SNI 和 REALITY 名称；`alpn` 接受 JSON 数组或逗号分隔值，默认在 XHTTP 下为 `h2`，在 TCP REALITY 下为 `h2`、`http/1.1`。`fingerprint` 选择 ClientHello 指纹，默认 `chrome`，只接受带有 X25519 或 X25519MLKEM768 key share 的指纹。

XHTTP 服务端使用 `sockopt.trustedXForwardedFor` 规则：请求同时带 `X-Forwarded-For` 和列表中任一标记头时，才以前者的第一个 IP（端口 0）作为 `Handoff` 来源；缺少标记头、第一个值不是 IP 或列表为空时保留 TCP 对端。

XHTTP 的 `auto` 在 REALITY 下没有独立 `downloadSettings` 时选择 `stream-one`，有 `downloadSettings` 时选择 `stream-up`。`downloadSettings` 可单独指定地址、端口及 `xhttpSettings` / `realitySettings` 等设置。支持配置上传方法、`headers`、`host`、`path`、padding 位置、会话 ID/序号的 path/query/header/cookie 位置、header/cookie 上传载荷、上传分块限额及间隔、缓冲包数量、stream-up 保活。上传必须消费响应；packet-up 要求 HTTP 200。

XHTTP 服务端的 `h2Params` 只作用于 REALITY H2 入口。客户端配置里的 h2Params 既不生效也不校验。键名按 Go `http.HTTP2Config` 字段匹配，不区分大小写，未知键忽略，重复键后者生效，类型错误、小数、字符串数字或非空 `CountError` 会拒绝配置。`MaxConcurrentStreams`、`MaxReadFrameSize`、`MaxDecoderHeaderTableSize`、`MaxReceiveBufferPerStream` 写入 SETTINGS 并被强制执行，`MaxReceiveBufferPerConnection` 决定连接窗口和首个 WINDOW_UPDATE；`SendPingTimeout`、`PingTimeout`、`WriteByteTimeout` 以纳秒计，分别控制空闲探测、探测应答期限和写停滞断开。零值或越界值取 Xray 的默认值：250 条并发流、1 MiB 的流窗口和连接窗口、1 MiB 的最大读帧、4096 字节 HPACK 表。SETTINGS 的发送顺序与固定版本 Xray 相同。`MaxEncoderHeaderTableSize` 只校验类型，Kerlico 的 HPACK 编码器不使用动态表。H2 客户端遇到对端流数已满时在同一份 XMUX 连接下另开 TCP 连接，不等待。

XHTTP 客户端的 `hMaxRequestTimes` 与 Xray 同样记账：下载 GET、stream-up 上传和 stream-one 请求直接扣减，不换连接；packet-up 的 POST 扣减后预算已尽才换连接，换到的新连接不记这次 POST。packet-up 的 VLESS 请求头和第一笔数据最多等 100 毫秒后合并成一个 POST。

XHTTP 客户端和落地在 HTTP/2 上按会话等待读取。读超时时保留已读的部分响应头和数据，下次从中断处继续。关闭独立会话时，取消该会话仍在等待的下载、stream-up 上传和 packet-up 确认，其他会话可以继续使用同一条 HTTP/2 连接。等待 packet-up 确认期间，其他会话仍可在连接上开流。

packet-up 只在一个 POST 成功后推进序号并移除对应的请求头字节。提交前分配连接遇到暂时错误时，重试仍带上未提交的请求头。部分写入、提交后等待确认超时或定时发送首包失败时终止该上传，读、写和刷新操作都能收到错误，避免重复提交或无限重试。

finalmask 只接受 TCP 类型：`header-custom`、`filter`、`fragment`、`xmc`、`sudoku`。非空的 `udp` 或 `quicParams` 拒绝。

`sockopt` 的键按 Go `encoding/json` 匹配，不区分大小写，未知键忽略，`null` 保持默认值，类型错误仍然拒绝配置。

macOS 的 TCP 监听器在进入 LISTEN 状态后应用 `tcpFastOpen`。出站显式设为 `false` 时使用普通 TCP 建连，设为开启时报告当前拨号方式不支持 TCP Fast Open。

`acceptProxyProtocol: true` 在 TCP 载体握手之前消费 PROXY v1/v2，普通非 PROXY 连接仍可使用；解析后的来源用于 UDP Handoff，目的地址用于 fallback PROXY 头。该选项只应配置在实际接收 PROXY 头的入口上。

## 数据路径

TCP 握手预读在读半边先交付。独立 UDP 的待解帧和短写余量只在 UDP 流里保存，普通字节流和 Mux 不检查这两份缓存。TCP 预读排空后才允许交出原始读套接字。

REALITY 的记录层一次读取取回线路上已到达的全部字节，到齐的记录逐条解开；常规写入最多把四条满记录和不足一条的尾部封好后一并写出。记录的大小和内容不变。REALITY 的记录用 `ring` 就地加解密。REALITY 一次读取可以交付多条记录的数据，但只判定第一条：它后面的记录在调用方的缓冲里试着解开，解得开且是应用数据才算数，否则线路上的字节原样留到下一次读取再判定。这是因为 Vision 切换直连由上层在读到数据之后才决定，切换之后最后一条记录后面的字节不是记录。切换时，最后一条记录之后预读到的字节原样交付。

HTTP/2 的接收窗口在消耗满四分之一时归还，与 Go 的 HTTP/2 实现相同。一条流等数据和等发送窗口各有自己的等待点，一帧只唤醒它所属的流。等发送窗口的流按用尽的先后取连接窗口，攒到要发的数据或半个窗口再发，1 毫秒内攒不到就有多少发多少；对端每次至少归还半个窗口，否则靠这 1 毫秒的期限继续前进。

这些做法的测量在 [VLESS 性能记录](vless-performance.md)。

## Vision 和复用

Vision 只保留一条实现路径。END 结束填充；DIRECT 在最后一块填充和对应安全记录排空后移除紧邻的安全层，不跳过外层传输。内层真实 TLS 的大记录不能提前切换。分开的读写半边共享 Vision 状态，阻塞读取不占用写侧。

Linux 的原生 REALITY/TCP 载体进入 Vision DIRECT 后，出站可以取得该方向的 TCP 句柄并使用内核转发。上行必须先读完握手预读、Vision 明文和 REALITY 预读；下行必须先发完 VLESS 响应、填充、DIRECT 指令及安全层待写记录。END 不会移除 REALITY 加密。仍需变换的外层载体不会交出原始句柄；不满足条件时继续原有字节流处理。

独立 UDP 使用两字节大端长度，Mux UDP 载荷本身就是一份数据报，不再重复套长度。XUDP 使用 id 0，KEEP 帧携带的不同目标分别产生 Handoff，回复保留目标元数据。XUDP 的 NEW 帧在地址后可带 8 字节 GlobalID，全零等于没有。服务端节点按用户和 GlobalID 记录会话。另一个载体送来同一用户、同一 GlobalID 的 NEW 帧时，原会话的各个目标改用新载体和新会话 id，不产生新的 Handoff，出站 UDP 流和套接字继续使用，远端看到的源端口不变。原载体若还开着，会先收到该会话的 END。带 GlobalID 的会话在载体关闭或收到 END 后脱离载体，这段时间的回复直接丢弃，60 秒内没有载体接回就结束。新的 NEW 帧只查自己的键，过期的会话当场换新；其余过期条目最多每分钟清理一次，与 Xray 的 `XUDPManager` 每分钟扫一遍相同。Xray 的表只按 GlobalID 查找，范围是整个进程。同一客户端重连时用户不变，所以多按用户区分不影响互通。没有 GlobalID 的会话随载体关闭。TCP 大写入拆成最多 65535 字节的 Mux 帧。队列有界，关闭发送 END，已收数据先于 EOF 交给调用方。

普通 Mux UDP 会话收到 END 或载体断开后，排队报文和已嗅探但尚未交出的报文都失效，尚未交接的目标不再交给调用方。`check_datagram` 在交出嗅探缓存前再次核对会话状态。带 GlobalID 的 XUDP 会话在未超过续接期限时保留已有目标和排队报文，仍可按上一段的规则接回新载体。

写到线上的数据报不超过 Xray 在同一种封装里写出的大小。超限的数据报直接丢弃，不报错，流和承载都继续。规则只写在 `UdpFraming` 一处。Xray 的缓冲区是 8192 字节（`common/buf/buffer.go` 的 `buf.Size`）。独立 UDP 两个方向最多 8190 字节，对应 `MultiLengthPacketWriter` 的 `length+2 > buf.Size`（`proxy/vless/encoding/addons.go`）。Xray 的读端把更长的数据报按 8192 字节拆成几个数据报。客户端独占一条承载的 XUDP 会话最多 7526 字节，对应 `xudp.PacketWriter` 的 `length+666 > buf.Size`（`common/xudp/xudp.go`）。其余 Mux 包帧最多 8192 字节，包括连接池会话、服务端对 XUDP 和 Mux 的回复，以及反向桥和门户的会话。Xray 的 Mux 读端遇到更长的包帧会断开整条 Mux 连接，连同上面所有 TCP 会话（`common/mux/reader.go`）。XUDP 读端同样结束这条连接（`out of bound`）。Xray 自己不会写出这种帧，因为它每次读 UDP 只装满一个缓冲区，更长的数据报只留前 8192 字节。这样截短的数据报在 Mux 包帧里照样发出，Xray 服务端的 XUDP 回复也是如此；客户端的 XUDP 写端和两个方向的独立 UDP 再按上面的规则把它丢弃。Kerlico 读到的是完整数据报，超限就整个丢弃，不发截短的内容。门户的第一个数据报超限时，会话用不带数据的 NEW 帧打开。

独立 UDP 的长度、载荷和刷新由同一次加锁保护。短写后只继续写尚未确认的字节，刷新遇到暂时错误时只重试刷新。写入出错且无法完成这帧时停用写端，避免下一包被误报为已发送。转发层能识别因封装上限跳过的数据报，不把它计为流量，也不更新空闲时间。

空数据报是有效数据报，见 `server.md`。服务端在 Mux 和 XUDP 会话上写空数据报返回 `Ok(0)`，流继续；独立 UDP 两端都写出长度为零的数据报。客户端的 Mux 和 XUDP 会话跳过空数据报，与 Xray 的写端相同。Xray 服务端不转发源站的空回复。Xray 客户端收到 Kerlico 服务端的空数据报时连接照常，三种承载都不把它交给应用。

`vless_xray_udp_size` 对照官方 Xray 检查这些上限。Mux、XUDP 和独立 UDP 各有三行：Xray 对照、Xray 客户端连 Kerlico 服务端、Kerlico 客户端连 Xray 服务端；另有 Xray 门户分别连 Xray 桥和 Kerlico 桥两行。每行开一条 TCP 流和一条 UDP 流。客户端先写一个正好到上限的数据报、超限的数据报和一个短数据报；再请源站回同样大小的数据报、一个空数据报和一个短数据报。两次的短数据报都必须是下一个收到的，TCP 流随后照常往返，承载数不变。

落地的 UDP 承载按 Xray 的 VLESS 出站选择。Xray 的 cone 默认开启（`core/xray.go` 只在环境变量 `xray.cone.disabled` 为 `true` 时关闭），Kerlico 不提供关闭开关。因此不走 Mux 连接池时，Vision UDP 和空 flow 发往 53、443 以外端口的 UDP 都用 Mux 命令下的单会话 XUDP（Xray 的 `v1.mux.cool:666`），会话结束即关闭这条连接；空 flow 发往 53 和 443 端口的 UDP 保持独立 UDP 命令。`land_udp` 返回 `UdpSession`：XUDP 或 Mux 会话里每个数据报可以指定不同目标，回复带来源地址；独立 UDP 命令只能到达第一个目标，发往其他目标会报错。

XUDP 或 Mux 入站的各 UDP 目标各交出一个 `Handoff`，带同一个数据报会话标记。分流仍逐目标检查。选中相同原生出口的各目标复用同一个套接字，回复帧写实际来源。VLESS 落地也读这个标记：同一入站会话里选择相同 XUDP 或 Mux 承载的目标共用上游会话，独立 UDP 命令仍按目标打开。VLESS 落地不会用入站的对端套接字计算 GlobalID；同一个套接字可能承载多条独立的认证会话。

落地 `mux` 写 `true`、`false` 或 Xray 的对象 `{"enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443"}`，`true` 等于 `{"enabled": true}`。启用后 `land` 把会话放进按对端和完整设置共享的 Mux 连接（Xray 的 `v1.mux.cool:9527`），会话 id 从 1 递增。`concurrency` 是每条连接同时承载的会话数，默认 8，负值让 TCP 不走连接池。`xudpConcurrency` 为 0 时 UDP 与 TCP 共用连接，为正时 UDP 使用自己的连接池和这个并发数，为负时 UDP 不进池。`xudpProxyUDP443` 默认 `reject`，拒绝 UDP/443；`allow` 让它进池；`skip` 让它绕过连接池，按上一段处理。每条连接累计分配 128 个会话后不再接新会话，这些会话全部结束即关闭；没有会话满 16 秒的连接关闭；已关闭的连接在下次打开会话时换新。没有连接能接新会话时，新连接先进连接池再拨号，这期间打开的会话也分到这条连接，等同一次拨号，拨号失败时一起失败，不会排在前一次拨号的超时后面，与 Xray 的 `IncrementalWorkerPicker` 相同。连接组随运行时归属失效，最多保留最近使用的 32 组。TCP 会话 100 毫秒内没有首包时先发不带数据的 NEW，目标先发数据的协议也能建立连接。每条 Mux 连接都有自己的写线程，落地的连接池、反向桥、服务端的 Mux 入站和门户共用 `kerlico_vless::MuxUplink` 这一份实现。写线程按顺序写出各会话的帧；还有超过 64 KiB 没写出时，会话的写入最多等 200 毫秒，与 Xray 写进 64 KiB 管道时阻塞相同。END 不等待；排队超过 128 KiB 说明对端已不再读取，这条连接随即关闭。写超时截断的帧由写线程接着写完，不依赖读方向空闲，读线程也不替写方向等待。落地不发送 GlobalID，客户端入口发送，见「客户端入口」。

服务端 Mux 载体连续 300 秒没有读到上行字节、也没有写出下行字节时才因空闲关闭。单向下载和部分写入都算活动。仅把帧放入队列或反复尝试写入不能续期。

Mux 入站和反向门户的每个 UDP 目标最多排队 256 包、1 MiB。反向桥每个 UDP 会话最多保留 64 个目标，每个目标最多排队 64 包、1 MiB，整座桥的收包总量上限为 8 MiB。达到任一上限时，已建立的 UDP 会话只丢弃新到的那一包，其他目标仍可继续转发。读缓冲不足时保留完整数据报，重试读取不会得到截断的内容。

## 反向连接和回落

账号 `reverse` 可以是标签字符串或 `{"tag":"bridge"}`。该账号拒绝正向请求。反向握手后服务端先登记这个门户，再发送 UDP 控制会话到 `reverse:0`，之后按 Xray 节拍发送 ACTIVE；桥收到控制会话时，`open_reverse` 已经能找到这个门户。协议标签不创建全局路由表或新的 `OutboundChoice`。服务端可用 `landing: {"node":"节点名","reverse":"标签"}` 将这个节点的 Portal 作为既有 Landing 出口，检查 Portal 归属和账号代际。

启用 Vision 的反向桥兼容 Xray 门户并发写入时的两种顺序。未填充的 Mux 帧可能先于 Vision END 到达，已经填充的写入也可能晚于 END 到达。桥只在最初 8 个 Mux 帧的边界检查这种交错，按元数据长度、载荷长度和填充边界解码，不在载荷里查找帧头。普通 Vision 流和其他 Mux 连接不启用这项处理。桥关闭后停止登记新会话，已进入接收队列的数据仍可读完。

服务端 `open_reverse(tag, host, port, tcp, payload)` 返回双向流。客户端 `reverse_bridge(host, port, settings)` 返回 `ReverseBridge`，`accept()` 给出各自包含 `Destination` 和 `InboundStream` 的 `ReverseFlow`，可以并发处理 TCP、UDP 和同一 XUDP 会话里的多个目的地。实际目标拨号仍归调用它的出站层。`load()` 给出 Xray 桥监控读的状态：活动会话数（含 Portal 的控制会话）、Draining 或 Closed。控制会话里 `Control.state` 不是 ACTIVE 时为 Draining；控制消息不是合法 protobuf 时关闭这条连接，和 Xray 相同。服务端配置的 `bridges` 把桥作为节点运行，每条 `ReverseFlow` 成为该节点的 `Handoff`，并按 Xray 的 2 秒检查、平均超过 16 个会话加开连接的规则维护连接，见 `server.md`「配置和运行时接口」。落地 `land` 只有显式 `reverse` 配置时才进入反向兼容入口；普通目标 `v1.rvs.cool` 不会触发反向模式。

`fallback` 为默认 `host:port`、`[IPv6]:port` 或本机端口。`fallbacks` 接受 Xray 的 JSON 数组，也接受分号分隔的 `name=...,alpn=...,path=...,dest=...,xver=...`。SNI 匹配最长子串，ALPN 和路径逐级使用默认值；h2 规则不能再带路径。`xver` 为 0、1、2。回落交出已读取的全部字节及可选 PROXY 头，正常出口选择仍生效。

回落在解开 REALITY 后判定，未知 UUID 或不是 VLESS 的首包可回落，已认证用户的错误 flow 直接关闭。REALITY 未认证时的 target 是独立的外层处理。

## 客户端入口

`kerlico-client` 在 VLESS 前面运行本机 SOCKS5 和 HTTP 代理，对应 Xray 的 socks、http 入站加 vless 出站。命令行、文档语法和四个本机入口键见 `crates.md` 的「客户端叶子和本机入口」。`settings` 里其余的键就是落地的 VLESS 设置，写法与落地相同。

```json
{
  "protocol": "vless",
  "peer": "203.0.113.5:443",
  "settings": {
    "id": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "encryption": "none",
    "flow": "xtls-rprx-vision",
    "security": "reality",
    "serverName": "www.example.com",
    "publicKey": "<base64url 公钥>",
    "shortId": "12ab34cd",
    "socks5Port": 1080,
    "httpProxyPort": 8080
  }
}
```

启动时检查 `id`、`encryption`、`flow` 和 `mux`，不合法时在绑定端口之前退出。传输和安全层的组合在第一条流拨号时检查，不合法时这条流失败，SOCKS 应答 5，HTTP 应答 502。

每条 SOCKS `CONNECT` 和每个 HTTP 请求调用一次 `land`，与落地共用载体、Vision、Mux 连接池和全部传输。

一条 SOCKS UDP 关联按每个数据报自己的目标选择承载。规则与 `land_udp` 相同：

| 数据报 | 承载 |
| --- | --- |
| 启用 Mux 连接池，UDP/443 而 `xudpProxyUDP443` 为 `reject` | 丢弃 |
| 进入 Mux 连接池 | 关联唯一的 Mux UDP 会话，每个数据报带目标 |
| Vision 发往 443，flow 没有 `-udp443` | 丢弃 |
| 其余 Vision 数据报，以及空 flow 发往 53 和 443 以外的端口 | 关联唯一的单会话 XUDP（`v1.mux.cool:666`），每个数据报带目标 |
| 空 flow 发往 53 或 443 | 每个目标一条独立 UDP 命令连接，最多 64 条，空闲 60 秒关闭 |

Xray 一条关联只有一条链接，命令和 UDP/443 规则都只看第一个目标。第一个目标走独立 UDP 时，发往其他目标的数据报也送到第一个目标。第一个目标走 XUDP 或 Mux 时，之后发往 443 的数据报不再受 UDP/443 规则限制。Kerlico 对每个数据报单独判断，所以不会把数据报送错目标，UDP/443 的拒绝对整条关联都生效。关联只有一个目标时，两者的承载相同。

XUDP 和 Mux 会话的回复来源取自帧里的地址，独立 UDP 连接的回复来源是它的目标。空数据报丢弃，与 Xray 的 SOCKS 入站相同。承载打不开时丢弃这个数据报，下一个数据报重新打开，与 Xray 的 UDP 分发器相同。承载断开后，下一个数据报同样重新打开。

本机 SOCKS 入口在 Xray 里属于 cone 入站，所以 XUDP 和 Mux UDP 会话的 NEW 帧带 GlobalID。它与 Xray 的 `xudp.GetGlobalID` 算法相同：用进程启动时生成的 32 字节随机密钥做带密钥的 BLAKE3，输入是 `udp:<来源 IP>:<端口>`，IPv6 加方括号，取前 8 字节。同一个本机 UDP 套接字在重开的承载上带同一个 GlobalID。服务端无论是 Xray 还是 Kerlico，都把原会话接到新承载上，源站看到的源端口不变。

`tools/verify_vless_client.py` 在 worker 上运行真实的 `kerlico-client`，对官方 Xray 服务端覆盖保留的 TCP + Vision + REALITY、XHTTP + REALITY 和 Mux 入口。每行检查 SOCKS CONNECT 的载荷往返，一条关联内多个目标的 UDP 往返和回复来源，HTTP CONNECT，同一 HTTP 连接上两个目标的 keep-alive，以及错误 UUID 不能到达源站。另有 GlobalID 续接检查：切断承载后再次发送，Xray 服务端和 Kerlico 服务端的源站都看到同一个源端口；不带 GlobalID 的独立 UDP 连接作为对照，源端口必须改变。每项都用 Xray 客户端再跑一遍作对照。

## 验证

真实流程回归在 `crates/server/tests/vless_flow.rs`，官方双向矩阵在 `vless_xray.rs` 和 `vless_support`。每个外部用例都比较实际载荷，并可先跑 Xray 到 Xray 对照。`XRAY` 必须指向固定版本；没有二进制时测试明确 ignored，不伪报通过。

```text
cargo test -p kerlico-vless -p kerlico-vless-client -p kerlico-vless-server --lib
XRAY=/path/to/xray XRAY_BIN=/path/to/xray cargo test -p kerlico-vless -p kerlico-vless-client -p kerlico-vless-server --lib -- --ignored --test-threads=1
cargo test -p kerlico-server --no-default-features --features vless,landing-vless --test vless_flow
XRAY=/path/to/xray VLESS_XRAY_CONTROL=1 cargo test -p kerlico-server --no-default-features --features vless,landing-vless --test vless_xray -- --ignored --nocapture
python3 tools/verify_vless_client.py --xray-bin /path/to/xray --client-bin <kerlico-client> --server-bin <kerlico-server> --output /path/to/results.json
```

无权绑定 UDP/53 和 UDP/443 时，可给 Rust 夹具设置 `VLESS_HIGH_PORTS_ONLY=1`，给 Python 夹具传 `--skip-fixed-udp-ports`。Rust 日志列出跳过的固定端口用例，Python JSON 将 `fixed_udp_ports` 标为 `false`。

库测试里对照 Xray 的 ignored 测试覆盖 REALITY 浏览器指纹和反向 API。`vless_xray` 的测试覆盖保留组合的完整矩阵、拒绝用例、XUDP 续接、反向桥、XUDP 多目标、UDP 大小、`h2Params` 和 REALITY target。REALITY target 还检查认证连接在握手记录之后收到的记录，与 decoy 发给真实客户端的 NewSessionTicket 同长，Xray 和 Kerlico 两个服务端都比较；两者通过 `SSL_CERT_FILE` 信任 decoy 的证书，否则探测验证不过，什么也学不到。它还重放一个客户端的 ClientHello，读完服务端的握手记录后发一条无法认证的记录，要求两个服务端都只回一条 24 字节的 alert 记录再关闭。`verify_vless_client.py` 的覆盖见「客户端入口」。

叶子隔离按 `crates.md` 分别构建四条命令：客户端只编 WireGuard、服务端只编 OpenVPN、客户端只编 VLESS、服务端只编 VLESS 加 `landing-vless`，再用 `cargo tree` 检查只编 WireGuard 和只编 OpenVPN 的依赖图。上面互操作测试的 feature 组合不能用作隔离结论。

已知差异和未完成项：

- Linux 上的 `tcpMptcp` 会使用 MPTCP 套接字。当内核不支持给这种套接字设置 `TCP_NODELAY` 时，保留该套接字继续绑定或拨号。
- REALITY 在等待目标探测完成的连接上应用探测得到的空记录上限，其余连接沿用 32。探测客户端在目标请求证书时回空证书。在等客户端 Finished 时，原生 TCP 和 Unix target 提前断开会中止握手。握手完成后连续空记录超限时，发送 TLS fatal alert，然后关闭。与 target 的 NewSessionTicket 同长的记录只在它已随握手记录到达时记下，到达是否赶得上取决于读取，Xray 也一样。
- Xray 客户端用 ios、edge、qq 和部分 `randomized` 指纹发出的 ClientHello 只有 X25519 share，连 Xray 和 Kerlico 的 REALITY 服务端都会失败；android 和 360 指纹只有 TLS 1.2，也不能用于 REALITY。这是 Xray 的规则，Kerlico 保持一致。
- 门户的第一个数据报超限时，会话用不带数据的 NEW 帧打开。已用 Xray 桥验证超限首包被跳过、后续数据报和回包照常传输。
