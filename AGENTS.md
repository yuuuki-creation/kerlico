# Kerlico

C++20 重写。总体设计、协议范围与架构图在 `docs/project.md`，以该文档为准。

不要读、不要用 `old` 分支。旧 Rust 实现归档在 `archive/rust`（历史参考，不再维护）；裁剪前的更早历史在 `archive/unsupported-combinations`。

## 先读拥有这块的文档

改任何模块前读 `docs/project.md` 对应章节。语言是 C++20，构建系统是 CMake。

## 改动的规则

- 一个行为只留一条路径。协议入站只做认证并交出 `Handoff`；拨号只在 `src/outbound`。
- 分流规则只挂在节点上，结果是 `OutboundChoice`；不做全局路由表。
- 多落地：命名端点 + 有序 policy，只做 failover，不做负载均衡；节点级 `landingAccess` 权限在启动时校验，拒绝时不静默回退。
- 落地凭据不进日志、API 与错误消息。
- TLS/加密用 `third_party/boringssl`（本机 cmake 独立构建）。
- 设计变了就同一次改动更新 `docs/project.md`，不另写架构说明。

## 验证

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S . -B build && cmake --build build -j8 && ctest --test-dir build --output-on-failure
```
