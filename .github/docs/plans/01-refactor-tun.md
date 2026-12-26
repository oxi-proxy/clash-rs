# TUN refactoring plan · TUN 重构计划

[English](#english) · [简体中文](#简体中文)

## English

This plan covers the extraction of `oxi-tun` into a separate crate in the ClashRS [workspace](../../../Cargo.toml). Individual PRs implement the stages below.

The goal is for `oxi-tun` to open a device, manage system routes, drive the network stack and deliver traffic independently of ClashRS. A ClashRS adapter accepts TCP streams and UDP datagrams. ClashRS continues to answer DNS queries, route traffic through proxies and reload configuration. Keep the existing dispatch paths during the migration and evaluate static dispatch separately.

The first version inherits the workspace version and sets `publish = false`. Preserve YAML compatibility, platform defaults and `TunReload` behavior. Keep the arguments to `TunRunner::new` and assemble the host adapter inside the runner. A separate repository, publication, additional network stacks and a third-party plugin ABI are out of scope.

### Dependencies and responsibilities

The design follows the split in sing-tun’s [Handler](https://github.com/SagerNet/sing-tun/blob/1f4fbb5fdec8/tun.go#L22-L35) and [StackOptions](https://github.com/SagerNet/sing-tun/blob/1f4fbb5fdec8/stack.go#L37-L65). The host supplies traffic handlers. The library manages system resources and the network stack. The diagram shows compile-time dependencies.

```text
clash-lib  (feature = "tun")
    └── oxi-tun
        ├── tun-rs                 Device access and asynchronous I/O
        ├── watfaq-netstack        Existing clash-netstack crate
        └── Platform APIs for routes, DNS, WFP and network events
```

| Area | `oxi-tun` | `clash-lib` |
| --- | --- | --- |
| Configuration | Accept parsed `TunOptions`, validate platform parameters and identify the failed operation in errors | [Convert configuration](../../../clash-lib/src/config/internal/convert/tun.rs), apply compatibility defaults and map errors |
| Devices | Create, reuse and close devices, retain external file descriptors and wait for Wintun removal | Decide when to start, stop or hand a device over to a replacement |
| System policy | Install and roll back AutoRoute, StrictRoute and adapter DNS settings | Supply route targets, exclusions, DNS mode and the outbound mark |
| Network changes | Watch and coalesce events, then trigger stack rebuilds | Select the outbound interface, publish runtime bindings and reset upstream DNS connections |
| Traffic | Forward L3 packets, accept TCP streams, provide UDP sockets and cancel work by stack generation | Handle DNS interception, Session creation, [Dispatcher](../../../clash-lib/src/app/dispatcher/dispatcher_impl.rs) calls, Fake IP reverse lookups, rules and statistics |

Production code, tests and examples in `oxi-tun` must all build without `clash-lib`. Initially, re-export the required stream and socket types from [watfaq-netstack](../../../clash-netstack/Cargo.toml). Keep the [ProxyStream implementation](../../../clash-lib/src/proxy/mod.rs) in the host. Disabling `clash-lib/tun` must remove the dependency on `oxi-tun`.

### Host interface and traffic delivery

[`TunHost`](../../../oxi-tun/src/tun.rs) registers devices and supplies network bindings. Each time the stack starts or rebuilds, [`HandlerFactory`](../../../oxi-tun/src/forward.rs) creates a handler. The stack and handler form a generation. [`ClashHost`](../../../clash-lib/src/proxy/tun/handler.rs) takes a snapshot of the outbound interface at that point. Connections keep their generation’s snapshot until the core cancels that generation on an interface change.

- **TCP** — `TunHandler::on_tcp` receives a `TcpStream`. The host checks for DNS interception and returns a `TcpAction`. The core spawns a cancellable task for `Forward`, polls `Local` in the generation’s session set and releases the stream for `Drop`. Completion or cancellation of a local DNS task releases its permit.
- **UDP** — Call `run_udp` once per generation to give the host a `UdpSocket`. The host filters multicast traffic, intercepts DNS and forwards ordinary datagrams with the existing backpressure and shutdown behavior.
- **DNS** — The host shares the runtime’s `ThreadSafeDNSResolver` across DNS replies, Fake IP reverse lookups and connection resets after network changes. The resolver type stays private to the host.

#### Allow for static dispatch later

The public interface of `oxi-tun` exposes only network stack types for traffic delivery. ClashRS boxes streams when the [TCP adapter](../../../clash-lib/src/proxy/tun/stream.rs) calls `dispatch_stream` and channels when the [UDP adapter](../../../clash-lib/src/proxy/tun/datagram.rs) calls `datagram_session`. `AnyStream`, `AnyDatagram` and DNS types stay in the host.

If profiling justifies further work, optimize the TCP relay, UDP channels or resolver one host call path at a time. Measure allocations, throughput, build time and binary size for each change. In the meantime, keep a single implementation using the shared Dispatcher, ChannelDatagram and resolver interfaces.

### Migration order

Keep ClashRS runnable after each PR. Switch callers, move the corresponding tests and delete the old path in the same PR. Stages 1–4 deliver the standalone crate. Stages 5–6 can follow independently.

| Stage | Deliverable | Acceptance criteria |
| --- | --- | --- |
| 1 | Isolate host dependencies in the existing module | Host interfaces handle device registration and traffic while reusing existing dispatch and DNS logic |
| 2 | Create `oxi-tun` and move devices and platform policies | The current runner opens and cleans up devices through the new crate |
| 3 | Move forwarding, lifecycle management and network monitoring | The crate can run independently and ClashRS uses the same implementation |
| 4 | Finish the ClashRS adapter | Both the standalone echo example and the real reload path pass validation |
| 5 | Compose control plane policies and network subscriptions | Startup and shutdown have an explicit order, and slow subscribers cannot block a switch |
| 6 | Extend L4 and L3 as needed | Each extension has a use case, behavioral tests and a performance comparison |

### Stage 1 · Isolate host dependencies in the existing module

Start with [component assembly](../../../clash-lib/src/components.rs), the [runner](../../../clash-lib/src/proxy/tun/runner.rs) and [configuration reload](../../../clash-lib/src/lib.rs). Connect the existing implementation to these interfaces before moving definitions in stages 2–3. Preserve scheduling, cancellation and cleanup timing.

- **Configuration** — Extract the device, routing and system DNS values from `TunConfig`. Distinguish an unset Linux mark from an explicit zero and preserve IPv6 exclusions for Windows strict routing. Keep Clash configuration enums and the resolver out of platform code.
- **Receiving interface registration** — Keep one `ReceivingTun` registry in [app::net::sys](../../../clash-lib/src/app/net/sys/mod.rs). The host registers an interface by index. The library holds the concrete RAII guard from before route installation until cleanup finishes. Preserve the handling of external file descriptors without an index. Register the same index twice, drop one guard and verify that [outbound sockets](../../../clash-lib/src/proxy/utils/socket_helpers.rs) and [Windows interface selection](../../../clash-lib/src/app/net/sys/windows/route_table.rs) still exclude the TUN.
- **Traffic delivery** — Have `TunRunner` pass the existing Dispatcher and shared resolver to `ClashHost`. Bind each handler to its generation’s outbound interface snapshot. Reuse Session construction and DNS reply handling. Leave other inbounds unchanged.
- **Network bindings** — Keep [InterfaceSelection](../../../clash-lib/src/app/net/mod.rs) and the runtime’s shared interface in the host. Return the result of a binding refresh through a narrow interface that preserves explicit selection and automatic detection. The core only needs to know whether to rebuild and which handler to use next.

Test the control and data planes with the same configurations. Boolean `dns-hijack: true` intercepts only UDP port 53. Lists match TCP and UDP by address and port. Traffic on other listed ports must still be intercepted once it reaches the TUN. Keep Linux policy routing for port 53 scoped to that port. Disabling DNS interception must leave upstream connection resets on network changes enabled.

### Stage 2 · Create oxi-tun and move devices and system policies

Add `oxi-tun/Cargo.toml` and enable the optional path dependency through the `tun` feature in [clash-lib/Cargo.toml](../../../clash-lib/Cargo.toml). Have the existing runner call the crate for device and policy operations while retaining `TunState`. Forwarding stays in the host until stage 3, when the temporary low-level interfaces can become private.

| Component | Constraints |
| --- | --- |
| [Devices](../../../oxi-tun/src/device.rs) | Distinguish new devices, reused named devices and external file descriptors. Android, iOS, tvOS and OpenHarmony accept external descriptors only. Preserve the Linux offload fallback, FreeBSD safeguards on creation failure and Windows MSVC conditions for embedding Wintun. |
| [Routes](../../../oxi-tun/src/routes/) | Move Linux rtnetlink, macOS route_manager, FreeBSD routing sockets and FIB handling, and Windows routes. Skip route installation for reused devices and external descriptors. Retain rollback after partial failures and recovery of leftover rules. |
| [Windows DNS](../../../oxi-tun/src/routes/windows.rs) | On new devices, install routes before configuring DNS. On reused devices, keep the reachability check. Warn on failure for legacy configurations, propagate errors in explicit mode and restore IPv4 settings if the IPv6 update fails. |
| [Windows StrictRoute](../../../oxi-tun/src/strict_route.rs) | Reuse the dynamic WFP session. Preserve the protection `InstallingPolicy` provides for the device and the blocking installation task. Report readiness only after installation succeeds. |

Move TUN-specific dependencies and Linux [netlink writes and dumps](../../../oxi-tun/src/routes/netlink.rs) together. Shared system route queries must remain available to hosts built without TUN. Check each caller to avoid duplicating `app::net` or removing `smoltcp` while WireGuard still uses it.

**Acceptance checks** — Compare the order of system operations for all three device sources. Inject a failure at every installation step. Verify that each failed step undoes its partial changes and releases previously acquired resources exactly once. Move platform tests with the implementation. Keep integration assertions that depend on Clash YAML, the runtime or outbound sockets in the host.

### Stage 3 · Move forwarding, lifecycle management and network monitoring

#### 3A · Preserve the data path

Move `run`, both L3 loops, backpressure retries and generation management into `oxi-tun`. Reuse the open device across generations and create a fresh NetStack and handler for each one. When any loop exits, stop the other loops in that generation. Keep the cancellation guard from #1842 for interface switches, stops, reloads and I/O errors.

- **TCP** — Poll incoming streams and the generation’s local sessions together. [TCP DNS](../../../clash-lib/src/proxy/tun/dns.rs) must progress even when no new connections arrive. Preserve multi-frame exchanges and per-frame timeouts. Never wait for an individual connection’s I/O in the accept loop.
- **UDP** — Keep multicast filtering, [DnsHijacker](../../../clash-lib/src/proxy/dns_hijack.rs) and `ChannelDatagram::channel(32)` in the [bidirectional loop](../../../clash-lib/src/proxy/tun/datagram.rs). Limit TCP and UDP DNS work to 256 concurrent operations each. When a limit is reached, drop new matches without falling back to ordinary forwarding.
- **L3** — Preserve the 128-packet batch limit, end-of-batch flush, Linux offload, Windows backpressure retries and exit after 64 consecutive read errors. Keep per-packet handling for ordinary UDP.

#### 3B · Manage the lifetime of one instance

`oxi-tun` owns startup, forwarding and cleanup for each instance. `clash-lib` coordinates the handoff between the previous instance and its replacement. Move the state machine with its existing behavior first. Add automatic cleanup after unexpected exits in a separate commit so reviewers can isolate the behavior change.

1. **Startup** — Store the lifecycle task’s cancellation token and `JoinHandle` before waiting for readiness. The task owns the device and policies. On startup failure, finish rollback before returning the original error. If startup is cancelled, notify the task to clean up and wait for any blocking operation already in progress so its result can be reclaimed.
2. **Stop or forwarding failure** — The task must exit on its own without another call to `stop()`. Release the WFP policy used during forwarding. On Windows, wake and drain device I/O before releasing the instance’s device reference. Call `close_device` exactly once.
3. **Cleanup** — Remove platform routes, wait for removal only for Wintun adapters created by the instance, then release the receiving interface registration. Preserve pending removal markers for adapters with the same name and recheck after a timeout. Continue cleanup after individual failures. Run blocking operations in `spawn_blocking`.
4. **Restart** — Serialize starts and stops. Task cleanup must be able to finish independently of locks held by the caller. Borrow the original handle while waiting so cancellation of the wait leaves it in place. Wait for cleanup to finish before restarting. Dropping the instance must also signal cancellation.

Keep `interrupted_tun_stop_is_completed_before_reopening` and `interrupted_tun_cleanup_is_completed_before_reopening`. Use channels to pause installation, exit and cleanup in separate tests, then cancel the caller. Add a test where forwarding fails and the host never calls the instance again. Verify that cleanup still runs exactly once and that the old task cannot clear a new device’s pending removal marker.

#### 3C · Separate system events from outbound interface selection

Move event monitoring, reconnection, debouncing and backoff in [NetworkWatch](../../../oxi-tun/src/network_watch.rs) into the library. Keep one implementation of logic shared by platform event sources and host route queries. Let the host supply an event source adapter if needed. Publish the binding before rebuilding the stack and keep the device and policies in place during the switch.

| Refresh result | Core | Host |
| --- | --- | --- |
| `Missing` / `Unchanged` | Retry with backoff for a missing interface and ignore unrelated changes | Keep the current binding |
| `Reset` | Keep the current stack | Reset DNS connections asynchronously |
| `Rebound` | Stop the old generation and start a new one with the latest binding | Publish the new binding and reset DNS connections asynchronously |

Test lost events, temporarily missing interfaces, repeated switches and slow DNS resets. Suspend a DNS query after it reaches the UDP handler. Drop the handler while keeping the old network stack open. Within a bounded wait, verify that the task is released and sends no late reply. TCP DNS futures drop with the session set. Allow the runtime to schedule cleanup of aborted UDP tasks.

### Stage 4 · Finish the ClashRS adapter and validate standalone use

- **Host entry point** — Keep the `TunRunner` interface, `TunReload`, [TCP Session construction](../../../clash-lib/src/proxy/tun/stream.rs), the bidirectional UDP loop and DNS replies. Verify that ClashRS still validates configuration, starts the controller before TUN activation and releases it on startup failure. Remove migrated implementations and redundant direct dependencies.
- **Instance handoff** — On Unix, expose a shareable external device handle from the library. Reuse it only if the file descriptors match. Never take ownership of a raw descriptor twice. Exercise the [real reload path](../../../clash-lib/src/lib.rs). When disabling TUN on Windows, release Wintun before DNS bootstrap. Otherwise, keep the old instance forwarding until the switch. If activation fails, clean up the replacement before restoring the previous instance. Skip restoration during shutdown.
- **Standalone consumer** — Add `oxi-tun/examples/echo.rs` using only the public API for TCP and UDP echo and explicit shutdown. Use in-memory I/O in the default unit tests to verify handlers and cancellation. In an isolated environment, test a real device, TCP half-close, UDP reply addresses and the absence of leftover routes after exit. Keep the existing [tun-rs probe](../../../tests/qemu/probe/Cargo.toml) as a driver-level reference.
- **Independence** — Build the example and crate independently. Check the production and test dependency trees separately. If the example requires a Clash configuration, Dispatcher or resolver, narrow the interface further. Revisit a separate repository and releases once an external consumer exists and the API is stable.

### Stage 5 · Compose control plane policies and network subscriptions

Use concrete fields for AutoRoute, SystemDNS and StrictRoute in `oxi-tun`. Compile platform-specific fields with `cfg` and use `Option<P>` for policies enabled by configuration. If policies share a `NetworkPolicy` interface, store each installation result in its associated `P::Guard` type. Specify which resources to release when forwarding ends and which to release when the device closes. Plugin registration order must not determine cleanup order. Reject unsupported configurations such as Linux AutoRedirect until a backend exists.

Deliver binding snapshots to concrete `NetworkObserver` implementations. Give DNS resets and diagnostics separate bounded channels and call each sender directly through its field. Keep subscriptions across generations, then cancel and join them on stop. Consecutive resets may coalesce, but the last change must be processed. Suspend a subscriber and verify that interface publication, stack rebuilds and ordinary traffic still progress.

### Stage 6 · Extend the data plane as needed

- **L4 in the host** — Once a second local service needs interception, represent DNS interception and virtual services with a concrete enum and call the matching implementation directly. Use a test echo service to verify that address, port and wildcard conflicts are reported before opening the device. Filter multicast first. Stop on interception or drop. If all handlers pass the traffic through, call the Dispatcher exactly once. Preserve the source and destination addresses, interface and mark.
- **L3 in the library** — Introduce a synchronous generic `PacketHook` only for a concrete need such as packet capture, per-packet statistics or an independent ICMP policy. Select the concrete implementation outside the loop. Keep the original loop when disabled and preserve batching when enabled. If the capture buffer fills, discard only the sample. [NetStack](../../../clash-netstack/src/stack.rs) already handles ICMP and ICMPv6. Only one component may answer each request.

### Validation and delivery

Check the direction of dependencies between the host and library and build the echo example independently. Test local session saturation, resource release on cancellation, UDP backpressure and shutdown, TCP half-close, shared resolver state and network switches. Check session bindings and the order of resource cleanup across interface changes.

When creating the crate, review the [benchmark path filters](../../workflows/benchmark.yml), [release manifest](../../workflows/release.yml), Cargo.lock and workspace member documentation. Include `oxi-tun/**` in the paths that trigger TUN benchmarks. Run the following commands from the repository root. Use `-p oxi-tun` from stage 2 onward and check the echo example from stage 4 onward.

```sh
cargo check -p clash-lib --no-default-features
cargo test -p clash-lib --features tun --lib -- proxy::tun:: proxy::dns_hijack:: config::internal::convert::tun::
cargo test -p oxi-tun
cargo check -p oxi-tun --example echo
cargo tree -p oxi-tun --edges normal,build,dev
cargo tree -p clash-lib --no-default-features --edges normal,build
cargo +nightly fmt --all --check
cargo clippy --workspace --all-features --all-targets
```

- Before merging implementation changes, run `cargo test --all --all-features` with the CI settings. The default run skips ignored platform tests. Record which targets were tested, skipped or only cross-compiled.
- On Linux, enable loopback and `/dev/net/tun` in a disposable network namespace. Test handoff of the same descriptor, release of the final reference, policy routing, mark-based bypass and rollback after partial failure. On FreeBSD, verify FIB restoration in both global and partial routing modes. Report mobile coverage of external descriptors and network changes separately.
- When maintainers explicitly request guest testing, follow the [QEMU guide](../qemu/README.md). Verify reload, adapter removal and StrictRoute on Windows x64 and ARM64. Verify TCP and UDP echo, DNS and route restoration on macOS.
- Compare the data path migration and each new hook separately with the pre-migration baseline. Match build settings, MTU, packet size, concurrency and offload. Record throughput, PPS, CPU usage and packet loss. Report results with each new hook disabled and enabled.

## 简体中文

本计划记录如何在 ClashRS workspace 中拆出 `oxi-tun`。各阶段通过独立的 PR 实施。

先让 `oxi-tun` 能脱离 ClashRS 打开设备、管理系统路由、驱动协议栈并交付流量。ClashRS 通过适配器接收 TCP 连接和 UDP 数据报，继续负责 DNS 应答、代理分流和配置重载。本次拆分沿用 ClashRS 现有的分发方式，静态分发留待后续独立评估。

首版作为 [workspace](../../../Cargo.toml) 成员，继承 workspace 版本并设置 `publish = false`。保留现有 YAML、平台默认行为和 `TunReload` 语义。保留 `TunRunner::new` 的参数，由 runner 在内部装配宿主适配器。暂不拆仓、发布、增加协议栈后端或开放第三方插件 ABI。

### 依赖与职责

借鉴 [sing-tun 的 Handler](https://github.com/SagerNet/sing-tun/blob/1f4fbb5fdec8/tun.go#L22-L35) 和 [StackOptions](https://github.com/SagerNet/sing-tun/blob/1f4fbb5fdec8/stack.go#L37-L65)。宿主提供流量处理器，库管理系统资源和协议栈。下图箭头表示编译依赖。

```text
clash-lib  (feature = "tun")
    └── oxi-tun
        ├── tun-rs                 设备与异步 I/O
        ├── watfaq-netstack        现有 clash-netstack
        └── 各平台路由、DNS、WFP 和网络事件 API
```

| 边界 | `oxi-tun` | `clash-lib` |
| --- | --- | --- |
| 配置 | 接收已解析的 `TunOptions`，校验平台参数，返回含操作上下文的错误 | [配置转换](../../../clash-lib/src/config/internal/convert/tun.rs)、兼容默认值、错误映射 |
| 设备 | 创建、复用、关闭设备，保留外部 fd，等待 Wintun 移除 | 决定何时启停、何时把旧设备交给新配置 |
| 系统策略 | AutoRoute、StrictRoute、适配器 DNS、平台回滚 | 提供路由目标、排除项、DNS 模式及出站 mark |
| 网络变化 | 监听、合并事件、驱动协议栈重建 | 选择出站接口、发布运行时绑定、重置上游 DNS 连接 |
| 流量 | L3 转发、TCP 接入、UDP socket、代际取消 | DNS Hijack、Session、[Dispatcher](../../../clash-lib/src/app/dispatcher/dispatcher_impl.rs)、Fake IP 还原、规则和统计 |

**依赖约束**。`oxi-tun` 的生产、测试和示例均不得依赖 `clash-lib`。首版沿用 [watfaq-netstack](../../../clash-netstack/Cargo.toml) 的流和 socket 类型，由 `oxi-tun` 重导出实际需要的类型。[ProxyStream 实现](../../../clash-lib/src/proxy/mod.rs) 留在宿主。关闭 `clash-lib/tun` 时不引入 `oxi-tun`。

### 宿主接口与流量交付

[`TunHost`](../../../oxi-tun/src/tun.rs) 负责登记设备、提供网络绑定。[`HandlerFactory`](../../../oxi-tun/src/forward.rs) 在协议栈启动或重建时创建一份处理器。ClashRS 的 [`ClashHost`](../../../clash-lib/src/proxy/tun/handler.rs) 在此时读取出站接口快照。旧连接继续使用所属代的快照，接口切换时由核心取消旧代。

- **TCP**。`TunHandler::on_tcp` 接收 `TcpStream`。宿主先判断是否接管 DNS，再返回 `TcpAction`。核心为 `Forward` 启动可取消的任务，在当代会话集合中轮询 `Local`，对 `Drop` 直接释放连接。DNS 容量许可随本地任务完成或取消而释放。
- **UDP**。每代调用一次 `run_udp`，将 `UdpSocket` 交给宿主。宿主处理组播过滤、DNS 接管和普通数据报转发，沿用已有的背压与关闭逻辑。
- **DNS**。宿主共享运行时的 `ThreadSafeDNSResolver`。DNS 应答、Fake IP 反查和网络变化后的连接重置使用同一份状态。`oxi-tun` 无需了解解析器类型。

#### 为后续静态分发保留边界

`oxi-tun` 的公共接口只交付协议栈类型。ClashRS 在 [TCP 入口](../../../clash-lib/src/proxy/tun/stream.rs) 调用 `dispatch_stream` 时装箱流，在 [UDP 入口](../../../clash-lib/src/proxy/tun/datagram.rs) 调用 `datagram_session` 时装箱通道。`AnyStream`、`AnyDatagram` 和 DNS 类型都留在宿主侧。

后续若性能分析显示这些调用值得优化，可分别改造 TCP relay、UDP 通道或解析器。每次只替换对应的宿主调用链，验证分配次数、吞吐、构建时间和二进制大小。当前沿用共享 Dispatcher、ChannelDatagram 和 resolver 的接口，避免为未来的实现维护两套路径。

### 迁移顺序

每个 PR 都要保留可运行的 ClashRS 入口。在同一 PR 切换调用方、迁移对应测试并删除旧路径。阶段 1–4 完成即可交付独立 crate。阶段 5–6 不阻塞拆分。

| 阶段 | 交付物 | 合入条件 |
| --- | --- | --- |
| 1 | 在现有模块内隔离宿主依赖 | 设备登记和流量处理经宿主接口接入，复用现有分发与解析逻辑 |
| 2 | 创建 `oxi-tun`，迁移设备与平台策略 | 现有 runner 通过新 crate 打开和清理设备 |
| 3 | 迁移转发、生命周期与网络监听 | 新 crate 能独立运行，ClashRS 使用同一套代码 |
| 4 | 收敛 ClashRS 适配层 | 独立回显示例和真实重载路径均通过验证 |
| 5 | 组合控制面策略与网络订阅 | 启停顺序明确，慢订阅者不阻塞切换 |
| 6 | 按需扩展 L4 和 L3 | 有实际使用场景、行为测试和性能对照 |

### 阶段 1 · 在原模块内划清边界

从 [组件装配](../../../clash-lib/src/components.rs)、[runner](../../../clash-lib/src/proxy/tun/runner.rs) 和 [配置重载](../../../clash-lib/src/lib.rs) 三处入手。先用下列边界接通现有实现，阶段 2–3 再移动定义。此阶段不改调度、取消或清理时机。

- **配置**。从 `TunConfig` 提取设备、路由和系统 DNS 所需的值。保留 Linux mark 的未指定与显式零值之分，以及 Windows 严格路由的 IPv6 排除项。平台层不读取 Clash 的配置枚举或 resolver。
- **接收接口登记**。保留 [app::net::sys](../../../clash-lib/src/app/net/sys/mod.rs) 中唯一的 `ReceivingTun` 登记表。宿主按接口索引登记，库持有具体的 RAII 守卫。路由安装前登记，清理完成后释放。缺少索引的外部 fd 沿用现有处理。验证同一索引多次登记、释放其中一个后，[出站 Socket](../../../clash-lib/src/proxy/utils/socket_helpers.rs) 和 [Windows 接口选择](../../../clash-lib/src/app/net/sys/windows/route_table.rs) 仍能排除该 TUN。
- **流量交付**。由 `TunRunner` 把现有 Dispatcher 和共享 resolver 交给 `ClashHost`。每代处理器绑定出站接口快照，沿用现有 Session 构造和 DNS 应答路径。其他入站保持原样。
- **网络绑定**。宿主保留 [InterfaceSelection](../../../clash-lib/src/app/net/mod.rs) 和运行时共享接口。通过窄接口提供绑定刷新结果，保留显式选择与自动检测的区别。核心只需知道是否重建以及下一代使用哪个处理器。

用同一组配置验证控制面和数据面。布尔值 `dns-hijack: true` 只接管 UDP 53，列表按地址与端口匹配 TCP/UDP。非 53 端口流量进入 TUN 后仍能被接管，不能据此扩大 Linux 的 53 端口策略路由。关闭 DNS 劫持不应关闭网络变化后的上游连接重置。

### 阶段 2 · 创建 oxi-tun，迁移设备与系统策略

新增 `oxi-tun/Cargo.toml`，在 [clash-lib/Cargo.toml](../../../clash-lib/Cargo.toml) 中通过 `tun` feature 启用可选路径依赖。先让旧 runner 调用新 crate 的设备与策略操作，保留现有 `TunState`。此时转发仍在宿主，等阶段 3 接管后收回临时暴露的底层接口。

| 迁移对象 | 实现约束 |
| --- | --- |
| [设备](../../../oxi-tun/src/device.rs) | 区分新建设备、复用命名设备和外部 fd。保留 Android、iOS、tvOS、OpenHarmony 仅接收 fd 的限制，以及 Linux offload 回退、FreeBSD 创建失败保护和 Windows MSVC 的 Wintun 嵌入条件。 |
| [路由](../../../oxi-tun/src/routes/) | 迁移 Linux rtnetlink、macOS route_manager、FreeBSD 路由 socket 与 FIB、Windows 路由。复用设备和外部 fd 跳过新增路由。保留部分失败回滚和残留规则恢复。 |
| [Windows DNS](../../../oxi-tun/src/routes/windows.rs) | 新建设备先配置路由再设置 DNS，复用设备保留可达性判断。保留旧配置失败告警、显式模式错误传播以及 IPv6 写入失败后恢复 IPv4 的行为。 |
| [Windows StrictRoute](../../../oxi-tun/src/strict_route.rs) | 复用 WFP 动态会话。保留 `InstallingPolicy` 对设备和阻塞安装任务的保护，安装成功后才能报告就绪。 |

同步迁移 TUN 专用依赖和 Linux [netlink 写入与转储操作](../../../oxi-tun/src/routes/netlink.rs)。共享的系统路由查询仍供未启用 TUN 的宿主使用。逐项核对调用方，避免复制整套 `app::net` 或移除 WireGuard 仍使用的 `smoltcp`。

**验收**。对照三种设备来源的系统操作顺序。在每个安装步骤注入失败，验证失败步骤撤销部分修改，之前取得的资源只清理一次。平台测试随实现迁移，依赖 Clash YAML、运行时或出站 Socket 的集成断言留在宿主。

### 阶段 3 · 迁移转发、生命周期与网络监听

#### 3A · 保持数据路径

将 `run`、两个 L3 循环、背压重试和代际管理移入 `oxi-tun`。每代共用已打开的设备，重新创建 NetStack 和处理器。任一循环退出时结束当代其他循环。保留 #1842 的取消守卫，覆盖接口切换、停止、重载和 I/O 异常。

- **TCP**。接入循环同时轮询新流和当代本地会话集合。即使没有新连接也要推进 [TCP DNS](../../../clash-lib/src/proxy/tun/dns.rs)。保留多帧交换与逐帧超时。禁止在 accept 循环等待单条连接的 I/O。
- **UDP**。[双向循环](../../../clash-lib/src/proxy/tun/datagram.rs) 保留组播过滤、[DnsHijacker](../../../clash-lib/src/proxy/dns_hijack.rs) 和 `ChannelDatagram::channel(32)`。TCP 与 UDP DNS 各限 256，满载时丢弃新命中项，不回落到普通转发。
- **L3**。保留批量上限 128、批末 flush、Linux offload、Windows 背压重试和连续 64 次读失败的退出条件。普通 UDP 保持原有逐包处理流程。

#### 3B · 接管一次启停

`oxi-tun` 管理单个实例的启动、转发和清理。`clash-lib` 只编排旧实例与替换实例的交接。先等价迁移现有状态机，再单独提交异常退出后的自主清理，便于区分代码移动与行为变化。

1. **启动**。实例保存生命周期任务的取消令牌与 `JoinHandle` 后再等待就绪。任务拥有设备和策略，启动失败等回滚完成后返回原始错误。取消启动时通知任务收尾，已开始的阻塞操作必须等到结果可回收。
2. **停止或转发异常**。任务自主退出，无需等待宿主再次调用 `stop()`。释放转发期 WFP 策略，Windows 唤醒并回收设备 I/O，再释放本次设备引用。`close_device` 仅执行一次。
3. **清理**。清理平台路由，仅对自建 Wintun 等待移除，最后释放接收登记。保留同名适配器的待移除标记和超时重查。清理报错仍尝试后续步骤，阻塞操作放入 `spawn_blocking`。
4. **重入**。串行化启停，任务收尾不依赖调用方持有的锁。等待时借用原句柄，取消等待不移走句柄。重启须等旧任务清理完成。丢弃实例也要发出取消信号。

保留 `interrupted_tun_stop_is_completed_before_reopening` 和 `interrupted_tun_cleanup_is_completed_before_reopening`。用通道分别卡住安装、退出和清理，再取消调用方。新增转发报错后不再调用实例的用例，断言资源仍清理一次，旧清理不能清除新设备的待移除标记。

#### 3C · 分离系统事件与出站选择

将 [NetworkWatch](../../../oxi-tun/src/network_watch.rs) 中的事件监听、重连、抖动合并和退避迁到库。平台事件源与宿主路由查询共用的逻辑只保留一份，必要时由宿主提供事件源适配器。先发布绑定再重建协议栈，切换时保留设备与策略。

| 刷新结果 | 核心 | 宿主 |
| --- | --- | --- |
| `Missing` / `Unchanged` | 缺失时退避重试，无关变化忽略 | 保留原绑定 |
| `Reset` | 继续使用原栈 | 异步重置 DNS 连接 |
| `Rebound` | 旧代退出，再以最新绑定启动新代 | 发布新绑定，异步重置 DNS 连接 |

验证事件丢失、接口暂缺、连续切换和慢 DNS 重置。挂起一个真实进入 UDP handler 的 DNS 查询，保持旧 netstack 打开并销毁 handler。在有界等待内检查任务释放且没有迟到回复。TCP DNS Future 随集合销毁，UDP 任务收到 abort 后允许运行时调度回收。

### 阶段 4 · 完成 ClashRS 适配与独立验收

- **宿主入口**。保留 `TunRunner` 外观、`TunReload`、[TCP Session 构造](../../../clash-lib/src/proxy/tun/stream.rs)、UDP 双向循环和 DNS 应答。确认配置校验、控制器先于 TUN 激活、启动失败释放控制器等路径仍由 ClashRS 驱动。删除已迁移的底层实现与不再需要的直接依赖。
- **跨实例交接**。Unix 让库提供可共享的外部设备句柄，核对 fd 相同才复用，禁止重复接管裸 fd。通过 [真实 reload 路径](../../../clash-lib/src/lib.rs) 验证 Windows 禁用 TUN 时在 DNS bootstrap 前释放 Wintun，其余情况旧实例继续转发至切换前。激活失败先清理新实例再恢复旧实例，关机期间不恢复。
- **独立消费者**。新增 `oxi-tun/examples/echo.rs`，只用库的公共 API 完成 TCP、UDP 回显和显式停止。默认单测用内存 I/O 验证处理器与取消。在隔离环境另测真实设备、TCP 半关闭、UDP 回复地址及退出后无残留路由。保留原有 [tun-rs 探针](../../../tests/qemu/probe/Cargo.toml) 作为驱动层对照。
- **独立性**。单独构建示例和 crate，分别检查生产、测试的依赖树。若示例必须创建 Clash 配置、Dispatcher 或 resolver，继续收紧接口。只有出现实际外部消费者且 API 稳定后，再评估独立仓库与发版。

### 阶段 5 · 组合控制面策略和网络订阅

在 `oxi-tun` 内用具体字段组合 AutoRoute、SystemDNS 和 StrictRoute。平台专属字段按 `cfg` 编译，按配置启用的策略用 `Option<P>`。策略若共享 `NetworkPolicy` 接口，用关联类型 `P::Guard` 保存安装结果。核心明确区分转发期和设备期的释放时机，不能从插件注册顺序推断清理顺序。Linux AutoRedirect 等有后端再接入，当前仍拒绝不支持的配置。

用具体的 `NetworkObserver` 实现接收绑定快照。DNS 重置和诊断使用各自的有界通道，发送端按字段直接调用。订阅跨代保留，停止时取消并回收。连续重置可合并，最后一次变化必须处理。挂起订阅者时，接口发布、重建和普通流量仍应推进。

### 阶段 6 · 按需扩展数据面

- **宿主 L4**。出现第二个本地服务需求后，用具体枚举表达 DNS Hijack 和虚拟服务，匹配后直接调用各自的实现。用测试回显服务验证地址、端口和通配符冲突在打开设备前报告。组播先过滤，接管或丢弃即短路，全部放行才交给 Dispatcher 一次。保留源地址、目的地址、接口及 mark。
- **库内 L3**。抓包、包级统计或独立 ICMP 策略有明确需求时，再引入同步的泛型 `PacketHook`。在循环外选择禁用或启用的具体实现，禁用时走原循环，启用时保留批量处理。抓包缓冲满时仅丢采样。[NetStack](../../../clash-netstack/src/stack.rs) 已分发 ICMP 和 ICMPv6，同一请求只能由一方应答。

### 验证与交付

核对宿主与库的依赖方向，确保回显示例可以独立编译。验证本地会话满载、取消释放、UDP 背压与关闭、TCP 半关闭、解析器状态共享和网络切换。检查接口切换前后的会话绑定与资源回收顺序。

创建 crate 时同步核对 [benchmark 路径过滤](../../workflows/benchmark.yml)、[发版清单](../../workflows/release.yml)、Cargo.lock 和 workspace 成员说明。将 `oxi-tun/**` 纳入 TUN 基准触发范围。下列命令在仓库根目录运行。`-p oxi-tun` 从阶段 2 开始使用，回显示例从阶段 4 开始检查。

```sh
cargo check -p clash-lib --no-default-features
cargo test -p clash-lib --features tun --lib -- proxy::tun:: proxy::dns_hijack:: config::internal::convert::tun::
cargo test -p oxi-tun
cargo check -p oxi-tun --example echo
cargo tree -p oxi-tun --edges normal,build,dev
cargo tree -p clash-lib --no-default-features --edges normal,build
cargo +nightly fmt --all --check
cargo clippy --workspace --all-features --all-targets
```

- 合入前按 CI 设置运行 `cargo test --all --all-features`。普通测试不覆盖被忽略的平台用例，分别记录实际执行、未覆盖和仅交叉编译的目标。
- Linux 在一次性网络命名空间启用回环和 `/dev/net/tun`，显式验证同 fd 交接、最后引用释放、策略路由、mark 绕行和部分失败回滚。FreeBSD 验证全局与部分路由模式的 FIB 恢复。移动端单列外部 fd 与网络切换覆盖。
- 维护者明确要求时按 [QEMU 指南](../qemu/README.md) 验证 Windows x64/ARM64 的重载、适配器移除与 StrictRoute，以及 macOS 的 TCP/UDP 回显、DNS 和路由恢复。
- 数据路径迁移与新增 Hook 分别和迁移前基线对照。统一构建参数、MTU、包长、并发和 offload，记录吞吐、PPS、CPU 和丢包。新增 Hook 分开报告禁用及启用结果。
