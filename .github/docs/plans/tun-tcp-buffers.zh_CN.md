# TUN TCP 按需分配缓冲区与转发层零拷贝交接计划

[English](tun-tcp-buffers.md) | 简体中文

**待评审提案。** 先改 `clash-netstack` 的两个应用队列，首次写入时才分配数据块，排空即归还。再分别评估共享定长槽位 Arena 和按块转移所有权的转发路径。全程保留现有 TCP 窗口和流接口。本计划不改动代码、依赖、默认值或配置。

## 一条连接占用多少内存

在[当前基线](https://github.com/oxi-proxy/clash-rs/tree/b6f4f7bda0928788a97b9dc863111435fb2adfec)中，[new_tcp_socket 和 TcpStreamHandle](../../../clash-netstack/src/tcp_listener.rs) 在处理新连接的 SYN 时分配四个缓冲区。每个缓冲区的容量为 `B`，多数平台为 256 KiB，iOS 为 64 KiB。两个应用层[环形缓冲区](../../../clash-netstack/src/ring_buffer.rs)各留一个空字节，smoltcp 的两个缓冲区各可存满 `B` 字节。

```text
上传   TUN → smoltcp RX → recv_buffer → 转发层 → 出站
下载   TUN ← smoltcp TX ← send_buffer ← 转发层 ← 出站
```

| 单条连接持有的数据存储容量（KiB） | 当前实现 | 应用队列按需分配 | smoltcp 也分块后 |
| --- | ---: | ---: | ---: |
| 桌面，空闲 | 1024 | 512 | 0 |
| iOS，空闲 | 256 | 128 | 0 |
| 桌面，仅 recv_buffer 中有 1 KiB 数据，槽位为 16 KiB | 1024 | 528 | 16 |

表中是容量推算。最后一列假设没有待确认的 TX 数据或乱序的 RX 数据。元数据、Arena 空闲容量、FIN 尾部暂存、报文、转发缓冲区和出站状态分别计量。分配时清零的内存可能仍有未触碰的物理页，归还槽位后 RSS 也可能保持不变。

[PR #2004](https://github.com/oxi-proxy/clash-rs/pull/2004) 提议通过 `experimental.tun-tcp-buffer-size` 选择 `B`。第一步可以直接沿用当前常量。如果 #2004 合入，从每个新协议栈实例的选项中取得限制在 16 KiB 到平台默认值之间的容量。`experimental.tcp-buffer-size` 继续独立控制转发缓冲区，`tcp_tx_capacity` 继续按报文个数计量。

## 1. 每个方向使用一个有界队列

保留 `ring_buffer.rs` 的切片读写操作和 [TcpStream](../../../clash-netstack/src/tcp_stream.rs) 接口。先以堆分配的块为基线，便于单独评估池化成本。队列按先进先出顺序存放只读块，记录队首的读取偏移，并保留一个可写尾块。小写入尽量追加到尾块。尾块写满或读者读到它时就冻结，即使只有一个字节也要及时交付。

- 设块大小为 `P`，先试 16 KiB。一次写入最多接受 `min(input.len(), B - 1 - queued)` 字节，可以跨越多块。`B` 不能被 `P` 整除时仍按字节限流。
- 同时限制队列条目数。紧凑排列时只有首尾两块可能未满，最多允许 `ceil((B - 1) / P) + 1` 个条目。如果接收一个短块会突破上限，就把数据复制到可写存储，必要时合并相邻碎片。记录这些复制，读完的块立即归还。
- 只要切片仍存活，就按整个底层槽位计费。例如 `B = 24,223` 字节时，即使预留了两个 16 KiB 槽位，队列也只能接受 24,222 字节。分开报告排队字节数和实际占用的存储容量。

每个方向使用独立的互斥锁。需要新块时先解锁，取得存储后重新加锁，提交前复查容量和关闭状态，归还未用的预留资源。外部回调、任务唤醒和异步等待都在锁外进行。先发布已提交的变化，再通知对端。沿用 [StackKick](../../../clash-netstack/src/kick.rs) 和 [TcpCloseState](../../../clash-netstack/src/tcp_close_state.rs)。

| 事件 | 必须保留的行为 |
| --- | --- |
| 读空队列或写满队列 | 先注册 waker，读取关闭标志，再复查队列。仍受阻才返回 `Pending`。不能因队列满对非空写入返回 `Ok(0)`。 |
| 协议栈搬运数据 | `socket.recv` 或 `socket.send` 只推进已提交的字节数。没有进展就退出循环。应用读出 RX 数据或写入 TX 数据后通知协议栈。 |
| 对端发来 FIN，应用读取缓慢 | 在 TimeWait 可能清除未读数据前保留 `rx_tails`。先交付原有队列数据，再交付尾部，最后报告 EOF。单独统计临时尾部存储。 |
| shutdown、drop 或复位 | shutdown 后拒绝新写入。只要连接仍可发送，先排空已接受的 TX 数据再发本地 FIN。复位沿用原有中止语义，销毁时唤醒两端并释放废弃的数据块。 |

## 2. 对照定长槽位 Arena 和堆分配

[sing-tun 的 Go 协议栈](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_ring.go#L12-L36) 使用 32 KiB 的块，其[可选 Arena](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_memory_arena.go#L15-L32) 每个区域容纳 32 块。ClashRS 可以先试 **每个 Arena 1 MiB，含 64 个 16 KiB 槽位**，由[同一代 NetStack](../../../oxi-tun/src/forward.rs) 的连接共享。保持 Arena 总预算相同，对照 8、16、32 KiB 三种槽位。

1. 首次需要存储时才创建 Arena。优先填充已有 Arena，让其他 Arena 有机会排空。每代协议栈限制 Arena 预留总量，空闲槽位也计入。扩容前先预留额度，失败时撤销预留。
2. 尝试领取槽位，操作不等待。池耗尽时，在同一队列剩余的字节限额内追加堆分配的块，记录回退次数和字节数。此上限仅约束 Arena 预留量。协议栈轮询任务不能等待其他连接释放槽位，也不能确认未能保存的数据。
3. 可写块独占槽位，冻结时将所有权交给只读存储。克隆、切片和未完成的写操作都延长其生命周期。按底层所有者记账，拆分后仍须跟踪所有切片。最后一个持有者释放时只归还一次。即使仅剩一个字节，也可能占用 16 KiB。
4. 在内存池的同步保护下摘除空闲 Arena，先停止向它分配，再释放底层存储。重载时停止从旧池领取新槽位，已有持有者可以正常释放。统计新旧两代重叠期间的占用。能否安全回收由所有权决定，仅凭监控快照无法判断。

[arena-alligator 0.8.1](https://github.com/tempusfrangit/arena-alligator/tree/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375) 是候选实现之一。评估同步分配的 `FixedArena` 时只启用 `std`，通过 `build_unfaulted()` 后接 `into_inner()` 延迟触碰物理页。保持分配器类型私有。首轮排除 Buddy、裸指针访问、自定义等待器、自动溢出到堆的模式和 `InitPolicy::Zero`。[Buffer::freeze](https://github.com/tempusfrangit/arena-alligator/blob/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375/src/buffer.rs#L153-L176) 使用 `Bytes::from_owner`，需同时测量所有者元数据分配和载荷复制。

采用前审查初始化、回调异常展开和最后一个持有者的释放路径。只暴露已初始化的前缀。读者能观察到复用存储时，保留转发层对临时缓冲区清零的保证。复用敏感数据所在的块前，先审查擦除路径，包括首次分配和部分写入的槽位。无法满足这些要求时保留堆分配。只有空闲 RSS 确有需要时，再单独评估向操作系统归还物理页。

## 3. 在转发层边界转移所有权

[TUN 入站](../../../clash-lib/src/proxy/tun/stream.rs) 会把流装箱为 [AnyStream](../../../clash-lib/src/proxy/mod.rs)。给 `ProxyStream` 增加可通过 trait 对象调用的可选接口，用于取出和提交带所有权的块，默认返回 `None`。由 `oxi_tun::TcpStream` 实现，装箱层负责转发，分配器细节留在接口内部。执行数据变换的包装层沿用现有接口。构造 `CopyBidirectional` 时分别为两个方向选择 [Transfer](../../../clash-lib/src/app/dispatcher/relay/copy.rs) 实现。

| 方向 | 计划中的交接方式 | 仍需保留的复制 |
| --- | --- | --- |
| 上传 | `poll_fill` 取走已冻结的 RX 块，`poll_drain` 将未写出的区间借给出站的 `poll_write`。省去读入 `CopyBuffer` 的复制。 | smoltcp RX 借出的切片仍需复制到应用队列。 |
| 下载 | 构造转发对象时传入池句柄。用 `tokio_util::io::poll_read_buf` 从出站直接读入有容量限制的可写块，冻结后将可接收的前缀提交到 TX 队列。省去转发层到 `send_buffer` 的复制。 | smoltcp TX 仍需复制并保留发送和重传数据。 |

- 读数据前确定传递方式。不支持的方向沿用 `CopyBuffer`。[Linux splice](../../../clash-lib/src/app/dispatcher/relay/mod.rs) 继续用于两端都是原生 TCP socket 的连接。TUN 提供的是用户态字节流。加密、协议封装和内核 I/O 仍有各自的开销。
- 每次填充都受转发缓冲区设置和块内剩余空间约束。遇到 `Pending`、EOF 或错误时归还空块，不能跨轮询保存借来的 `ReadBuf`。每个方向的转发对象最多持有一个尚未交付完的块，与队列分开记账。短写只推进已接收的字节数。遇到 `Pending` 时保留全部剩余数据，包括超出本轮预算的部分。取消时仅释放一次所持有的块。
- 沿用原有的刷新、协作让出、超时和关闭状态机。出站读取成功时统计下载，出站接受写入时统计上传，保留错误归属。慢写只剩很短的尾部时，对比复制压缩尾部和继续占用整个槽位的成本。记录零拷贝路径中实际发生的复制。

目标是在支持按块交接的路径上，把 smoltcp 与转发层之间每个方向的用户态载荷复制从两次减为一次。对照当前的 `CopyBuffer`，它在读取空闲时已会归还可池化尺寸的缓冲区。还要检查每次读取的数据变少后，加密记录数是否增加。

## 4. 单独评审 smoltcp 分块存储

[smoltcp 0.14](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/socket/tcp.rs#L102) 使用[连续环形缓冲区](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/storage/ring_buffer.rs#L27-L57)。缩小初始 RX 向量会改变窗口缩放协商。在有兼容上游且能从 SYN 阶段保留两个方向逻辑容量的方案之前，沿用连续存储。

后续原型可以把顺序到达且连续的 RX 块交给应用，并保留只读 TX 块用于重传。乱序数据必须先存储再确认。即使可读长度为零，空洞之后也可能已有数据。参考 [sing-tun](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_tcp_input.go#L525-L535)，累计 ACK 推进后才释放 TX 前缀。覆盖部分确认、重传、SACK、序号回绕、零窗口探测与跨块 FIN。组包保留连续存储回退路径，核对分段数量和 MTU 行为。

## 如何决定每一步是否值得采用

在 `B`、并发数和未读数据量相同的条件下，对比现有环形缓冲区、按需堆分块、Arena 分块和按所有权交接的转发路径。两种分配方式都运行按块转发，区分减少分配和减少复制各自的收益。覆盖空闲连接、小流量突发、持续双向流量、慢读、池耗尽和反复重建协议栈。

| 决策 | 进入下一步前需要的证据 |
| --- | --- |
| 采用按需队列 | 空队列持有零个数据块。用 `VecDeque` 对照回绕、短尾块和满队列时的读写结果。验证空闲内存收益和排空后的回收情况。 |
| 保留 Arena | 相比按需堆分配减少反复分配。记录活跃槽位、预留字节、堆回退、FIN 暂存、峰值及排空后的 RSS。出现无界滞留或饥饿时停止推进。 |
| 启用按块转发 | 分方向测量省去的载荷复制字节、所有者分配、尾部压缩和回退。对照普通转发检查字节流、计数、短写、取消、半关闭和空闲超时。 |
| 改动 smoltcp | 在丢包、乱序和重复报文下，对照 SYN 窗口协商、有序交付、重传和关闭行为。 |

先运行 [Mock TUN 测试](../../../clash-netstack/tests/integration_test.rs) 和下面的转发测试，包括延迟 200 ms 和 11 s 才读取的用例。扩展覆盖 16、32、64、128、256 KiB 及 24,223 字节。验证跨线程释放最后一个引用，以及仍有切片存活时旧池退出的行为。用 Miri 检查 unsafe 存储路径，用 Loom 对槽位领取、归还和唤醒的并发交错建模。

```sh
cargo test --locked -p watfaq-netstack --lib --test integration_test
cargo test --locked -p watfaq-netstack --no-default-features --lib --test integration_test
cargo test --locked -p clash-lib --all-features --lib app::dispatcher::relay
```

在 Linux、macOS 和 iOS 真机上同时报告内存、CPU、吞吐量和 p99 延迟。对照测试前先约定可接受的回退幅度。某一步未达目标时，只保留已有独立收益的步骤。以上均为待执行的验证计划，本文没有提供性能实测结果。
