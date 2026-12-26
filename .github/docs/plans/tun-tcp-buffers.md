# On-demand TUN TCP buffers and owned-chunk relay handoff

English | [简体中文](tun-tcp-buffers.zh_CN.md)

Start by allocating the two application queues in `clash-netstack` on demand. Then evaluate a shared arena and zero-copy handoff between the queues and the TUN relay independently. Both must preserve TCP window negotiation and existing stream behavior. This proposal changes no code, interface, dependency, default, or configuration.

## Per-flow cost, staged decisions, and boundaries

### Baseline memory layout

On [the baseline](https://github.com/oxi-proxy/clash-rs/tree/b6f4f7bda0928788a97b9dc863111435fb2adfec), [new_tcp_socket and TcpStreamHandle](../../../clash-netstack/src/tcp_listener.rs) allocate four buffers of capacity `B` as soon as a new SYN arrives (`4B` total). `B` defaults to 256 KiB on most targets and 64 KiB on iOS. Each application [ring](../../../clash-netstack/src/ring_buffer.rs) (`recv_buffer` and `send_buffer`) leaves one byte empty for a logical limit of `B - 1`, while the two smoltcp buffers each hold up to `B` bytes.

```text
Upload     TUN → smoltcp RX → recv_buffer → relay → outbound
Download   TUN ← smoltcp TX ← send_buffer ← relay ← outbound
```

| Payload capacity held by one flow (KiB) | Today (`4B`) | Lazy app queues (`2B` + slots) | With segmented smoltcp |
| --- | ---: | ---: | ---: |
| Desktop, empty | 1024 | 512 | 0 |
| iOS, empty | 256 | 128 | 0 |
| Desktop, 1 KiB only in `recv_buffer`, 16 KiB slots | 1024 | 528 | 16 |

The table counts payload storage. Making the application queues lazy drops their idle storage to zero and leaves the `2B` smoltcp pair in place. Actual retained slot capacity can exceed queued logical bytes because any live slice pins its entire backing slot. Process RSS diverges from logical accounting because zeroed allocations can leave physical pages untouched, and returning a slot need not reduce RSS right away. The rightmost column assumes zero unacknowledged TX bytes and zero out-of-order RX bytes. Metadata, idle arena capacity, FIN tails, packets, relay buffers, and outbound state are counted separately.

### Configuration and optimization boundaries

[PR #2004](https://github.com/oxi-proxy/clash-rs/pull/2004) proposes setting `B` through `experimental.tun-tcp-buffer-size`. Stage 1 runs against today's constants. If #2004 lands, read the clamped capacity (16 KiB through the platform default) from each new stack's options. Keep `experimental.tcp-buffer-size` as the independent relay buffer setting and `tcp_tx_capacity` as a packet count.

Stage 1 provides the baseline for two independent experiments. Stage 4 needs a separate review.

- Stage 1 replaces the eager `recv_buffer` and `send_buffer` rings with lazy heap-backed bounded queues in `clash-netstack`, reclaiming idle application memory without altering smoltcp or relay interfaces.
- Stage 2 evaluates a shared fixed-slot arena against lazy heap chunks to check whether pooling cuts allocation churn enough to offset lifecycle and scrubbing overhead.
- Stage 3 adds an opt-in owned-chunk handoff across the relay boundary to reduce userspace payload copies between smoltcp and the relay from two to one per direction on eligible streams.
- Stage 4 defers segmented smoltcp storage to a separate follow-up proposal so SYN window scaling and TCP state transitions are reviewed on their own.

## 1. On-demand bounded application queues

### Queue structure and capacity limits

Preserve the slice operations in `ring_buffer.rs` and the [TcpStream](../../../clash-netstack/src/tcp_stream.rs) interface. Start with heap-backed chunks so pooling cost can be isolated in Stage 2. Model each direction as a FIFO of immutable chunks with a read offset on the head chunk, plus at most one writable tail chunk. Allocate payload storage on the first write and drop drained chunks immediately.

Balance small-packet latency and sustained throughput in the tail policy. Append consecutive small writes into the active writable tail to avoid per-write allocations. Seal the tail once it fills or as soon as a reader reaches it, even for a single byte, so interactive traffic never stalls waiting for a full chunk.

- Set the initial chunk size `P` to 16 KiB. Accept at most `min(input.len(), B - 1 - queued)` bytes per write, crossing chunk boundaries within one call. Enforce this exact byte limit even when `B` is not divisible by `P`.
- Bound queue entries alongside queued bytes. With packed chunks, only the head and tail can be partial, so allow at most `ceil((B - 1) / P) + 1` entries. When accepting a short owned chunk would exceed that cap, pack its bytes into writable storage (compacting adjacent fragments as needed) and count those copies.
- Charge the full backing slot while any slice survives. At `B = 24,223` bytes, the queue accepts at most `24,222` logical bytes even when two 16 KiB slots (`32 KiB`) are reserved. Report queued logical bytes and retained backing capacity separately.

### Locking, async suspension, and close semantics

Use an independent mutex for each direction. When a write needs a fresh block, release the mutex, acquire storage, reacquire the mutex, and recheck capacity and close state before committing. Return unused reservations immediately. Keep callbacks, wakes, and await points outside locks, and publish committed state changes before waking peers. Preserve [StackKick](../../../clash-netstack/src/kick.rs) and [TcpCloseState](../../../clash-netstack/src/tcp_close_state.rs).

| Event | Required behavior |
| --- | --- |
| Empty read or full write | Register the waker, check close flags, then recheck the queue. Return `Pending` only if still blocked. A full queue must never turn a nonempty write into `Ok(0)`. |
| Stack transfers bytes | Advance `socket.recv` or `socket.send` only by the committed byte count. Break on zero progress. Kick the stack when the app frees RX room or adds TX data. |
| Peer FIN with a slow reader | Preserve `rx_tails` before `TimeWait` can discard unread data. Deliver older queued bytes, then the tail, then EOF. Account for the temporary tail separately. |
| Shutdown, drop, or reset | Reject new writes after shutdown. Drain accepted TX bytes before local FIN while the socket permits it. Keep existing abort semantics on reset, wake both halves on teardown, and release abandoned chunks. |

This step trades eager single-allocation rings for per-chunk heap allocations on active flows and minor queue metadata. Stage 2 tests whether that churn warrants a pool.

## 2. Compare a shared fixed-slot arena with heap chunks

### Pool sizing, budget, and ownership lifecycle

[sing-tun's Go stack](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_ring.go#L12-L36) uses 32 KiB slabs, and its [optional arena](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_memory_arena.go#L15-L32) groups 32 slabs per region. For ClashRS, start by testing **64 × 16 KiB slots per 1 MiB arena** shared by one [NetStack generation](../../../oxi-tun/src/forward.rs). Compare 8, 16, and 32 KiB slot sizes at equal total arena budgets.

1. Allocate the first arena on demand. Prefer filling an existing arena so emptier arenas can drain. Enforce a per-generation cap on total reserved arena bytes, **including idle slots**. Reserve budget before allocating a new arena and undo failed reservations.
2. Try to claim a slot without waiting. When the pool is exhausted, append a heap block to the same queue within its remaining logical byte limit, counting fallback allocations and bytes. The per-generation cap covers arena reservations only and does not cap heap fallback. Never block the stack poller on another flow. Apart from the FIN tail described above, leave unqueued RX bytes in smoltcp, which handles TCP acknowledgments.
3. A writable lease owns one slot exclusively. Freezing transfers that lease to immutable shared storage. Clones, slices, and pending writes extend its lifetime, and any accounting token travels with the owner across all splits. Return the slot to the pool **exactly once on the last release**. Sparse fragmentation is a real retention risk because a single surviving byte can pin 16 KiB.
4. Retire empty arenas under pool synchronization, removing them from allocation before releasing their backing storage. On reload, close the old generation's pool to new claims while existing owners drain, and count overlapping generations. Reclaim storage only when ownership confirms the last lease has dropped, because a metrics snapshot alone cannot establish that.

### FixedArena candidate and safety constraints

[arena-alligator 0.8.1](https://github.com/tempusfrangit/arena-alligator/tree/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375) is a candidate pool. Limit the first evaluation to synchronous `FixedArena` with only `std` enabled, using `build_unfaulted()` followed by `into_inner()` to defer touching pages. Keep allocator types private. Leave Buddy allocation, raw access, custom waiters, automatic heap spill, and `InitPolicy::Zero` out of the first trial. Because [Buffer::freeze](https://github.com/tempusfrangit/arena-alligator/blob/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375/src/buffer.rs#L153-L176) relies on `Bytes::from_owner`, measure owner metadata allocations alongside payload copies.

Adoption requires completing specific safety checks first. Audit slot initialization, callback unwinding, and last-owner release paths. Expose only the initialized prefix. Preserve the relay's zeroed scratch-buffer guarantee wherever readers can observe reused storage. Require a reviewed scrubbing path before reusing slots that held sensitive data, including cold and partially written slots. Keep the heap path for any case that cannot satisfy these rules. Evaluate OS page reclamation separately only if idle RSS after drain justifies it.

## 3. Owned-chunk handoff at the relay boundary

### AnyStream capability and bidirectional copy paths

The [TUN inbound](../../../clash-lib/src/proxy/tun/stream.rs) boxes its stream as [AnyStream](../../../clash-lib/src/proxy/mod.rs). Add an optional method to `ProxyStream` returning a trait object for taking and submitting owned chunks, with a default return of `None`. Implement it on `oxi_tun::TcpStream` and forward it through the box, keeping allocator details behind the capability. Leave transforming wrappers on their existing stream interfaces. When building `CopyBidirectional`, choose a [Transfer](../../../clash-lib/src/app/dispatcher/relay/copy.rs) implementation independently for each direction.

```text
Upload     smoltcp RX --[copy stays]--> recv_buffer --[owned chunk]--> relay --[borrow]--> outbound
Download   smoltcp TX <--[copy stays]-- send_buffer <--[owned chunk]-- relay <--[direct read]-- outbound
```

| Direction | Proposed `Transfer` handoff | Copy that remains |
| --- | --- | --- |
| Upload | `poll_fill` takes a frozen RX chunk from `recv_buffer`. `poll_drain` lends the unwritten slice to the outbound's `poll_write`. This removes the copy into `CopyBuffer`. | smoltcp RX lends a slice that must still be copied into `recv_buffer`. |
| Download | Give the `Transfer` a heap or arena allocator at construction. Use `tokio_util::io::poll_read_buf` to read from the outbound into a bounded writable lease, freeze it, and submit the accepted prefix to `send_buffer`. This removes the copy from the relay into `send_buffer`. | smoltcp TX must still copy bytes into its own storage for transmission and retransmission. |

Only the queue-to-relay handoff is zero-copy. On eligible flows that need no compaction, the target is to reduce userspace payload copies between smoltcp and the relay from two to one per direction. Keep [Linux splice](../../../clash-lib/src/app/dispatcher/relay/mod.rs) for connections joining two raw TCP sockets. Because TUN exposes a userspace stream to the relay, Linux `splice` does not directly apply. Encryption, protocol framing, and kernel I/O keep their own copy and CPU costs.

### Backpressure, accounting, and fallback rules

Negotiate the chunk capability before the first read, falling back to `CopyBuffer` for any unsupported direction. Benchmark against current `CopyBuffer`, which already releases pooled sizes during idle reads.

- Bound each read fill by `experimental.tcp-buffer-size` and available chunk space. Release an empty lease on `Pending`, EOF, or error, and never hold a borrowed `ReadBuf` across polls. Allow at most one in-flight chunk per direction, tracked separately from the application queue.
- Advance only by the accepted byte count on short writes. On `Pending`, keep the full unwritten suffix, including bytes beyond the current poll budget. On cancellation, drop the outstanding owner exactly once.
- Reuse the existing flush, yield, timeout, and shutdown state machine. Reuse existing traffic counters and error attribution by counting download bytes on successful outbound reads and upload bytes on accepted outbound writes. Count fallback copies that still happen on the owned-chunk path.
- Evaluate two runtime trade-offs explicitly. Compare compacting a stalled short suffix against retaining a full slot, and verify whether smaller fills increase the count of encrypted records on small-packet or streaming traffic.

## 4. Segmented smoltcp storage as a separate proposal

[smoltcp 0.14](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/socket/tcp.rs#L102) stores TCP streams in a [contiguous ring](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/storage/ring_buffer.rs#L27-L57). Shrinking the initial RX vector can change TCP window scaling negotiated during SYN handling. Keep contiguous smoltcp buffers untouched here until a separate, upstream-compatible proposal preserves both logical capacities from SYN onward.

A later prototype could hand contiguous, in-order RX chunks straight to the application queue and keep immutable TX chunks for retransmission. That design must buffer out-of-order ranges before acknowledging them, including bytes past a hole when the readable length is zero, and free TX prefixes on cumulative ACK as in [sing-tun](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_tcp_input.go#L525-L535). It must also cover partial ACKs, retransmits, SACK, sequence wraparound, zero-window probes, and FIN across chunk boundaries, while retaining a contiguous fallback for packet construction and verifying segment counts and MTU behavior.

## Verification plan

### Acceptance criteria

Compare current rings, lazy heap queues, arena-backed queues, and owned-chunk transfers at equal `B`, concurrency, and unread payload. Run owned-chunk transfers over both heap and arena backends to separate allocation savings from avoided payload copies. Exercise idle connections, small bursts, sustained bidirectional traffic, stalled readers, pool exhaustion, and repeated stack reloads.

| Decision | Evidence required before proceeding |
| --- | --- |
| Ship lazy queues | Empty queues retain zero payload blocks. Reads and writes match a `VecDeque` oracle across wraparound, short tails, and full queues. Check retained capacity against the table after draining the queues. Measure RSS separately. |
| Keep the arena | Allocation churn drops measurably compared with lazy heap queues. Live slots, reserved bytes, heap fallback, FIN tails, peak RSS, and post-drain RSS are tracked. Reject unbounded retention or starvation. |
| Enable owned transfers | Avoided payload copy bytes per direction, owner allocations, tail compaction, and fallback counts justify the complexity. Stream contents, counters, partial writes, cancellation, half-close, and idle timeouts match the ordinary relay. |
| Change smoltcp | SYN window negotiation, ordered delivery, retransmission, and close behavior match under packet loss, reordering, and duplication. |

### Test coverage and measurement protocol

Start from the existing [Mock TUN tests](../../../clash-netstack/tests/integration_test.rs), including the 200 ms and 11 s delayed-reader cases, alongside the relay unit tests below.

```sh
cargo test --locked -p watfaq-netstack --lib --test integration_test
cargo test --locked -p watfaq-netstack --no-default-features --lib --test integration_test
cargo test --locked -p clash-lib --all-features --lib app::dispatcher::relay
```

Extend coverage to buffer sizes of 16, 32, 64, 128, and 256 KiB plus 24,223 bytes. Verify cross-thread final release and old-pool retirement while slices remain live. Run unsafe storage paths under Miri and model claim, release, and wake races with Loom.

Report memory alongside CPU, throughput, and p99 latency on Linux, macOS, and physical iOS devices. Agree on acceptable regression limits before comparing runs. Keep only the stages that meet their targets. If pooling falls short, the relay can still transfer heap chunks. All items above are proposed checks, and no benchmark results are claimed here.
