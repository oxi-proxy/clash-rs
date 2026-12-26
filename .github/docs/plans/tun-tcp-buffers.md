# On-demand TUN TCP buffers and zero-copy relay handoff

English | [简体中文](tun-tcp-buffers.zh_CN.md)

**Proposal for review.** Measure the cost of idle TCP flows in `clash-netstack` first. Try delaying allocation of the existing rings before adding chunks. Evaluate zero-copy handoff with heap storage before introducing a pool. Stop as soon as the simplest design meets the agreed targets. This PR changes no code, dependencies, interfaces, defaults or configuration.

## What one connection costs

On [the baseline](https://github.com/oxi-proxy/clash-rs/tree/b6f4f7bda0928788a97b9dc863111435fb2adfec), [new_tcp_socket and TcpStreamHandle](../../../clash-netstack/src/tcp_listener.rs) allocate four buffers of capacity `B` as soon as a new SYN arrives (`4B` total). `B` defaults to 256 KiB on most targets and 64 KiB on iOS. Each application [ring](../../../clash-netstack/src/ring_buffer.rs) (`recv_buffer` and `send_buffer`) leaves one byte empty for a logical limit of `B - 1`, while the two smoltcp buffers each hold up to `B` bytes.

```text
Upload     TUN → smoltcp RX → recv_buffer → relay → outbound
Download   TUN ← smoltcp TX ← send_buffer ← relay ← outbound
```

| Payload storage per flow (KiB) | Current rings | Lazy rings | Heap chunks, 16 KiB each |
| --- | ---: | ---: | ---: |
| Desktop, empty | 1024 | 512 | 512 |
| iOS, empty | 256 | 128 | 128 |
| Desktop, 1 KiB only in `recv_buffer`, freshly written | 1024 | 768 | 528 |

These estimates include the `2B` smoltcp pair throughout. Both lazy variants release application storage after drain. Track metadata, packets, relay and outbound buffers, FIN tails, idle pool space and allocator overhead separately. Untouched pages and allocator retention can make RSS differ substantially from the table.

[PR #2004](https://github.com/oxi-proxy/clash-rs/pull/2004) proposes setting `B` through `experimental.tun-tcp-buffer-size`. Use the platform constants today. If #2004 lands, use the effective value for each new stack, clamped between 16 KiB and the platform default. Keep `experimental.tcp-buffer-size` as the independent relay size and `tcp_tx_capacity` as a packet count. Preserve TCP window negotiation at the same `B`.

## 0. Establish the baseline

Measure the existing smoltcp RX/TX buffers and both application rings. Hold `B`, concurrency and unread bytes constant across implementations. Record idle connections after SYN, the first small write, steady bidirectional traffic, stalled readers and full drain separately.

Report logical bytes, retained capacity, and current, peak, and post-drain RSS. For active flows, log allocation counts and allocated bytes per GiB, CPU, throughput, and p99 latency. Set regression tolerances upfront. Stop if the baseline meets targets.

## 1A. Allocate contiguous rings on demand

Change only the lifetime of the storage in `recv_buffer` and `send_buffer`. Each direction will start without payload storage, allocate contiguous `B` bytes on the first non-empty write, and keep `B - 1` logical capacity. Serialize the empty check and detachment with readers and writers. Drop the detached storage outside the lock once no borrower remains.

Alternating small reads and writes will test reallocation cost. Stop if targets are met within tolerances. Require a measurable gain to adopt chunks. Maintain a single queue implementation in production.

## 1B. Compare Mutex and SPSC chunk queues

[`poll_sockets`](../../../clash-netstack/src/tcp_listener.rs#L494-L567) scans connections serially. A lock held by one flow can delay others. Compare a mutex per direction with a single-producer, single-consumer (SPSC) queue. Use safe Rust, the same heap blocks and the same capacity and chunking policy. Run one busy connection alongside many intermittent small flows. Measure lock waits, the time between stack polls and p99 latency on the other flows.

In the SPSC variant, publish partial data before a write returns or a producer yields. Never mutate published bytes. If either queue cannot match tail-chunk coalescing, report fragmentation and copy costs separately. Prefer the mutex if it meets the agreed latency targets. If contention exceeds those limits, verify that SPSC removes the regression.

### Fragmentation can erase the savings

Use a FIFO of immutable chunks with a head offset and at most one writable tail. Append small writes while the tail is private. Seal it when full or when a reader reaches it, even for a single byte. Drop drained chunks immediately.

Let `P` be the block size. With packed data only the head and tail can be partial, so allow at most `N = ceil((B - 1) / P) + 1` entries per direction. Entry count alone permits `2B + 2NP` bytes of payload storage if each entry pins a distinct slot. For `P = 16 KiB` the last column shows the risk **before** enforcing a separate storage limit.

| `B` (KiB) | `N` | Current `4B` (KiB) | Empty (KiB) | One block each way (KiB) | Both at entry limit (KiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 256 | 17 | 1024 | 512 | 544 | 1056 |
| 64 | 5 | 256 | 128 | 160 | 288 |
| 16 | 2 | 64 | 32 | 64 | 96 |

For example, write 2 bytes, read 1, then write 1. The sealed head and new tail can pin two slots for two bytes. Repeat in both directions at `B = P = 16 KiB` and the flow can retain 96 KiB, 50% above today's 64 KiB. Test this sequence before and after applying the following admission rules.

- **Limit logical bytes** to `min(input.len(), B - 1 - queued)` bytes in one write, spanning chunks if needed. Keep `B - 1` usable even for odd sizes.
- **Limit retained capacity** to `B` bytes of distinct backing storage per queue. Check that limit and `N` before every commit, including a full owned block. Charge a surviving slice for its whole slot. If either limit would be exceeded, repack in order into private blocks, using a right-sized heap tail when necessary. At `B = 24,223` the queue can hold `24,222` bytes, but two 16 KiB slots would pin `32 KiB`. Count copied bytes and never mutate published data.
- **Bound temporary storage** during compaction to one replacement batch of at most `B` bytes per direction. Track reservations, in-flight chunks and FIN tails separately. Count shared storage once in aggregate. The two steady queues plus smoltcp then retain at most `4B` for payloads. This excludes in-flight and temporary storage and does not bound process memory.

Sweep 4, 8, 16, 32 and 64 KiB blocks where `P <= B`. Compare fixed 16 KiB blocks with an adaptive candidate that takes the largest tested size at or below `B / 4`. Reject strategies that repeatedly repack a nearly full queue on alternating single-byte reads and writes.

### Correctness requirements for both queue designs

Preserve the slice operations in `ring_buffer.rs` and the [TcpStream](../../../clash-netstack/src/tcp_stream.rs) interface. Reserve outside critical sections, then recheck capacity, close state and queue ownership before committing. Return unused reservations. Publish state before waking peers. Keep callbacks, wakes, destruction and await points outside locks. Preserve [StackKick](../../../clash-netstack/src/kick.rs) and [TcpCloseState](../../../clash-netstack/src/tcp_close_state.rs).

| Event | Required behavior |
| --- | --- |
| Empty read or full write | Register the waker, check close flags, then recheck the queue. Return `Pending` only if still blocked. A full queue must never turn a nonempty write into `Ok(0)`. |
| Stack transfers bytes | Advance `socket.recv` or `socket.send` only by the committed byte count. Break on zero progress. Kick the stack when the app frees RX room or adds TX data. |
| Peer FIN with a slow reader | Preserve `rx_tails` before `TimeWait` can discard unread data. Deliver older queued bytes, then the tail, then EOF. Account for the temporary tail separately. |
| Shutdown, drop, or reset | Reject new writes after shutdown. Drain accepted TX bytes before local FIN while the socket permits it. Keep existing abort semantics on reset, wake both halves on teardown, and release abandoned chunks. |

## 2. Transfer ownership before adding a pool

Test with heap chunks from stage 1B. Move an exclusive owner plus a range when the whole chunk changes hands. Sealing makes the initialized prefix read-only. Introduce shared ownership only when two live ranges need the same storage, such as an accepted prefix and a pending suffix. Preserve the order of both ranges and count the backing only once.

### AnyStream capability and bidirectional copy paths

The [TUN inbound](../../../clash-lib/src/proxy/tun/stream.rs) boxes its stream as [AnyStream](../../../clash-lib/src/proxy/mod.rs). Add an optional method to `ProxyStream` returning a trait object for taking and submitting owned chunks, with a default return of `None`. Implement it on `oxi_tun::TcpStream` and forward it through the box, keeping allocator details behind the capability. Leave transforming wrappers on their existing stream interfaces. When building `CopyBidirectional`, choose a [Transfer](../../../clash-lib/src/app/dispatcher/relay/copy.rs) implementation independently for each direction.

```text
Upload     smoltcp RX --[copy stays]--> recv_buffer --[owned chunk]--> relay --[borrow]--> outbound
Download   smoltcp TX <--[copy stays]-- send_buffer <--[owned chunk]-- relay <--[direct read]-- outbound
```

| Direction | Proposed `Transfer` handoff | Copy that remains |
| --- | --- | --- |
| Upload | `poll_fill` takes a sealed RX chunk from `recv_buffer`. `poll_drain` lends the unwritten slice to the outbound's `poll_write`. This removes the copy into `CopyBuffer`. | smoltcp RX lends a slice that must still be copied into `recv_buffer`. |
| Download | Give the `Transfer` a source of writable chunks. Use `tokio_util::io::poll_read_buf` to fill a bounded lease directly from the outbound. Seal it and submit the accepted prefix to `send_buffer`, avoiding the copy from the relay. | smoltcp TX still copies data into its own storage for transmission and retransmission. |

Only the queue-to-relay handoff is zero-copy. On eligible flows that need no compaction, the target is to reduce userspace payload copies between smoltcp and the relay from two to one per direction. Keep [Linux splice](../../../clash-lib/src/app/dispatcher/relay/mod.rs) for connections joining two raw TCP sockets. Because TUN exposes a userspace stream to the relay, Linux `splice` does not directly apply. Encryption, protocol framing, and kernel I/O keep their own copy and CPU costs.

### Distinguish backpressure from EOF

Negotiate the chunk capability before the first read, falling back to `CopyBuffer` for any unsupported direction. Benchmark against current `CopyBuffer`, which already releases pooled sizes during idle reads.

[poll_read_buf](https://github.com/tokio-rs/tokio/blob/5ec9e6b8d5a7111fe9cd35a637bd8b4e4eb1e483/tokio-util/src/util/poll_buf.rs#L47-L65) can return `Ok(0)` without polling the reader when the destination has no room. [The relay](../../../clash-lib/src/app/dispatcher/relay/copy.rs#L317-L335) treats this as EOF and starts flushing. Preserve the existing error for a zero relay size. Require **positive writable capacity** after applying the read limit. If unavailable, obtain a fresh block or register a wakeup and recheck before returning `Pending`. Propagate terminal allocation failures as errors. Only a successful read into a nonempty destination that yields no bytes may signal download EOF.

- Bound each read fill by `experimental.tcp-buffer-size` and available chunk space. Release an empty lease on `Pending`, EOF, or error, and never hold a borrowed `ReadBuf` across polls. Allow at most one in-flight chunk per direction, tracked separately from the application queue.
- Advance only by the accepted byte count on short writes. On `Pending`, keep the full unwritten suffix, including bytes beyond the current poll budget. On cancellation, drop the outstanding owner exactly once.
- Reuse the existing flush, yield, timeout, and shutdown state machine. Reuse existing traffic counters and error attribution by counting download bytes on successful outbound reads and upload bytes on accepted outbound writes. Count fallback copies that still happen on the owned-chunk path.

### Match chunk size to the outbound

The [relay defaults](../../../clash-lib/src/app/dispatcher/relay/mod.rs#L15-L21) are 64 KiB on desktop and 16 KiB on iOS. After the handshake, splitting 65,535 bytes into 16 KiB writes can turn one [SS2022 record](https://github.com/shadowsocks/shadowsocks-rust/blob/ab388c7466d21f979430e33cc9ef10e22fb05955/crates/shadowsocks/src/relay/tcprelay/aead_2022.rs#L646-L740) into four. Sweep the block sizes from stage 1B with Direct, SS2022, TLS and TUIC. Hold the relay setting constant. Compare write calls, encrypted records where applicable, CPU, throughput and p99. Compare copying a stalled short suffix with retaining its whole slot. Keep `CopyBuffer` for paths where smaller writes erase the gain.

## 3A. Try a bounded free list first

Only test pooling if allocation churn remains significant. Keep a free list of owned heap blocks per size and [NetStack generation](../../../oxi-tun/src/forward.rs). Cap idle bytes across size classes. Take a matching block without waiting or allocate on the heap. On final release scrub as required, then discard excess blocks and returns to retired generations. Measure hits, misses, allocation count, bytes allocated, scrub time and post-drain RSS against plain heap chunks. Keep the relay mode fixed.

## 3B. Test fixed-slot arenas only if the free list falls short

### Pool sizing, budget, and ownership lifecycle

[sing-tun's Go stack](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_ring.go#L12-L36) uses 32 KiB slabs, and its [optional arena](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_memory_arena.go#L15-L32) groups 32 slabs per region. For ClashRS, start by testing **64 × 16 KiB slots per 1 MiB arena** shared by a stack generation. Repeat the stage 1B size sweep at a fixed total arena budget. Report actual reserved and live bytes for both pools.

1. Allocate the first arena on demand. Prefer filling an existing arena so emptier arenas can drain. Enforce a per-generation cap on total reserved arena bytes, **including idle slots**. Reserve budget before allocating a new arena and undo failed reservations.
2. Try to claim a slot without waiting. When the pool is exhausted, append a heap block to the same queue under the same logical byte, storage and entry limits. Count fallback allocations and bytes. The per-generation cap covers arena reservations only and does not cap heap fallback. Never block the stack poller on another flow. Apart from the FIN tail described above, leave unqueued RX bytes in smoltcp, which handles TCP acknowledgments.
3. A writable lease owns one slot exclusively. Move the lease directly for an exclusive handoff. Freeze it into immutable shared storage only when sharing is needed. Clones, slices, and pending writes extend its lifetime, and any accounting token travels with the owner across all splits. Return the slot to the pool **exactly once on the last release**. Sparse fragmentation is a real retention risk because a single surviving byte can pin 16 KiB.
4. Retire empty arenas under pool synchronization, removing them from allocation before releasing their backing storage. On reload, close the old generation's pool to new claims while existing owners drain, and count overlapping generations. Reclaim storage only when ownership confirms the last lease has dropped, because a metrics snapshot alone cannot establish that.

Track region occupancy as well as live bytes. With the initial slot size, if each of 64 arenas retains a single slot, 1 MiB of live slots can pin 64 MiB of reserved storage at 1.56% utilization. Run this case alongside pool exhaustion and reloads. Report the sum of reserved arena bytes and outstanding heap fallback, without counting live arena slots twice. Also track process RSS and memory pressure separately.

### FixedArena candidate and safety constraints

[arena-alligator 0.8.1](https://github.com/tempusfrangit/arena-alligator/tree/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375) is a candidate pool. Limit the first evaluation to synchronous `FixedArena` with only `std` enabled, using `build_unfaulted()` followed by `into_inner()` to defer touching pages. Keep allocator types private. Leave Buddy allocation, raw access, custom waiters, automatic heap spill, and `InitPolicy::Zero` out of the first trial.

For nonempty arena blocks, [Buffer::freeze](https://github.com/tempusfrangit/arena-alligator/blob/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375/src/buffer.rs#L153-L176) calls [Bytes::from_owner](https://github.com/tokio-rs/bytes/blob/67edc2b999d669eb4f471aff576e213dbcb58871/src/bytes.rs#L254-L282), which allocates a `Box` for the owner in `bytes 1.12.2`. At 10 Gbit/s of payload in full 16 KiB blocks, calling `Bytes::from_owner` once per block implies about 76,294 owner allocations per second. Compare this estimate with the exclusive path in the experiment. Track owner allocations separately from payload allocations, plus reference-count operations, contention and copied bytes. A fall in payload allocations alone does not justify adoption.

Adoption requires completing specific safety checks first. Audit slot initialization, callback unwinding, and last-owner release paths. Expose only the initialized prefix. Preserve the relay's zeroed scratch-buffer guarantee wherever readers can observe reused storage. Require a reviewed scrubbing path before reusing slots that held sensitive data, including cold and partially written slots. Keep the heap path for any case that cannot satisfy these rules. Evaluate OS page reclamation separately only if idle RSS after drain justifies it.

## 4. Defer segmented smoltcp storage

Reopen only if measurements identify the remaining `2B` as a material bottleneck and upstream is open to a replaceable storage interface. Review it separately. This plan does not commit ClashRS to maintaining a fork.

[smoltcp 0.14](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/socket/tcp.rs#L102) stores TCP streams in a [contiguous ring](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/storage/ring_buffer.rs#L27-L57). Shrinking the initial RX vector can change TCP window scaling negotiated during SYN handling. Keep contiguous smoltcp buffers untouched here until a separate, upstream-compatible proposal preserves both logical capacities from SYN onward.

A later prototype could hand contiguous, in-order RX chunks straight to the application queue and keep immutable TX chunks for retransmission. That design must buffer out-of-order ranges before acknowledging them, including bytes past a hole when the readable length is zero, and free TX prefixes on cumulative ACK as in [sing-tun](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_tcp_input.go#L525-L535). It must also cover partial ACKs, retransmits, SACK, sequence wraparound, zero-window probes, and FIN across chunk boundaries, while retaining a contiguous fallback for packet construction and verifying segment counts and MTU behavior.

## Verification plan

### Acceptance criteria

Change one variable at a time. Compare queue layouts with the existing relay, enable ownership transfer on the same heap chunks, then compare allocators with the same queue and relay. Repeat with and without handoff to isolate interactions. Keep only the changes that independently meet the targets.

| Decision | Required evidence |
| --- | --- |
| 0 · Baseline | Repeated runs establish measurement variability and regression limits per platform. |
| 1A · Lazy rings | Empty queues hold no payload. Verify recovery after drain and allocation cost on repeated wakeups. |
| 1B · Chunks | Demonstrate a gain over lazy rings on partially occupied flows. Match a `VecDeque` oracle across wraparound, fragmentation and full queues. Respect both byte limits and preserve progress on unrelated flows. |
| 2 · Handoff | Show bytes saved per direction net of compaction and fallback. Match ordinary relay data, counters, errors, short writes, cancellation, half-close and timeouts. An exhausted lease must never signal EOF. |
| 3A · Free list | Beat heap allocation under churn within the idle byte budget and agreed RSS limits. |
| 3B · Arena | Beat the free list after owner, scrubbing and fragmentation costs. Reject unbounded retention or starvation. |
| 4 · Separate review | Preserve SYN negotiation, ordered delivery, retransmission and close behavior under loss, reordering and duplication. |

### Test coverage and measurement protocol

Start from the existing [Mock TUN tests](../../../clash-netstack/tests/integration_test.rs), including the 200 ms and 11 s delayed-reader cases, alongside the relay unit tests below.

```sh
cargo test --locked -p watfaq-netstack --lib --test integration_test
cargo test --locked -p watfaq-netstack --no-default-features --lib --test integration_test
cargo test --locked -p clash-lib --all-features --lib app::dispatcher::relay
```

Test `B` at 16, 32, 64, 128 and 256 KiB plus 24,223 bytes, respecting platform caps for configuration tests. Compare SYN-ACK windows and scaling at equal `B`. Use tiny slices of shared storage to reach the entry limit, then offer a full block. Check ordering and both limits after a short write or repack. Exercise FIN with a full queue. Simulate a lease with no writable space followed by available space, data and real EOF. Allow the normal flush on `Pending`, but verify that backpressure never triggers EOF, premature shutdown or a busy loop. Test cross-thread final release and retirement with live slices. Use Miri for unsafe storage and Loom for claim, release and wake races.

Run on Linux, macOS and physical iOS devices. Record toolchain, allocator, concurrency, workload, warm-up and sample duration. Compare median and spread over repeated runs. The capacity tables and allocation rate are calculations. All runtime checks and benchmarks above are proposed work.
