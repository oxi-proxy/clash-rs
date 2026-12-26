# Plan for on-demand TUN TCP buffers and zero-copy relay handoff

English | [简体中文](tun-tcp-buffers.zh_CN.md)

**Proposal for review.** Start with the two application queues in
`clash-netstack`. Allocate their payload on the first write and return it
when drained. Then evaluate a shared fixed-slot arena and an owned-chunk
relay independently. Keep the current TCP windows and stream API throughout.
This plan changes no code, dependencies, defaults or configuration.

## What one connection costs

On [the baseline](https://github.com/oxi-proxy/clash-rs/tree/b6f4f7bda0928788a97b9dc863111435fb2adfec),
[new_tcp_socket and TcpStreamHandle](../../../clash-netstack/src/tcp_listener.rs)
allocate four buffers when processing a new SYN. Each has capacity `B`,
256 KiB on most targets and 64 KiB on iOS. Each application
[ring](../../../clash-netstack/src/ring_buffer.rs) leaves one byte empty.
The two smoltcp buffers can each hold `B` bytes.

```text
Upload     TUN → smoltcp RX → recv_buffer → relay → outbound
Download   TUN ← smoltcp TX ← send_buffer ← relay ← outbound
```

| Payload capacity held by one flow (KiB) | Today | Lazy application queues | With segmented smoltcp |
| --- | ---: | ---: | ---: |
| Desktop, empty | 1024 | 512 | 0 |
| iOS, empty | 256 | 128 | 0 |
| Desktop, 1 KiB only in recv_buffer, 16 KiB slots | 1024 | 528 | 16 |

These are storage calculations. The last column assumes no unacknowledged
TX data or out-of-order RX data. Count metadata, idle arena capacity,
FIN tails, packets, relay buffers and outbound state separately. A zeroed
allocation may still have untouched pages. Returning a slot need not lower RSS.

[PR #2004](https://github.com/oxi-proxy/clash-rs/pull/2004) proposes choosing
`B` via `experimental.tun-tcp-buffer-size`. The first step works with today's
constant. If #2004 lands, take the clamped value (16 KiB through the platform
default) from each new stack's options. Keep `experimental.tcp-buffer-size`
as the independent relay setting and `tcp_tx_capacity` as a packet count.

## 1. Give each direction a bounded queue

Keep the slice operations in `ring_buffer.rs` and the
[TcpStream](../../../clash-netstack/src/tcp_stream.rs) interface. Start with
heap-backed chunks so that the cost of pooling can be measured separately.
Use a FIFO of immutable chunks with a read offset and one writable tail.
Append small writes to the tail. Seal it when full or when the reader reaches
it, even for a single byte. A request must never wait for a full chunk.

- Let `P` be the chunk size. Start at 16 KiB. Accept at most
  `min(input.len(), B - 1 - queued)` bytes per write. Cross chunk boundaries
  in one call. Use the byte limit even when `B` is not divisible by `P`.
- Bound queue entries as well as bytes. With packed chunks only the head
  and tail can be partial. Allow at most `ceil((B - 1) / P) + 1` entries.
  If accepting a short owned chunk would exceed that bound, pack its bytes
  into writable storage, compacting adjacent fragments as needed. Count
  those copies. Drop drained chunks immediately.
- Charge the full backing slot while any slice survives. For example, at
  `B = 24,223` bytes the queue accepts 24,222 bytes even if two 16 KiB slots
  are reserved. Report queued bytes and retained capacity separately.

Use a separate mutex per direction. If a new block is needed, release the
lock, obtain storage, then recheck capacity and close state before committing.
Return unused reservations. Keep callbacks, wakes and await points outside
the lock. Publish committed changes before waking peers.
Preserve [StackKick](../../../clash-netstack/src/kick.rs) and
[TcpCloseState](../../../clash-netstack/src/tcp_close_state.rs).

| Event | Required behavior |
| --- | --- |
| Empty read or full write | Register the waker, read close flags, then recheck the queue. Return `Pending` only if still blocked. A full queue must never turn a nonempty write into `Ok(0)`. |
| Stack transfers bytes | Advance `socket.recv` or `socket.send` only by the committed count. Break on zero progress. Kick the stack when the app frees RX room or adds TX data. |
| Peer FIN with a slow reader | Preserve `rx_tails` before TimeWait can discard unread data. Deliver older queued bytes, then the tail, then EOF. Account for the temporary tail separately. |
| Shutdown, drop or reset | Reject new writes after shutdown. Drain accepted TX bytes before local FIN while the socket permits it. Keep existing abort semantics on reset, wake both halves on teardown and release abandoned chunks. |

## 2. Compare a fixed-slot arena with the heap

[sing-tun's Go stack](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_ring.go#L12-L36)
uses 32 KiB slabs. Its [optional arena](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_memory_arena.go#L15-L32)
groups 32 slabs per region. For ClashRS, try **64 × 16 KiB per 1 MiB arena**
shared by a [NetStack generation](../../../oxi-tun/src/forward.rs). Compare
8, 16 and 32 KiB slots at equal total arena budgets.

1. Allocate the first arena on demand. Prefer filling an existing arena so
   others can drain. Cap total reserved arena bytes per generation, including
   idle slots. Reserve budget before growing and undo failed reservations.
2. Try a slot without waiting. On exhaustion, append a heap block to the
   same queue within its remaining byte limit. Count fallback allocations and bytes.
   The cap covers arena reservations only. Never block the stack poller on
   another flow or acknowledge data that could not be stored.
3. A writable lease owns one slot exclusively. Freezing transfers that lease
   to immutable storage. Clones, slices and pending writes keep it alive.
   Return the slot exactly once on the last release. Keep any accounting
   token with the owner across all splits. A one-byte suffix can pin 16 KiB.
4. Retire empty arenas under the pool's synchronization. Remove them from
   allocation before releasing their backing. On reload, close the old pool
   to new claims and let outstanding owners drain. Count overlapping generations.
   Confirm the last lease has been released before reclaiming storage.
   A metrics snapshot alone cannot establish that.

[arena-alligator 0.8.1](https://github.com/tempusfrangit/arena-alligator/tree/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375)
is one candidate. Evaluate synchronous `FixedArena` with only `std` enabled.
Use `build_unfaulted()` followed by `into_inner()` to defer touching pages.
Keep its types private. Leave Buddy, raw access, custom waiters, automatic
heap spill and `InitPolicy::Zero` out of the first trial.
[Buffer::freeze](https://github.com/tempusfrangit/arena-alligator/blob/f0f50dfa6f09a5ffc2a7e9da162fe7f970fcc375/src/buffer.rs#L153-L176)
uses `Bytes::from_owner`. Measure owner allocations as well as payload copies.

Before adoption, review initialization, callback unwinding and last-owner
release. Expose only the initialized prefix. Preserve the relay's zeroed
scratch-buffer guarantee wherever readers can observe reused storage. Require
a reviewed scrub path for sensitive reuse, including cold or partially written
slots. Keep the heap path for any case that cannot meet these conditions.
Consider OS page reclamation separately only if idle RSS warrants it.

## 3. Transfer ownership at the relay boundary

The [TUN inbound](../../../clash-lib/src/proxy/tun/stream.rs) boxes its stream
as [AnyStream](../../../clash-lib/src/proxy/mod.rs). Add an optional method
to `ProxyStream` that exposes an interface for taking and submitting owned
chunks through a trait object. Return `None` by default. Implement it for
`oxi_tun::TcpStream` and forward it through the box. Keep
allocator details behind the capability. Leave transforming wrappers on their
existing interfaces. Select a [Transfer](../../../clash-lib/src/app/dispatcher/relay/copy.rs)
for each direction when constructing `CopyBidirectional`.

| Direction | Proposed transfer | Copy that remains |
| --- | --- | --- |
| Upload | `poll_fill` takes a frozen RX chunk. `poll_drain` lends the unwritten range to the outbound's `poll_write`. This skips the read into `CopyBuffer`. | smoltcp RX lends a slice that must be copied into the application queue. |
| Download | Give the transfer a pool handle at construction. Use `tokio_util::io::poll_read_buf` to fill a bounded writable lease from the outbound. Freeze it and submit the accepted prefix to TX, skipping the copy from the relay into `send_buffer`. | smoltcp TX still takes a copy for transmission and retransmission. |

- Negotiate before reading. Use the existing `CopyBuffer` for unsupported
  directions. Keep [Linux splice](../../../clash-lib/src/app/dispatcher/relay/mod.rs)
  for two raw TCP sockets. TUN exposes a userspace stream. Encryption,
  framing and kernel I/O retain their own costs.
- Limit a fill by the relay setting and available chunk space. Release an
  empty lease on `Pending`, EOF or error. Never hold a borrowed `ReadBuf`
  across polls. Allow one in-flight chunk per direction and account for it
  separately from the queue. On short writes advance only by the accepted
  count. On `Pending` retain the entire suffix, including bytes beyond the
  current poll budget. On cancellation drop the outstanding owner exactly once.
- Keep the existing flush, yield, timeout and shutdown state machine. Count
  download on successful outbound reads and upload on accepted outbound
  writes. Preserve error attribution. Test compaction of a stalled small
  suffix against retaining a whole slot. Track exceptions to zero-copy.

The target is to reduce two userspace payload copies to one per direction
between smoltcp and the relay on eligible transfers. Compare against the
current `CopyBuffer`, which already releases pooled sizes on idle reads.
Check whether smaller fills increase the number of encrypted records.

## 4. Review segmented smoltcp storage separately

[smoltcp 0.14](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/socket/tcp.rs#L102)
uses a [contiguous ring](https://github.com/smoltcp-rs/smoltcp/blob/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3/src/storage/ring_buffer.rs#L27-L57).
Keep it until an upstream-compatible alternative can preserve both logical
capacities at SYN time. Shrinking the initial RX vector changes window scaling.

A later prototype could hand contiguous, in-order RX chunks to the application
and retain immutable TX chunks for retransmission. Store out-of-order ranges
before acknowledging them, including data beyond a hole when the readable
length is zero. Free TX prefixes on cumulative ACK, as in
[sing-tun](https://github.com/SagerNet/sing-tun/blob/302c4921e72caa06bf8088723a469b83a20b0723/stack_go_tcp_input.go#L525-L535).
Handle partial ACKs, retransmits, SACK, sequence wrap, zero-window probes and
FIN across boundaries. Keep a contiguous fallback for packet construction
and verify segment counts and MTU behavior.

## What would justify each change?

Compare the current rings, lazy heap queues, arena queues and owned transfers
at equal `B`, concurrency and unread payload. Run the transfer with both
backends to separate allocation savings from avoided copies. Include idle
connections, small bursts, sustained traffic in both directions, stalled
readers, pool exhaustion and repeated stack replacement.

| Decision | Evidence required before proceeding |
| --- | --- |
| Ship lazy queues | Empty queues retain zero payload blocks. Compare reads and writes against `VecDeque` across wraparound, short tails and full queues. Verify idle memory savings and recovery after drain. |
| Keep the arena | Reduce allocation churn versus lazy heap queues. Track live slots, reserved bytes, heap fallback, FIN tails, peak and post-drain RSS. Reject unbounded retention or starvation. |
| Enable owned transfers | Measure avoided payload bytes per direction, owner allocations, compaction and fallback. Check stream contents, counters, partial writes, cancellation, half-close and idle timeouts against the ordinary relay. |
| Change smoltcp | Match SYN window negotiation, ordered delivery, retransmission and close behavior under loss, reordering and duplicate packets. |

Start with the [Mock TUN tests](../../../clash-netstack/tests/integration_test.rs),
including the 200 ms and 11 s delayed readers, plus the relay tests below.
Extend them to cover 16, 32, 64, 128 and 256 KiB and 24,223 bytes. Check
cross-thread final release and pool retirement with live slices. Exercise
unsafe storage under Miri and model claim, release and wake races with Loom.

```sh
cargo test --locked -p watfaq-netstack --lib --test integration_test
cargo test --locked -p watfaq-netstack --no-default-features --lib --test integration_test
cargo test --locked -p clash-lib --all-features --lib app::dispatcher::relay
```

Report CPU, throughput and p99 latency alongside memory on Linux, macOS and
physical iOS devices. Agree on regression limits before comparing runs.
Stop at the last independently justified step if a change misses its target.
These are proposed checks. No benchmark results are claimed here.
