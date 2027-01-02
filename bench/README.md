## Proxy E2E Throughput Tests

CI builds the candidate ClashRS binary and the baseline (`master` by default)
binary once with `-C target-cpu=x86-64-v3` (portable across all GitHub-hosted
`ubuntu-latest` x86_64 CPUs) and runs full proxy suites across 4 parallel
shards, comparing candidate, baseline, and the checksum-pinned Mihomo binary on
the same shard runner for each protocol. All cores start once on
non-overlapping loopback port offsets derived from
[proxy-throughput.yaml](proxy-throughput.yaml) and share the same running
server containers. Each protocol/transport has a named TCP tunnel listener on
loopback whose `proxy` field selects that outbound directly and whose `target`
is the iperf3 server on the Docker bridge gateway.

To reduce cloud-runner jitter and drift:
- **Warmup omit & cooldown**: each sample runs `iperf3` with `-O 1 -t 2` by
  default (discarding the first 1 s of TCP/TLS handshake and slow-start) with a
  100 ms cooldown between samples.
- **Interleaved & rotated rounds**: within each case and direction, all cores
  are measured in alternating rounds with a rotating order (`A-B-C`, `B-C-A`,
  `C-A-B`), cancelling slow host drift.
- **CPU pinning**: on Linux hosts with 4+ CPUs and `taskset`, `iperf3`, the
  proxy core, and Docker server containers are pinned to disjoint CPU sets
  (pass `--no-cpu-pin` to disable).
- **Adaptive extra runs & robust dispersion**: base `runs = 3`; for non-netem
  cases, if either ClashRS core's sample relative standard deviation exceeds
  5%, all cores synchronously run up to `--max-extra-runs` (default 1) extra
  round in that direction, preserving separate upload/download run counts
  (`U/D` when they differ). Reports show median ± scaled MAD
  (`1.4826 × median(|x - median|)`) for `n ≥ 3` (falling back to sample
  standard deviation for `n = 2`), plus propagated uncertainty on every ratio
  column (`ratio× ±σ`).

Each sample gets a fresh, single-shot iperf3 server. A failed sample gets one
retry, which is recorded in the core log. The driver verifies the proxy's
egress IP in the iperf3 server JSON and pairs cores by case, workload, run
count and network conditions. Netem cases use dedicated server containers with
50 ms egress delay and 1% packet loss. TUIC BBR with netem remains excluded
because of the known zero-pacing-rate panic.

The SSH server sends a keepalive every two seconds while idle. This keeps
iperf3's separate control connection open throughout a five-second data sample.

### Manual `workflow_dispatch` runs

`Proxy Throughput Tests` accepts optional `workflow_dispatch` inputs:
- `pr`: PR number (e.g. `2023`); automatically converted into the PR's
  `base..merge` commit range (falling back to `merge_base..head` if the merge
  ref is unavailable or stale). Overrides `commit_range`.
- `commit_range`: `base..head` or `base...head` range (e.g. `master..feat/foo`
  or `2ab44df..e873056`), a single ref (compared against `master`), or
  `none..head` to skip baseline and compare only against Mihomo. Leaving both
  `pr` and `commit_range` empty benchmarks the dispatched branch against Mihomo.
- `cases`: optional comma-separated case filter (e.g. `anytls-tls,vless-grpc`).
- `duration`, `omit`, `runs`: override sampling parameters (`2`, `1`, `3` for
  proxy; `4`, `1`, `3` for TUN).
- `post_comment`: when `true` and `pr` is set, posts or updates the results
  comment on that PR.

### Run locally

Run from the repository root on Linux with the repository Rust toolchain, a
local Docker bridge, `iperf3` and `ssh-keygen`.

```sh
RUSTFLAGS="--cfg tokio_unstable -C target-cpu=native" \
  cargo build --release --locked -p clash-rs --bin clash-rs --no-default-features --features standard
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  proxy run \
  --clash-rs ./target/release/clash-rs \
  --clash-rs-master /path/to/master/clash-rs \
  --mihomo /path/to/mihomo
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  proxy format throughput-results.json \
  --collect-env \
  --clash-revision "$(git rev-parse --short HEAD)" \
  --clash-master-revision "$(git -C /path/to/master rev-parse --short HEAD)" \
  --compare-mihomo "$(/path/to/mihomo -v | head -n 1)"
```

Omit `--clash-rs-master` and `--clash-master-revision` for a two-core PR vs
Mihomo report.

For a short smoke test, add `--case tuic-bbr --duration 1 --runs 1`. Repeat
`--case` to select more variants. Without a filter, every enabled outbound
and listener goes into one config. The driver writes one JSON line per
completed core/case and per-core logs alongside the results. A failed case
makes the run fail while keeping completed measurements available.

Edit the named listeners, ports, proxy settings and bindings in
`bench/proxy-throughput.yaml`. The driver fills `$docker.NAME` with the
container IP, `$iperf3_target` with the server endpoint, and `$uuid`,
`$password` and `$ssh_private_key` with per-run credentials. A filtered run
keeps the ports and names from the template. Docker server settings live in
`bench/throughput-servers.yaml`. The Rust driver applies netem to the dedicated server containers. Fixed-payload reports from the previous
harness can still be formatted.

---

## To get a flamegraph

```
cargo flamegraph --root -- -d ./clash/tests/data/config/ -f rules.yaml
```

_adjust args on your own_


## An example

### Environment

* client - Debian 12.5 running inside Hyper-V on i9-9900KF and 64GB mem
* server - DS1821+
* connection - 10 Gig cabled

### Direct connect

```
~ » iperf3 -c dsm
Connecting to host dsm, port 5201
[  5] local 10.0.0.14 port 40148 connected to 10.0.0.11 port 5201
[ ID] Interval           Transfer     Bitrate         Retr  Cwnd
[  5]   0.00-1.00   sec  1.03 GBytes  8.87 Gbits/sec    0   3.09 MBytes
[  5]   1.00-2.00   sec  1.05 GBytes  9.06 Gbits/sec    0   3.09 MBytes
[  5]   2.00-3.00   sec  1.09 GBytes  9.37 Gbits/sec    0   3.09 MBytes
[  5]   3.00-4.00   sec  1.04 GBytes  8.90 Gbits/sec    0   3.09 MBytes
[  5]   4.00-5.00   sec  1.06 GBytes  9.07 Gbits/sec    0   3.09 MBytes
[  5]   5.00-6.00   sec  1.04 GBytes  8.93 Gbits/sec    0   3.09 MBytes
[  5]   6.00-7.00   sec  1.05 GBytes  9.00 Gbits/sec    0   3.09 MBytes
[  5]   7.00-8.00   sec  1.08 GBytes  9.24 Gbits/sec    0   3.09 MBytes
[  5]   8.00-9.00   sec  1.07 GBytes  9.15 Gbits/sec    0   3.09 MBytes
[  5]   9.00-10.00  sec  1.05 GBytes  9.02 Gbits/sec    0   3.09 MBytes
- - - - - - - - - - - - - - - - - - - - - - - - -
[ ID] Interval           Transfer     Bitrate         Retr
[  5]   0.00-10.00  sec  10.5 GBytes  9.06 Gbits/sec    0             sender
[  5]   0.00-10.00  sec  10.5 GBytes  9.05 Gbits/sec                  receiver

iperf Done.
--------------
```

### Connect via tun


```
~ » iperf3 -c dsm
Connecting to host dsm, port 5201
[  5] local 10.0.0.14 port 41436 connected to 10.0.0.11 port 5201
[ ID] Interval           Transfer     Bitrate         Retr  Cwnd
[  5]   0.00-1.00   sec   234 MBytes  1.96 Gbits/sec    1   47.1 KBytes
[  5]   1.00-2.00   sec   235 MBytes  1.97 Gbits/sec    0   47.1 KBytes
[  5]   2.00-3.00   sec   243 MBytes  2.04 Gbits/sec    0   47.1 KBytes
[  5]   3.00-4.00   sec   239 MBytes  2.00 Gbits/sec    0   47.1 KBytes
[  5]   4.00-5.00   sec   240 MBytes  2.02 Gbits/sec    0   47.1 KBytes
[  5]   5.00-6.00   sec   238 MBytes  1.99 Gbits/sec    0   47.1 KBytes
[  5]   6.00-7.00   sec   235 MBytes  1.97 Gbits/sec    0   47.1 KBytes
[  5]   7.00-8.00   sec   233 MBytes  1.95 Gbits/sec    0   47.1 KBytes
[  5]   8.00-9.00   sec   236 MBytes  1.98 Gbits/sec    0   47.1 KBytes
[  5]   9.00-10.00  sec   241 MBytes  2.03 Gbits/sec    0   47.1 KBytes
- - - - - - - - - - - - - - - - - - - - - - - - -
[ ID] Interval           Transfer     Bitrate         Retr
[  5]   0.00-10.00  sec  2.32 GBytes  1.99 Gbits/sec    1             sender
[  5]   0.00-10.00  sec  2.32 GBytes  1.99 Gbits/sec                  receiver

iperf Done.
```

There should be room for the performance improve.

---

## Automated CI Benchmarking

### Overview

For PRs targeting `master`, add `ci:tun` for the
[TUN benchmark](../.github/workflows/tun-throughput.yml), `ci:proxy` for
[proxy throughput](../.github/workflows/proxy-throughput.yml), or both.
Each job runs only if the changed files match its workflow's path filters.
Both workflows also support manual `workflow_dispatch` runs with optional `pr`
and `commit_range` inputs without a label.

### How It Works

1. Adding a throughput label starts only the corresponding job. Opening,
   reopening or pushing commits to a labeled PR runs each matching job.

2. **Shared workflow & same-runner baseline comparison**: Both
   `tun-throughput.yml` and `proxy-throughput.yml` delegate to the reusable
   workflow `.github/workflows/_throughput-bench.yml`, which resolves the exact
   `base..candidate` pair via `.github/actions/resolve-bench-target` (for PRs,
   the merge commit and its first parent; for `workflow_dispatch`, the
   requested `pr` or `commit_range`), builds both revisions once with
   `-p clash-rs --bin clash-rs --no-default-features --features standard` and
   `-C target-cpu=x86-64-v3`, fans out full proxy suites across 4 parallel
   shards (keeping candidate, baseline, and Mihomo on the same shard runner per
   protocol), and merges results in an isolated `report` job before posting PR
   comments.

3. **Execution & variance reduction**:
   - Creates a veth pair (`veth0 <-> veth1 @ namespace`) with TEST-NET-1 IPs
   - Builds the candidate and baseline revisions with the Cargo release profile (`standard` feature set, `-C target-cpu=x86-64-v3`)
   - Pins `iperf3` client, `clash-rs`, and `iperf3` server to disjoint CPU sets on 4+ CPU hosts (pass `--no-cpu-pin` to disable)
   - Uses `-O 1 -t 4` warmup discard, 250 ms cooldown, interleaved/rotated rounds (`A-B`, `B-A`, `A-B`, ...) across candidate and baseline inside the same namespace, and adaptive extra runs (up to `--max-extra-runs`, default 2) when relative standard deviation exceeds 5%
   - Reports median ± scaled MAD (or sample stdev for `n = 2`) with propagated percentage uncertainty (`±σ`), and posts results as a PR comment from an isolated `comment` job

4. **Results**: The workflow posts a comment showing:
   - Current PR throughput performance
   - Same-runner comparison against the base revision
   - Performance difference percentage
   - Warning if regression exceeds 5%
   - Clash-rs logs available as downloadable artifact

The TUN benchmark builds the release binary with `target-cpu=x86-64-v3` on both
revisions so comparisons always share identical hardware and build settings.

### Test Methodology

The benchmark uses **veth pairs with network namespaces** to ensure traffic actually goes through the TUN device:

- **Setup**: Creates veth pair using TEST-NET-1 range (192.0.2.1 <-> 192.0.2.2@namespace)
  - Uses RFC 5737 reserved range to avoid conflicts with real networks
  - veth1 placed in separate network namespace to prevent kernel local routing
- **Baseline**: Direct connection to 192.0.2.2 via veth (no TUN routing)
  - Expected: ~5-20 Gbps (virtual network interface speed)
- **TUN Test**:
  - Removes direct route to 192.0.2.2
  - Configures TUN to route 192.0.2.0/24
  - Traffic to 192.0.2.2 **must** go through TUN
  - Expected: ~1-3 Gbps (TUN adds overhead)
- **Comparison**: Shows TUN overhead as percentage difference

### Running Benchmarks Locally

Build `oxi-bench` as the calling user before `tun run` invokes `sudo unshare`
to run the TUN measurements in private PID and network namespaces.

```bash
# Use the same release build and `standard` feature set as CI
# (identical to default features minus the embedded web dashboard).
RUSTFLAGS="--cfg tokio_unstable -C target-cpu=native" \
  cargo build --release --locked -p clash-rs --bin clash-rs --no-default-features --features standard

# Run the benchmark (includes direct veth baseline test, 3 runs with 1s warmup omit)
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  tun run \
  --binary ./target/release/clash-rs \
  --config bench/tun-benchmark.yaml \
  --duration 4 \
  --omit 1 \
  --runs 3 \
  --build-profile "release (standard, target-cpu=native)" \
  --output results.json

# Run an interleaved candidate vs baseline comparison into one JSON file
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  tun run \
  --binary ./target/release/clash-rs \
  --baseline-binary /path/to/master/clash-rs \
  --config bench/tun-benchmark.yaml \
  --duration 4 \
  --omit 1 \
  --runs 3 \
  --build-profile "release (standard, target-cpu=native)" \
  --output throughput-results.json

# Render the interleaved single-file result (or pass --baseline other.json to compare two separate runs)
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  tun compare \
  --current throughput-results.json \
  --baseline-label master \
  --output comment.md

# Run TUN-only benchmark (skip the direct connection measurement)
cargo run --release --manifest-path crates/oxi-bench/Cargo.toml --locked -- \
  tun run \
  --binary ./target/release/clash-rs \
  --config bench/tun-benchmark.yaml \
  --duration 4 \
  --omit 1 \
  --runs 3 \
  --build-profile "release (standard, target-cpu=native)" \
  --output throughput-results.json \
  --skip-baseline
```

All proxy and TUN harness modules include offline regression tests:

```bash
cargo test --manifest-path crates/oxi-bench/Cargo.toml --locked
cargo clippy --manifest-path crates/oxi-bench/Cargo.toml --all-targets -- -D warnings
```

### Configuration

- **Benchmark config**: `bench/tun-benchmark.yaml` - Minimal TUN config for CI
- **Sampling defaults**: `-O 1 -t 4`, `runs = 3` (adaptive up to +2 extra rounds when relative stdev > 5%), `cooldown = 250 ms`
- **Regression threshold**: 5% decrease triggers a warning
- **Server**: Uses localhost iperf3 server

### Requirements

- iperf3 (`apt-get install iperf3`)
- iproute2 (`apt-get install iproute2`)
- Rust toolchain (`rust-toolchain.toml`) and util-linux (`unshare`, `nsenter`, `taskset`)
- sudo/root access (required for creating network interfaces and TUN device)

### Files

- `crates/oxi-bench/` - Standalone benchmark runner and formatter crate (`oxi-bench`)
- `bench/proxy-throughput.yaml` - Proxy E2E listener/outbound template
- `bench/throughput-servers.yaml` - Docker server fixtures for proxy throughput
- `bench/tun-benchmark.yaml` - CI TUN benchmark configuration

## CodSpeed CPU Benchmarks

Deterministic CPU micro-benchmarks live in `clash-lib/benches/clash_lib/` (using `divan` via `codspeed-divan-compat`) and run on every PR, `master` push, and manual `workflow_dispatch` via `.github/workflows/codspeed.yml` in CodSpeed simulation mode, independently of the E2E proxy/TUN throughput workflows above.

Covered paths:

- `config`: YAML parsing (`parse_yaml`) and internal runtime conversion (`convert`) on a subscription-shaped config.
- `router`: `Router::match_route` across domain-suffix hits, DNS-resolved IP-CIDR matches, and direct IP matches.
- `vmess`: `VmessCodec` AEAD chunk round-trip (`Aes128Gcm` and `ChaCha20Poly1305` at 1 KiB and ~16 KiB).
- `geosite`: in-memory `GeoData` decode/validation, category matcher compilation, and suffix/exact/plain/regex hit and miss lookups.
- `proxy_quality`: `ProxyQualityStats` first-response lookup for the oldest entry and sample history snapshots at ring capacity.

Run locally:

```bash
cargo install cargo-codspeed --locked
cargo codspeed build -p clash-lib --bench clash_lib --no-default-features --features bench --locked
cargo codspeed run -p clash-lib --bench clash_lib
```
