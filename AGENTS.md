# ClashRS Agent Guide

## Verification

On Linux ARM64 with GNU ld 2.42, use CI’s bundled LLD for all `plus` commands because GNU ld cannot read Cronet’s `SHT_CREL` relocations.

```bash
export RUSTFLAGS="-Z unstable-options -C linker-features=+lld --cfg tokio_unstable"
```

On 32-bit Windows MSVC and soft-float ARMv7 Linux (`gnueabi`), use `-F standard,onion,plugin` instead of `-F plus` for builds, Clippy and tests. Skip Naive on these targets because no compatible Cronet archive is available.

```bash
cargo +nightly fmt --all -- --check
cargo clippy --workspace --all-targets -F plus
cargo test --workspace -F plus
```

For Naive changes, match Linux CI with Docker running and available to the current user. Without `CLASH_DOCKER_TEST=true`, Cargo skips `naive_e2e`.

```bash
export CLASH_DOCKER_TEST=true
cargo clippy --workspace --all-targets -F plus,naive-static,naive-download
cargo test --workspace -F plus,naive-static,naive-download
```

## Benchmarks

CPU-bound micro-benchmarks live in `clash-lib/benches/` (divan). CI runs them with [CodSpeed](https://codspeed.io) on every PR and on `master`.
```bash
cargo install cargo-codspeed --locked
cargo codspeed build -p clash-lib --bench clash_lib --no-default-features --features bench --locked
cargo codspeed run -p clash-lib --bench clash_lib
```
End-to-end throughput tests are described in [bench/README.md](bench/README.md).

## Code Changes

- Search for an existing function or type and extend it instead of adding a duplicate; remove replaced old paths in the same PR, and do not add unused code, options, or parameters.
- Prefer the smallest change that solves the problem. Add a type only when existing types, functions or plain values cannot express it clearly, and never one that only forwards to another.
- Give a type one `new`; use an options struct instead of many parameters or repeated `Option`/`bool` flags.
- Never add `.unwrap()` or `.expect()`, including in tests — return a `Result` and use `?`.
- Keep changes scoped to the request, and keep comments brief (explain why, not what).
- Before opening a PR, review the diff and remove duplication, unneeded types and code the change does not need.

## Git Workflow

- Never commit or push directly to `master`. Follow [CONTRIBUTING.md](CONTRIBUTING.md#using-ai-tools) for AI disclosure and leave the human review checkbox unchecked.
