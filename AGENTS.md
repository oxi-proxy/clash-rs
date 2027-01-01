# ClashRS Agent Guide

## Verification

```bash
cargo +nightly fmt --all -- --check
cargo clippy --workspace --all-targets -F plus
cargo test --workspace -F plus
```

For Naive changes, add `naive-static,naive-download` (i.e. `-F plus,naive-static,naive-download`) to `clippy`/`test` to match CI.

## Code Changes

- Search for an existing function or type and extend it instead of adding a duplicate; remove replaced old paths in the same PR, and do not add unused code, options, or parameters.
- Give a type one `new`; use an options struct instead of many parameters or repeated `Option`/`bool` flags.
- Never add `.unwrap()` or `.expect()`, including in tests — return a `Result` and use `?` (enforced on PR diffs by CI).
- Keep changes scoped to the request, and keep comments brief (explain why, not what).

## Git Workflow

- Never commit or push directly to `master`. Follow [CONTRIBUTING.md](CONTRIBUTING.md#using-ai-tools) for AI disclosure and leave the human review checkbox unchecked.
