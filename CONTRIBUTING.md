- Try to use this project and report issues
- Request any features that you'd like to see
- Contributing to coding is more than welcome

## Pull Requests

- Keep each PR to one change. Open an issue first for a large change or a new feature.
- For a bug fix, say how to reproduce the bug and how you checked the fix.

### Using AI tools

You may use AI tools to assist with code, tests, build scripts, or documentation. Every contribution must have a responsible person in the loop and transparently disclose non-trivial AI assistance:

- Read every changed line before you open the PR, and be able to explain it. Only a human contributor may check the "I have read every changed line" box in the PR checklist — AI agents/LLMs must never check it on your behalf.
- Check that the problem is real and that the change fixes it. Do not rely only on what the tool says.
- Answer review questions yourself instead of pasting raw AI replies, and keep PR descriptions concise and verified by you rather than dumping unreviewed AI-generated prose.
- **PR description disclosure**: Start the PR body with an `AI-disclosure:` line naming the harness/tool and the **specific** primary model name and version used:

  ```markdown
  AI-disclosure: <harness>/<model-version>
  ```

  For example: `AI-disclosure: Codex/gpt-6.3-astra` or `AI-disclosure: claude-code/claude-opus-5-5`. Comma-separate entries if multiple tools contributed; omit the line when no disclosure is required (see Exemptions below).
- **Commit message trailer**: Add an `Assisted-by:` Git commit trailer at the end of each AI-assisted commit message (after `Signed-off-by:`, if present):

  ```text
  Assisted-by: <harness>:<model-version> [tool1] [tool2]
  ```

  For example: `Assisted-by: Codex:gpt-6.3-astra` or `Assisted-by: claude-code:claude-opus-5-5`. Multiple `Assisted-by:` trailers are allowed when different tools contributed. `Co-authored-by:` does not satisfy this requirement.
- **Be specific about the model**: Always include the exact model variant and version as a hyphenated/no-space identifier (without provider prefixes like `anthropic/` or `openai/`), e.g., `gpt-6.3-astra`, `claude-opus-5-5`, or `gemini-4-neon`. Bare family names such as `Gemini`, `Claude`, `GPT`, `DeepSeek`, `LLM`, or `AI` are too vague and do not satisfy this policy.

**Exemptions**: Minor typo fixes, pure formatting changes, standard deterministic tooling (such as formatters or dependency bots), and contributions made without AI assistance do not require disclosure.

We may close PRs that nobody has read, tested, or properly disclosed. The coding rules for both people and AI tools are in [AGENTS.md](AGENTS.md#code-changes).

## Useful Commands

### Run all tests
```
CLASH_DOCKER_TEST=1 cargo test --workspace -F "plus"
```

For 32-bit Windows MSVC and soft-float ARMv7 Linux (`gnueabi`), build and test without Naive because Cronet has no compatible static archive.

```bash
cargo build --workspace -F standard,onion,plugin
cargo test --workspace -F standard,onion,plugin
```
