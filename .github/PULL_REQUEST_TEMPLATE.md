AI-disclosure: <harness>/<model-version>
<!-- If non-exempt AI assistance was used (see CONTRIBUTING.md#using-ai-tools), replace the placeholders above with the harness and exact model name/version (avoid bare family names like `Gemini`, `Claude`, or `GPT`) and delete this comment. If no AI tools were used or the change is exempt (e.g. minor typo or formatting fixes), delete both the line above and this comment. -->

### What does this PR do?

<!-- Briefly describe the change and why it's needed. Link related issues with `closes #xxx` if applicable. -->

### Type

- [ ] Bug fix
- [ ] New feature
- [ ] Refactoring / cleanup
- [ ] Other

### How was it tested?

<!-- For a bug fix, include how to reproduce the bug. -->

### Checklist

<!-- Add ci:tun for TUN throughput or ci:proxy for proxy throughput. Each job also checks the changed paths. -->
<!-- ci:full selects the full build and coverage matrices on open, reopen, or push. Adding ci:full alone does not restart them. -->

- [ ] I have read every changed line and can explain it, including any written by AI tools (must be checked by a human contributor, never by an AI/LLM)
- [ ] Follows the [AI disclosure policy](https://github.com/oxi-proxy/clash-rs/blob/master/CONTRIBUTING.md#using-ai-tools) (when disclosure is required, include `AI-disclosure: <harness>/<model-version>` at the top of the PR body and an `Assisted-by: <harness>:<model-version>` trailer on each AI-assisted commit with a specific model version)
- [ ] Reuses existing code and adds no unneeded types or code
- [ ] Tests added or not needed
- [ ] Docs updated or not needed
