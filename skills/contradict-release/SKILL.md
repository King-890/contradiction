---
name: contradict-release
description: >-
  Execute the full pre-commit, pre-PR, or final completion contradiction gate before declaring work done.
  Use before committing, pushing, opening a PR, or concluding any multi-step engineering task.
---

# Contradict Release (Completion & Release Evidence Gate)

Prevent premature completion claims, regressions after passing tests, and shipping unverified diffs.

## Steps

1. **Run Full Verification Gate**: Call `contradict_verify_completion` (passing the original user request/spec in `specText` when available) or run `contradict verify`.
2. **Confirm Fresh Pass After Final Edit**: Verify that typecheck, lint, unit/integration tests, and build all executed and exited `0` *after* the last file edit.
3. **Zero Unresolved Blockers**: Confirm `BLOCKER` and `HIGH` findings from `contradict_diff` and `scanWorkspaceRuleSecurity` are `0`.
4. **Report Exact Observed Evidence**: State the exact commands run, exact counts/outputs observed, and any checks that were skipped or unavailable in the environment.
