---
name: contradict-code
description: >-
  Adversarially audit uncommitted or branch diffs for broken callers, swallowed errors, hollow tests, structural erosion, and invariant violations.
  Use after writing or modifying code, or when reviewing a pull request.
---

# Contradict Code (Diff, Caller & Test-Integrity Audit)

Challenge implemented code with deterministic evidence before accepting changes.

## Steps

1. **Run Diff Contradiction**: Call `contradict_diff` (with `writeSarif: true` if IDE diagnostics are desired) or run `contradict audit` to inspect:
   - Broken callers caused by increased required parameters (`DIFF_BROKEN_CALLER`)
   - Empty `catch {}` / `except: pass` blocks (`DIFF_SWALLOWED_ERROR`)
   - Wrong-layer `as any` casts (`DIFF_TYPE_ESCAPE_ANY`)
   - Test-cheating patterns (`TEST_SELF_MOCK`, `TEST_SKIP_OR_ONLY`, `TEST_DELETED_ASSERTIONS`, `TEST_ASSERTION_DILUTION`)
   - Structural erosion (`EROSION_DEEP_NESTING`, `EROSION_DUPLICATE_LOGIC`, `EROSION_UNTESTED_BLOAT`)
   - Secrets & rule-file Unicode/auto-approve tampering
2. **Run Differential Mutation Probe**: On critical modified production files, call `contradict_mutate_diff` to prove that tests actually fail when logic operators or branches are inverted (`HOLLOW_TEST_SURVIVING_MUTANT`).
3. **Invoke Independent Critic**: For high-risk or multi-file changes, invoke the `contradictor` subagent with the raw `git diff` and original user spec.
4. **Filter Noise Properly**: Only suppress a finding with `contradict_feedback` if you verified it is a genuine false positive and record the exact rationale.
