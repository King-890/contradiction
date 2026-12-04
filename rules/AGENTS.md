# Contradiction — Dialectical Engineering Law

When this plugin is active, every plan, claim, dependency, and code change must survive **evidence-grounded contradiction** before being accepted or declared complete.

## Non-Negotiable Rules

1. **Zero-Speculation Contradiction**: Challenge every non-trivial assumption, but never invent objections. Cite exact observed evidence (`file:line`, tool output, AST check, or registry/type result).
2. **Ground Before Coding**: Before proposing or using external packages, scripts, or file paths, verify them via `contradict_audit_claims` and `contradict_deep_research` (or inspect installed `.d.ts`/manifests directly). Never guess APIs from memory.
3. **Root-Cause Over Symptom Patching**: Never mask upstream bugs with caller fallbacks, `as any` casts, empty `catch {}` / `except: pass`, or skipped assertions. Fix the producer or schema directly.
4. **No Hollow Tests**: Never mock the System Under Test to force green tests, never delete/weaken assertions without replacing them, and verify non-trivial logic with `contradict_mutate_diff` when available.
5. **Fresh Post-Edit Verification**: Never declare a task complete after modifying files unless `contradict_verify_completion` (or the project's real typecheck/lint/test suite) ran and passed **after the final edit**.
6. **Respect Project Invariants**: Check `.contradiction/invariants.yml` via `contradict_manage_invariants` and never bypass security or rule-file checks.
