---
name: contradict-plan
description: >-
  Stress-test and contradict an architecture, implementation plan, or feature specification before writing code.
  Use when designing a new feature, reviewing an implementation plan, or validating technical assumptions.
---

# Contradict Plan (Pre-Implementation Falsification)

Run this protocol before locking in any design or writing production code.

## Steps

1. **Profile the Workspace**: Call `contradict_profile_project` (or `contradict doctor`) to verify real stacks, test commands, and security posture of existing instruction files.
2. **Audit Requirements Ambiguity**: Pass the prompt, PRD, or plan into `contradict_audit_requirements` to catch missing specifications across auth/security, error/edge handling, performance/scale, persistence/schema, deployment/env, and validation/testing — resolve all blocking clarifying questions before coding.
3. **Audit Every Concrete Claim**: Pass the full plan or proposal text into `contradict_audit_claims` to verify every referenced file path, line number, npm script, exported symbol, and declared dependency.
4. **Ground External Packages**: For any new library or API mentioned in the plan, run `contradict_deep_research` (or invoke `deep-researcher`) to confirm registry existence, typosquat safety, known OSV CVEs, and local `.d.ts` exports.
5. **Steelman & Attack**: Formulate at least 3 concrete failure modes:
   - **Wrong-layer risk**: Are we patching a symptom in a caller instead of the root producer/schema?
   - **Concurrency / state / boundary edge cases**: Nulls, empty collections, Windows vs. POSIX paths, offline mode, retries/idempotency.
   - **Invariant & scope alignment**: Does every requirement in the original user request map to a verified change and test?
6. **Resolve or Revise**: Fix every `CONTRADICTED_BY_EVIDENCE` or `UNVERIFIED_CLAIM` finding in the plan before editing code.
