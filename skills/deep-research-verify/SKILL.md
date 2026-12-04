---
name: deep-research-verify
description: >-
  Verify external libraries, package names, versions, CVEs, and installed API signatures against primary sources.
  Use when introducing dependencies, debugging unfamiliar library APIs, or auditing research claims.
---

# Deep Research Verify (Primary-Source Grounding)

Eliminate hallucinated APIs, slopsquatting, and version-drift assumptions.

## Steps

1. **Inventory Claimed Dependencies & APIs**: List all packages, versions, CLI flags, and external symbols required by the task.
2. **Run Registry & CVE Verification**: Call `contradict_deep_research` with `{ workspaceRoot, packages }` to verify each package on npm/PyPI, detect Levenshtein typosquatting traps, check deprecation notices, and query OSV.dev for known vulnerabilities.
3. **Inspect Local Signatures**: Use the `localSignatures` output from `contradict_deep_research` (or read `node_modules/<pkg>/**/*.d.ts` / Python `.pyi`) to verify exact parameter names, return types, and exports before writing a single call site.
4. **Cross-Check Live Docs When Needed**: If an API is not installed locally yet or behavior is ambiguous, fetch the official primary documentation and record the exact version and URL.
5. **Emit Typed Verdict**: Never approve an external API call unless grounded in observed `.d.ts`/source/docs; mark unreachable checks as `UNVERIFIED_CLAIM`.
