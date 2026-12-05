# Contradiction

**Evidence-grounded adversarial verification, deep-research grounding, multi-language AST/LSP/async diagnostics, OWASP/CWE auditing, and completion gating for AI coding agents, IDEs, Git hooks, and CI.**

Contradiction stops AI assistants, IDEs, and automated workflows from shipping hallucinated packages, broken callers, hollow tests, floating async bugs, silent `catch {}` blocks, circular architectures, undocumented env vars, or vulnerable SQL/XSS/CORS/TLS code — by demanding machine-verified proof before a plan is approved or a task is declared complete.

---

## Why Contradiction Exists (Research Foundations)

AI coding agents fail in predictable, empirically documented ways:

| Failure Mode | Research / Empirical Signal | How Contradiction Prevents It |
|---|---|---|
| **Vibe-Coding Security Flaws** | Deng et al. (2026) vibe-coding security analysis of real AI-generated apps (CWE-89, CWE-79, CWE-284, CWE-295, CWE-330, CWE-942) | `inspectSecurityCwes` flags SQL string interpolation, DOM XSS sinks, unconditional `(true)` RLS policies, TLS verification bypasses, `Math.random()` tokens, and `origin: '*'` + `credentials: true`. |
| **Underspecified Prompts & Automation Bias** | `arXiv:2505.07270`, `arXiv:2601.08045` — human/AI teams rush into code on ambiguous prompts and over-trust plausible output | `contradict_audit_requirements` (`auditRequirementsAmbiguity`) forces clarification across 6 risk axes (Auth, Persistence, Errors, Concurrency, Backward Compatibility, Acceptance Criteria) *before* coding. |
| **Package Hallucinations ("Slopsquatting")** | Spracklen et al. (USENIX Security 2025) — LLMs invent plausible, nonexistent, or typo-squatted dependencies | `contradict_deep_research` verifies packages live against **npm**, **PyPI**, **crates.io**, and **proxy.golang.org**, checks **OSV.dev** CVEs on resolved lockfile versions, and inspects local `.d.ts` signatures. |
| **Hollow Tests & Mocked SUTs** | Agents delete failing assertions or mock the System Under Test to force green runs | `inspectTestIntegrity` + `contradict mutate` (`runDifferentialMutationProbe`) injects micro-mutants into changed files to prove tests actually catch logic inversions. |
| **Static Structural & Async Erosion** | Unawaited Promises, hanging `fetch()` calls, circular imports, silent `except: pass`, monolith functions | Tree-sitter WASM AST (`ast-engine.ts`), TypeScript Compiler API (`async-auditor.ts`, `architecture-graph.ts`), `contract-auditor.ts`, and `erosion-meter.ts`. |
| **Alert Fatigue** | Google Tricorder empirical findings — noisy analyzers get ignored unless false positives are suppressible | `contradict_feedback` / `contradict feedback --fingerprint <hash>` records `not_useful` suppressions per-project or globally. |

---

## Architecture

```mermaid
flowchart LR
  User["User / Agent / IDE"] --> PlanGate["Pre-Code Gate<br/>contradict_audit_requirements<br/>contradict_audit_claims<br/>contradict_deep_research"]
  PlanGate --> DiffGate["Code & Diff Engine<br/>Tree-sitter AST • TS Async & Graph<br/>OWASP/CWE • Env Contracts • Test Integrity"]
  DiffGate --> VerifyGate["Completion & Mutation Gate<br/>contradict verify • contradict mutate"]
  VerifyGate --> Surfaces["Outputs & Surfaces<br/>MCP Server + SEP-1865 App UI<br/>LSP Diagnostics • SARIF 2.1.0<br/>Git Hooks • GitHub Actions"]
```

---

## Quick Start

### 1. Install Globally from Source

```bash
git clone https://github.com/King-890/contradiction.git
cd contradiction
npm install
npm run build
npm link
```

Verify the CLI and workspace health:

```bash
contradict doctor
```

### 2. Install into Your IDE & AI Agents

Install globally into Antigravity IDE (`~/.gemini/config/plugins/contradiction`):

```bash
contradict install --global
```

Or install across **Antigravity, Claude Code, Cursor, VS Code Copilot, OpenAI Codex CLI, Windsurf**, and global Git hooks in one command:

```bash
contradict install --global --all-ides --global-git-hooks
```

Attach Contradiction directly to any existing repository (adds scoped rules, MCP configs, VS Code SARIF/tasks, and Git `pre-commit`/`pre-push` hooks with safe backups):

```bash
contradict attach /path/to/your-repo
# Or pick specific targets:
contradict attach /path/to/your-repo --targets cursor,vscode,claude,codex,windsurf,git
```

### 3. Live Editor Diagnostics (LSP Server)

Contradiction ships a native Language Server (`vscode-languageserver` over stdio) supporting any LSP-capable editor (VS Code, Cursor, Antigravity IDE, Neovim, Zed):

```bash
contradict lsp --stdio
```

---

## Available Interfaces

### MCP Server (`contradiction-mcp`) — 10 Tools + Interactive App UI

Configured via `mcp_config.json` (stdio transport) and registered as an SEP-1865 MCP App (`ui://contradiction/dashboard.html`):

| Tool | Purpose |
|---|---|
| `contradict_open_dashboard` | Opens the interactive HTML Findings Dashboard (`ui://contradiction/dashboard.html`) with live severity counts and Tricorder `not_useful` suppression buttons. |
| `contradict_profile_project` | Detects language stacks, monorepo packages, real `typecheck`/`lint`/`test`/`build` commands, and scans instruction/rule files for dangerous bypasses. |
| `contradict_audit_requirements` | Audits a prompt, PRD, or plan across ambiguity axes (Auth, Persistence, Error Handling, Concurrency, Performance & Scale, Deployment & Environment, Backward Compatibility, Acceptance Criteria). |
| `contradict_audit_claims` | Verifies every referenced file path, symbol, script, and dependency in a plan or explanation against the real workspace. |
| `contradict_deep_research` | Checks package existence & typosquatting (`npm`, `pypi`, `cargo`, `go`), OSV.dev CVEs on resolved lockfile versions, and installed `.d.ts` API signatures. |
| `contradict_diff` | Audits staged, uncommitted, branch diffs, or non-git workspaces for broken callers, OWASP/CWE flaws, floating promises, hollow tests, AST defects, circular imports, env drift, and custom invariants. Optionally writes SARIF 2.1.0. |
| `contradict_mutate_diff` | Runs differential micro-mutation testing in an isolated temp workspace to verify tests detect logic inversions. |
| `contradict_verify_completion` | Runs real `typecheck`, `lint`, `test`, and `build` commands alongside rule-security, build-integrity, diff, and claim audits to issue a strict `VERIFIED` or `CONTRADICTED_BY_EVIDENCE` verdict. |
| `contradict_manage_invariants` | Lists, adds, or removes project rules in `.contradiction/invariants.yml`. |
| `contradict_feedback` | Suppresses noisy findings by `fingerprint` or lowers/mutes rules via Tricorder feedback. |

---

### CLI Commands (`contradict`)

```text
contradict install [--global] [--all-ides] [--global-git-hooks] [--mode balanced|strict|advisory]
contradict uninstall [--all]
contradict attach [dir] [--targets cursor,vscode,claude,codex,windsurf,git]
contradict init [dir]
contradict audit [--staged] [--base <ref>] [--claims <file>] [--deps] [--sarif] [--json] [--fail-on blocker|high|medium|info]
contradict research <pkg...> [--eco npm|pypi|cargo|go] [--offline] [--dir <path>]
contradict mutate [--test-cmd <cmd>] [--max <n>] [files...]
contradict verify [--dir <path>]
contradict watch [--dir <path>]
contradict lsp [--stdio]
contradict feedback --fingerprint <hash> [--rule <id>] --reason "<text>" [--global]
contradict doctor [--dir <path>]
contradict --version
```

Examples:

```bash
# Audit current uncommitted changes + lockfile CVEs + export SARIF
contradict audit --deps --sarif

# Audit a plan file against real workspace files & symbols
contradict audit --claims implementation_plan.md

# Run differential mutation testing on a modified core module
contradict mutate src/auth/session.ts

# Run full build + typecheck + test + diff verification gate
contradict verify
```

---

## Project Configuration & Custom Invariants

Initialize `.contradiction/` inside any repo:

```bash
contradict init
```

### Modes (`.contradiction/config.json`)

- `balanced` *(default)* — Fails CI/hooks on `BLOCKER` and `HIGH` findings while surfacing `MEDIUM`/`INFO` advisories.
- `strict` — Treats architectural drift and unverified claims with zero tolerance.
- `advisory` — Reports all findings cleanly without blocking hooks.

### Custom Invariants (`.contradiction/invariants.yml`)

Enforce team-specific architectural boundaries and forbidden patterns automatically on every diff and LSP save:

```yaml
invariants:
  - id: NO_RAW_EVAL
    description: "Disallow eval() or new Function() in runtime source files"
    severity: BLOCKER
    paths: ["src/**/*.ts"]
    forbiddenRegex: "\\b(?:eval|new\\s+Function)\\s*\\("

  - id: CORE_NO_UI_IMPORTS
    description: "Core domain modules must not import UI components"
    severity: HIGH
    paths: ["src/core/**"]
    forbiddenImport: "../ui/"
```

---

## Multi-Platform Support

| Platform / Surface | Integration Mechanism |
|---|---|
| **Antigravity IDE** | Native plugin (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `agents/`, `skills/`) |
| **Claude Code** | `.claude-plugin/plugin.json` + `hooks/claude-hooks.json` + `.mcp.json` + `PreToolUse` / `PostToolUse` / `Stop` hooks |
| **Cursor** | Global & repo-level `.cursor/rules/` + `.cursor/mcp.json` + `.cursor/hooks.json` (`beforeShellExecution` / `afterFileEdit`) |
| **VS Code / Copilot** | `.github/copilot-instructions.md` + `.vscode/mcp.json` + SARIF diagnostics |
| **OpenAI Codex CLI & Windsurf** | Global & repo instructions + MCP configuration |
| **Neovim / Zed / Any LSP Editor** | `contradict lsp --stdio` (`dist/lsp-server.mjs`) |
| **Git & CI/CD** | Managed `pre-commit` / `pre-push` hooks + GitHub Actions workflow uploading `.contradiction/diagnostics.sarif` |

---

## Development & Contributing

```bash
npm install
npm run typecheck
npm run build
npm test
node dist/cli.mjs verify
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE) (MIT).
