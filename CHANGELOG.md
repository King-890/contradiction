# Changelog

## 3.3.0 — 2026-12-05

### Added
- **Official MCP Registry Spec Compliance** (`server.json`, `package.json`, `src/core/build-auditor.ts`): Upgraded `server.json` to official schema `2025-12-11` (`packages[]` with `registryType`, `version`, and `transport`), added `"mcpName": "io.github.King-890/contradiction"` in `package.json`, and added automated manifest verification (`BUILD_MCP_SCHEMA_DRIFT`, `BUILD_MCP_NAME_MISMATCH`).
- **Cursor & Claude Code Native Plugin Hooks** (`src/hooks/cursor-dispatch.ts`, `src/adapters/cursor.ts`, `hooks/claude-hooks.json`, `.claude-plugin/plugin.json`): Added Cursor `.cursor/hooks.json` (`beforeShellExecution`, `afterFileEdit`) and Claude Code plugin `hooks/claude-hooks.json` wiring.
- **Multi-Lockfile OSV & Chained Command Parsing** (`src/research/cve-checker.ts`, `src/research/registry-checker.ts`): Expanded `extractLockfilePackages` to `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `requirements.txt`, and `go.sum`; upgraded `parseInstallCommand` across chained `&&`/`;` commands; added `contradict research` and `--version` CLI commands.
- **Rule Removal & 8-Axis Ambiguity Coverage** (`src/core/invariants.ts`, `src/mcp/server.ts`, `src/core/ambiguity-auditor.ts`): Added `remove` to `contradict_manage_invariants`, added `Performance & Scale` and `Deployment & Environment` axes, and wired `scanWorkspaceRuleSecurity` into `contradict_verify_completion`.

### Fixed
- **`config.ignorePaths` Glob Bug** (`src/core/diff-contradictor.ts`, `src/core/config.ts`): Replaced prefix-only check that over-matched parent directories (e.g. `src/generated/**` skipping `src/`) with shared `matchesGlob`.
- **CWE Precision & Multi-Chunk Hook Inspection** (`src/core/security-cwe.ts`, `src/hooks/dispatch.ts`, `src/cli/cli.ts`): Ignored commented CORS strings, added SQL `+` concatenation and Python `yaml.load()` CWE-502 detection, inspected Antigravity `ReplacementChunks` in `PreToolUse`, and strictly validated `--fail-on` flags.

## 3.2.2 — 2026-12-05

### Fixed
- **Direct `npx contradiction` Execution** (`package.json`): Added `"contradiction": "dist/cli.mjs"` to `"bin"` alongside `"contradict"` and `"contradiction-mcp"` so `npx contradiction <cmd>` resolves the CLI directly without `could not determine executable to run`.
- **Clean AST Modularity** (`src/core/ast-engine.ts`): Extracted `inspectAstNode` helper to resolve `AST_MONOLITH_FUNCTION` on `analyzeFileWithTreeSitter` (0 findings across the entire repo).

## 3.2.1 — 2026-12-05

### Fixed & Improved
- **Single-Pass Lexer for Comments & Strings** (`src/core/diff-contradictor.ts`, `src/core/security-cwe.ts`): Preserves string literals like `"https://..."` intact without chopping at `//`, cleanly ignores Python `# ...` comments, and eliminates duplicate alerting on `subprocess.*(shell=True)` between `DIFF_INJECTION_SINK` and `SEC_COMMAND_INJECTION`.
- **Import-Scoped Caller Drift Verification** (`src/core/diff-contradictor.ts`): Scopes `DIFF_BROKEN_CALLER` to modules referencing the edited file so unrelated method calls like `date.format()` never trigger false blockers.
- **Hoisted npm/npx Runtime Resolution** (`src/adapters/antigravity.ts`, `src/core/ast-engine.ts`): Uses `createRequire(import.meta.url).resolve(...)` fallback so `npx contradiction` and hoisted `npm install -g contradiction` locate `typescript`, `web-tree-sitter`, and `tree-sitter-wasms` across all package manager layouts.
- **Multi-Language AST & Test Assertions** (`src/core/ast-engine.ts`, `src/core/test-integrity.ts`, `src/core/build-auditor.ts`, `src/core/erosion-meter.ts`): Detects Go empty `if err != nil {}` branches, Python `except: ...` ellipsis stubs, Rust `assert_eq!`/`assert_ne!` & Go `t.Fatal`/`t.Error` assertions, asset imports in `NodeNext`, and excludes import/test boilerplate from `EROSION_DUPLICATE_LOGIC` cloning.

## 3.2.0 — 2026-12-05

### Added
- **Command Injection & Portability Hardening** (`src/core/security-cwe.ts`, inspired by real-world failure patterns in `D:\Jessica AGI`): Detects CWE-78 interpolated shell execution (`exec`/`execSync` template interpolation, Python `subprocess.*(..., shell=True)`, `os.system(f"...")` -> `SEC_COMMAND_INJECTION`) and hardcoded local home paths (`PORTABILITY_HARDCODED_PATH`).
- **Dockerfile & Backend Route Integrity Auditing** (`src/core/build-auditor.ts`, `src/core/diff-contradictor.ts`): Validates `Dockerfile` `COPY`/`ADD` source paths against the workspace (`BUILD_DOCKERFILE_MISSING_SRC`) and flags `/api/api/` double prefixes (`ROUTE_DOUBLE_PREFIX`) plus duplicate HTTP endpoint handlers (`ROUTE_DUPLICATE_ENDPOINT`) across JS/TS and Python routers.

### Fixed
- Eliminated `AST_DEEP_CONTROL_NESTING` in `src/core/build-auditor.ts` by extracting `scanEsmFileImports`.

## 3.1.0 — 2026-12-05

### Added
- **Build & Package Integrity Auditor** (`src/core/build-auditor.ts`): Verifies `package.json` `bin`, `main`, `module`, `types`, `exports`, and `files` targets against disk and checks TypeScript `NodeNext` relative ESM imports for missing `.js`/`.mjs` extensions (`BUILD_MISSING_ENTRYPOINT`, `BUILD_MISSING_PACKAGE_FILE`, `BUILD_ESM_EXTENSION_MISSING`). Wired into `contradict audit`, `contradict verify`, and `contradict_verify_completion`.
- **Importable Library Bundle & TypeScript Declarations** (`src/index.ts`, `dist/index.mjs`, `dist/types/index.d.ts`): Exported core auditors, mutation probe, invariant helpers, and MCP server factory with full `exports` + `types` fields in `package.json`.
- **Automated GitHub Releases** (`.github/workflows/ci-release.yml`): Tag pushes (`v*`) now automatically attach `contradiction-*.tgz` release packages to GitHub Releases alongside guarded npm publishing.

### Fixed
- **SQLi Clause Anchoring** (`src/core/security-cwe.ts`): Anchored `SEC_SQL_INTERPOLATION` to real SQL clauses (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) so normal English template strings containing words like `update` or `select` never trigger false positives.
- **Cross-Platform Path Normalization** (`src/core/config.ts`, `src/core/ledger.ts`): Evaluated Windows drive-letter paths using `path.win32` even on Linux/macOS CI runners.

## 3.0.0 — 2026-12-04

### Added
- **OWASP / CWE Security Auditor** (`src/core/security-cwe.ts`): Detects SQL string interpolation (`SEC_SQL_INTERPOLATION` / CWE-89), DOM XSS sinks (`SEC_XSS_SINK` / CWE-79), permissive `(true)` Row-Level Security policies (`SEC_PERMISSIVE_RLS` / CWE-284), disabled TLS verification (`SEC_TLS_DISABLED` / CWE-295), predictable `Math.random()` security tokens (`SEC_WEAK_RANDOM_TOKEN` / CWE-330), and wildcard CORS with credentials (`SEC_CORS_WILDCARD_CREDENTIALS` / CWE-942) across both `contradict_diff` and live `contradict lsp` diagnostics.
- **Pre-Code Requirements Ambiguity Auditor** (`src/core/ambiguity-auditor.ts` + `contradict_audit_requirements` MCP tool + `skills/contradict-plan/SKILL.md` integration): Audits prompts, PRDs, and implementation plans across 6 risk axes before coding begins, generating concrete clarifying questions to counter automation bias and underspecified plans.
- **Type-Checked Async Lifecycle Auditor** (`src/core/async-auditor.ts`): Uses the TypeScript Compiler API `TypeChecker` to flag unawaited/unhandled floating Promises (`ASYNC_FLOATING_PROMISE`) and unguarded `fetch()` calls missing `AbortSignal` timeouts (`ASYNC_FETCH_NO_TIMEOUT`).
- **Complete Public Documentation**: Expanded `README.md` with empirical research foundations, architecture diagram, cross-IDE installation instructions, 10-tool MCP reference, CLI reference, and `.contradiction/invariants.yml` examples.

## 2.0.0 — 2026-12-04

### Added
- **Multi-Language Tree-sitter WASM AST Engine** (`src/core/ast-engine.ts`): Zero-native-build AST inspection across TypeScript, TSX, JavaScript, Python, Go, and Rust (`AST_EMPTY_CATCH`, `AST_EMPTY_EXCEPT_PASS`, `AST_DEEP_CONTROL_NESTING`, `AST_MONOLITH_FUNCTION`).
- **Architecture Graph Checker** (`src/core/architecture-graph.ts`): TypeScript Compiler API circular dependency (`ARCH_CIRCULAR_DEPENDENCY`) and layer-boundary (`ARCH_LAYER_VIOLATION`) enforcement.
- **Contract & Environment Auditor** (`src/core/contract-auditor.ts`): Detects `process.env.*` / `os.environ` references undocumented in `.env.example` / `.env.template`.
- **Rust & Go Deep Research**: `crates.io` (`User-Agent` compliant) & `proxy.golang.org` (`!uppercase` bang-encoding) checks, plus lockfile CVE batch scanning (`--deps` / `scanLockfiles`).
- **Live LSP Diagnostics Server** (`contradict lsp` / `dist/lsp-server.mjs`): Native `vscode-languageserver` over stdio for VS Code, Cursor, Antigravity IDE, Neovim, and Zed.
- **Interactive MCP App Dashboard** (`ui://contradiction/dashboard.html`): SEP-1865 UI (`@modelcontextprotocol/ext-apps`) with `aux_pane` / `global` entrypoints and 1-click Tricorder `not_useful` feedback.
- **Open-Source & Registry Packaging**: `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `server.json`, `.claude-plugin/`, and `.github/workflows/ci-release.yml`.

### Fixed
- Resolved unversioned OSV.dev false positives in `cve-checker.ts` by requiring resolved concrete versions.
- Resolved `.d.ts` exports across `exports["."].import.types`, `@types/*`, and barrel re-exports in `doc-grounder.ts`.
- Fixed `parseUnifiedDiff` deleted-file bleed, quoted paths, `--staged` untracked sweep, and non-git fallback scanning in `diff-contradictor.ts`.
- Added monorepo sub-package discovery and decoupled Python `[tool.mypy]` detection in `profiler.ts`.
- Added path-traversal containment and Python mutation operators in `mutation-probe.ts`.
- Upgraded `captureGitWriteTree` to non-destructive `git stash create` snapshots in `ledger.ts`.

## 1.0.0 — 2026-12-04
- Initial release of Contradiction core engine, Antigravity native plugin, universal MCP server, cross-IDE adapters, SARIF 2.1.0 watcher, and `contradict` CLI.
