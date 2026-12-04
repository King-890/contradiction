# Changelog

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
