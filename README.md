# Contradiction

**Contradiction** is a research-hardened adversarial verification, deep-research grounding, multi-language AST/LSP diagnostics, and lifecycle gating plugin for AI coding agents, IDEs, Git hooks, and CI/CD pipelines.

## What It Catches

- **Hallucinated Plans & Claims (`audit_claims`)**: Non-existent file paths, out-of-range line numbers, phantom npm scripts, missing exported symbols, undeclared dependencies.
- **Slopsquatting & Dependency Risks (`deep_research` + `PreToolUse`)**: Pre-install detection of phantom packages (HTTP 404) across **npm, PyPI, crates.io, and proxy.golang.org**, cross-ecosystem traps (`pip install dotenv`), Levenshtein typosquatting (`<= 2`), version-resolved OSV.dev CVEs (including lockfile batch scans), and local `.d.ts`/`@types` signature inspection.
- **Multi-Language Tree-sitter AST & Architecture Graph**: Zero-native-build WASM AST checks across **TypeScript, TSX, JavaScript, Python, Go, and Rust** (`AST_EMPTY_CATCH`, `AST_EMPTY_EXCEPT_PASS`, `AST_DEEP_CONTROL_NESTING`, `AST_MONOLITH_FUNCTION`), plus circular dependency (`ARCH_CIRCULAR_DEPENDENCY`) and layer-boundary (`ARCH_LAYER_VIOLATION`) enforcement.
- **Env & Contract Drift (`contract-auditor`)**: Catches `process.env.*` / `os.environ` accesses missing from `.env.example` / `.env.template`.
- **Reward Hacking & Hollow Tests (`test-integrity` + `mutate_diff`)**: Self-mocking the System Under Test, added `.skip`/`.only`, deleted assertions, assertion dilution, and language-aware differential micro-mutation probing in isolated temp copies.
- **Wrong-Layer Patches & Caller Drift (`diff-contradictor`)**: Broken callers after increased required parameters (functions, arrow functions, methods), silent `catch {}` / `except: pass`, `as any` type masking, injection sinks, and hardcoded secrets.
- **Rules File Backdoor Security (`rule-security`)**: Invisible zero-width, bidi override, and Unicode Tag characters (`U+E0000–U+E007F`) and silent `autoApprove` permission escalations in `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `.vscode/settings.json`, and `hooks.json`.
- **Live IDE Diagnostics & Interactive Dashboard**: Built-in stdio LSP server (`contradict lsp`) for VS Code, Cursor, Antigravity IDE, Neovim, and Zed, plus a SEP-1865 interactive MCP App (`contradict_open_dashboard`) with 1-click Tricorder `not_useful` feedback.

## Quick Start

```bash
npm install
npm run build
npm link

# Activate globally in Antigravity (~/.gemini/config/plugins/contradiction)
contradict install --global

# Optional: also configure Claude Code, Cursor, VS Code, Codex, Windsurf globally
contradict install --global --all-ides

# Optional: attach repo-local IDE rules, MCP configs, Git hooks, and GitHub CI to a project
contradict attach .

# Run checks directly
contradict audit --deps --sarif
contradict verify
contradict watch
contradict lsp
contradict doctor
```
