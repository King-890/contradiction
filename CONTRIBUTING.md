# Contributing to Contradiction

Thank you for helping improve **Contradiction**!

## Development Setup

```bash
git clone https://github.com/King-890/contradiction.git
cd contradiction
npm install
npm run typecheck
npm run build
npm test
```

## Dogfooding Rule

Every pull request must pass our own adversarial gate:

```bash
node dist/cli.mjs verify
```

- All new rules or analyzers must cite deterministic evidence (`file:line`, AST node, registry/OSV response, or test command output).
- Never weaken or skip tests to pass CI.
- Keep synchronous `PreToolUse`/`PostToolUse` hooks fast (zero network calls on hot paths).
