import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
import { makeFingerprint } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

import type Parser from "web-tree-sitter";

type ParserConstructor = typeof Parser;
type ParserInstance = Parser;
type Language = Parser.Language;
type SyntaxNode = Parser.SyntaxNode;

const WASM_MAP: Record<string, string> = {
  ".ts": "tree-sitter-typescript.wasm",
  ".mts": "tree-sitter-typescript.wasm",
  ".cts": "tree-sitter-typescript.wasm",
  ".tsx": "tree-sitter-tsx.wasm",
  ".js": "tree-sitter-javascript.wasm",
  ".mjs": "tree-sitter-javascript.wasm",
  ".cjs": "tree-sitter-javascript.wasm",
  ".jsx": "tree-sitter-javascript.wasm",
  ".py": "tree-sitter-python.wasm",
  ".go": "tree-sitter-go.wasm",
  ".rs": "tree-sitter-rust.wasm"
};

let parserCtorPromise: Promise<ParserConstructor | null> | null = null;
const languageCache = new Map<string, Language | null>();

function findWasmPath(wasmName: string): string | null {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), "node_modules", "tree-sitter-wasms", "out", wasmName),
    path.resolve(here, "..", "node_modules", "tree-sitter-wasms", "out", wasmName),
    path.resolve(here, "..", "..", "node_modules", "tree-sitter-wasms", "out", wasmName)
  ];
  try {
    const pkgDir = path.dirname(require.resolve("tree-sitter-wasms/package.json"));
    candidates.unshift(path.join(pkgDir, "out", wasmName));
  } catch {
    // Fallback to relative candidates above
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

async function getParserConstructor(): Promise<ParserConstructor | null> {
  if (!parserCtorPromise) {
    parserCtorPromise = (async () => {
      try {
        const mod = await import("web-tree-sitter");
        const Parser = mod.default;
        await Parser.init();
        return Parser;
      } catch {
        return null;
      }
    })();
  }
  return parserCtorPromise;
}

async function loadLanguageForExt(ext: string): Promise<{ Parser: ParserConstructor; lang: Language } | null> {
  const wasmName = WASM_MAP[ext.toLowerCase()];
  if (!wasmName) return null;

  const Parser = await getParserConstructor();
  if (!Parser) return null;

  if (!languageCache.has(wasmName)) {
    const wasmPath = findWasmPath(wasmName);
    if (!wasmPath) {
      languageCache.set(wasmName, null);
    } else {
      try {
        const lang = await Parser.Language.load(wasmPath);
        languageCache.set(wasmName, lang);
      } catch {
        languageCache.set(wasmName, null);
      }
    }
  }

  const lang = languageCache.get(wasmName);
  return lang ? { Parser, lang } : null;
}

const CONTROL_NODES = new Set([
  "if_statement",
  "for_statement",
  "for_in_statement",
  "while_statement",
  "try_statement",
  "catch_clause",
  "except_clause",
  "switch_statement",
  "match_expression",
  "match_statement"
]);

const FUNCTION_NODES = new Set([
  "function_declaration",
  "function_definition",
  "method_definition",
  "method_declaration",
  "arrow_function",
  "function_item"
]);

export async function analyzeFileWithTreeSitter(
  relPath: string,
  content: string
): Promise<ContradictionFinding[]> {
  if (isTestFile(relPath)) return [];
  const ext = path.extname(relPath).toLowerCase();
  const loaded = await loadLanguageForExt(ext);
  if (!loaded) return [];

  let parser: ParserInstance | null = null;
  const findings: ContradictionFinding[] = [];

  try {
    parser = new loaded.Parser();
    parser.setLanguage(loaded.lang);
    const tree = parser.parse(content);

    const visit = (node: SyntaxNode, controlDepth: number): void => {
      const nextDepth = CONTROL_NODES.has(node.type) ? controlDepth + 1 : controlDepth;

      // 1. AST-verified empty catch / except: pass across JS, TS, Python
      if (node.type === "catch_clause") {
        const body = node.namedChildren.find((c) => c.type === "statement_block");
        if (body && body.namedChildren.length === 0) {
          const line = node.startPosition.row + 1;
          findings.push({
            id: "AST_EMPTY_CATCH",
            fingerprint: makeFingerprint(["AST_EMPTY_CATCH", relPath, line]),
            verdict: "PATCH_WRONG_LAYER",
            tier: "TIER1_SOUND",
            severity: "HIGH",
            claim: `Catch block in '${relPath}' handles or propagates errors`,
            evidence: `${relPath}:${line} has an AST-empty catch block.`,
            file: relPath,
            line,
            suggestedFix: {
              description: "Handle, log, or rethrow the caught exception."
            }
          });
        }
      }

      if (node.type === "except_clause") {
        const block = node.namedChildren.find((c) => c.type === "block");
        const stmts = block?.namedChildren ?? [];
        const isEmptyPassOrEllipsis =
          stmts.length === 1 &&
          (stmts[0]?.type === "pass_statement" ||
            (stmts[0]?.type === "expression_statement" &&
              stmts[0]?.namedChildren[0]?.type === "ellipsis"));
        if (isEmptyPassOrEllipsis) {
          const line = node.startPosition.row + 1;
          findings.push({
            id: "AST_EMPTY_EXCEPT_PASS",
            fingerprint: makeFingerprint(["AST_EMPTY_EXCEPT_PASS", relPath, line]),
            verdict: "PATCH_WRONG_LAYER",
            tier: "TIER1_SOUND",
            severity: "HIGH",
            claim: `Python except block in '${relPath}' handles or propagates errors`,
            evidence: `${relPath}:${line} swallows exceptions with an empty except pass/... stub.`,
            file: relPath,
            line,
            suggestedFix: {
              description: "Handle or re-raise the exception instead of ignoring it with pass."
            }
          });
        }
      }

      if (ext === ".go" && node.type === "if_statement") {
        const block = node.namedChildren.find((c) => c.type === "block");
        const stmts = block?.namedChildren ?? [];
        if (stmts.length === 0 && /\berr\b/.test(node.text.split("{")[0] ?? "")) {
          const line = node.startPosition.row + 1;
          findings.push({
            id: "AST_EMPTY_CATCH",
            fingerprint: makeFingerprint(["AST_EMPTY_CATCH", relPath, line]),
            verdict: "PATCH_WRONG_LAYER",
            tier: "TIER1_SOUND",
            severity: "HIGH",
            claim: `Go error branch in '${relPath}' handles or returns non-nil errors`,
            evidence: `${relPath}:${line} checks 'err' with an empty if block, silently ignoring errors.`,
            file: relPath,
            line,
            suggestedFix: {
              description: "Return or log the error explicitly inside the if err != nil branch."
            }
          });
        }
      }

      // 2. AST-verified deep control-flow nesting across JS, TS, Python, Go, Rust
      if (CONTROL_NODES.has(node.type) && nextDepth > 6) {
        const line = node.startPosition.row + 1;
        findings.push({
          id: "AST_DEEP_CONTROL_NESTING",
          fingerprint: makeFingerprint(["AST_DEEP_CONTROL_NESTING", relPath, line]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER2_HEURISTIC",
          severity: "MEDIUM",
          claim: `Control flow in '${relPath}' remains shallow (<= 6 nested branches)`,
          evidence: `${relPath}:${line} (${node.type}) reaches AST control-flow depth ${nextDepth}.`,
          file: relPath,
          line,
          suggestedFix: {
            description: "Refactor deeply nested logic into early returns or helper functions."
          }
        });
      }

      // 3. Long monolithic functions (> 140 lines)
      if (FUNCTION_NODES.has(node.type)) {
        const span = node.endPosition.row - node.startPosition.row + 1;
        if (span > 140) {
          const line = node.startPosition.row + 1;
          findings.push({
            id: "AST_MONOLITH_FUNCTION",
            fingerprint: makeFingerprint(["AST_MONOLITH_FUNCTION", relPath, line]),
            verdict: "CONTRADICTED_BY_EVIDENCE",
            tier: "TIER2_HEURISTIC",
            severity: "MEDIUM",
            claim: `Functions in '${relPath}' remain focused and modular (<= 140 lines)`,
            evidence: `${relPath}:${line} spans ${span} lines.`,
            file: relPath,
            line,
            suggestedFix: {
              description: "Split large function into single-purpose helpers."
            }
          });
        }
      }

      for (const child of node.namedChildren) {
        visit(child, nextDepth);
      }
    };

    visit(tree.rootNode, 0);
    tree.delete();
  } catch {
    return [];
  } finally {
    parser?.delete();
  }

  return findings;
}
