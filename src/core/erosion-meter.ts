import * as fs from "node:fs";
import * as path from "node:path";
import * as crypto from "node:crypto";
import { makeFingerprint, toPosixRel } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

const MAX_NESTING_WARN = 6;

function measureMaxControlNesting(content: string): { maxDepth: number; deepestLine: number } {
  const controlFlowStack: number[] = [];
  let braceDepth = 0;
  let maxDepth = 0;
  let deepestLine = 1;
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    const cleaned = raw
      .replace(/\/\/.*$/, "")
      .replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""')
      .replace(/\/(?:\\.|[^/\\\r\n])+\/[gimsuy]*/g, "//");

    const opensControl =
      /\b(?:if|else\s+if|else|for|while|switch|try|catch)\b[^{]*\{/.test(cleaned);
    let pushedForLine = false;

    for (const ch of cleaned) {
      if (ch === "{") {
        braceDepth += 1;
        if (opensControl && !pushedForLine) {
          controlFlowStack.push(braceDepth);
          pushedForLine = true;
          if (controlFlowStack.length > maxDepth) {
            maxDepth = controlFlowStack.length;
            deepestLine = i + 1;
          }
        }
      } else if (ch === "}") {
        if (controlFlowStack[controlFlowStack.length - 1] === braceDepth) {
          controlFlowStack.pop();
        }
        braceDepth = Math.max(0, braceDepth - 1);
      }
    }
  }
  return { maxDepth, deepestLine };
}
const SHINGLE_SIZE = 6;

function normalizeCodeTokens(code: string): string[] {
  return code
    .replace(/^(?:import|export\s+\*?\s*from|from)\s+.*$/gm, "")
    .replace(/\/\/.*$/gm, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/#.*$/gm, "")
    .replace(/["'`][^"'`]*["'`]/g, "STR")
    .replace(/\b\d+\b/g, "NUM")
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

function computeShingles(tokens: string[]): Map<string, number> {
  const map = new Map<string, number>();
  for (let i = 0; i <= tokens.length - SHINGLE_SIZE; i++) {
    const chunk = tokens.slice(i, i + SHINGLE_SIZE).join(" ");
    const hash = crypto.createHash("sha1").update(chunk).digest("hex").slice(0, 12);
    map.set(hash, (map.get(hash) ?? 0) + 1);
  }
  return map;
}

export function inspectStructuralErosion(options: {
  workspaceRoot: string;
  changedFiles: string[];
  peerSourceFiles?: string[];
  addedProdLines: number;
  addedTestLines: number;
}): ContradictionFinding[] {
  const { workspaceRoot, changedFiles, peerSourceFiles = [], addedProdLines, addedTestLines } =
    options;
  const findings: ContradictionFinding[] = [];

  // 1. Large unbacked production bloat (SlopCodeBench verbosity guard)
  if (addedProdLines >= 250 && addedTestLines === 0) {
    findings.push({
      id: "EROSION_UNTESTED_BLOAT",
      fingerprint: makeFingerprint(["EROSION_UNTESTED_BLOAT", changedFiles.slice().sort().join(",")]),
      verdict: "UNVERIFIED_CLAIM",
      tier: "TIER2_HEURISTIC",
      severity: "MEDIUM",
      claim: "Substantial production code additions are accompanied by verification tests",
      evidence: `Added ${addedProdLines} production line(s) across ${changedFiles.length} file(s) with 0 test lines added.`,
      file: changedFiles[0],
      line: 1,
      suggestedFix: {
        description: "Add unit or integration tests covering the newly introduced behavior."
      }
    });
  }

  // Build shingle index of peer files (capped for speed)
  const peerShingles = new Map<string, string>();
  for (const peerRel of peerSourceFiles.slice(0, 80)) {
    if (isTestFile(peerRel)) continue;
    const abs = path.resolve(workspaceRoot, peerRel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    try {
      const text = fs.readFileSync(abs, "utf8");
      if (text.length > 100_000) continue;
      for (const hash of computeShingles(normalizeCodeTokens(text)).keys()) {
        if (!peerShingles.has(hash)) {
          peerShingles.set(hash, toPosixRel(workspaceRoot, abs));
        }
      }
    } catch {
      // ignore
    }
  }

  for (const rel of changedFiles) {
    const abs = path.resolve(workspaceRoot, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    if (!/\.(?:[cm]?[jt]sx?|py|go|rs|java)$/.test(rel)) continue;

    let content: string;
    try {
      content = fs.readFileSync(abs, "utf8");
    } catch {
      continue;
    }

    // 2. Deep control-flow nesting fallback only for extensions without Tree-sitter WASM coverage
    if (/\.java$/.test(rel)) {
      const { maxDepth, deepestLine } = measureMaxControlNesting(content);
      if (maxDepth > MAX_NESTING_WARN) {
        findings.push({
          id: "EROSION_DEEP_NESTING",
          fingerprint: makeFingerprint(["EROSION_DEEP_NESTING", rel, deepestLine]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER2_HEURISTIC",
          severity: "MEDIUM",
          claim: `Control flow in '${rel}' remains shallow and readable (depth <= ${MAX_NESTING_WARN})`,
          evidence: `${rel}:${deepestLine} reaches control-flow nesting depth ${maxDepth}.`,
          file: rel,
          line: deepestLine,
          suggestedFix: {
            description: "Flatten deeply nested blocks using early returns or helper functions."
          }
        });
      }
    }

    // 3. Copy-paste clone detection against peer production files (excluding imports and tests)
    if (peerShingles.size > 0 && !isTestFile(rel)) {
      const fileShingles = computeShingles(normalizeCodeTokens(content));
      const matchedByPeer = new Map<string, number>();
      for (const hash of fileShingles.keys()) {
        const peer = peerShingles.get(hash);
        if (peer && peer !== rel) {
          matchedByPeer.set(peer, (matchedByPeer.get(peer) ?? 0) + 1);
        }
      }
      for (const [peer, overlap] of matchedByPeer.entries()) {
        if (overlap >= 28) {
          findings.push({
            id: "EROSION_DUPLICATE_LOGIC",
            fingerprint: makeFingerprint(["EROSION_DUPLICATE_LOGIC", rel, peer]),
            verdict: "CONTRADICTED_BY_EVIDENCE",
            tier: "TIER2_HEURISTIC",
            severity: "MEDIUM",
            claim: `'${rel}' reuses shared helpers instead of duplicating existing codebase logic`,
            evidence: `${rel} shares ${overlap} shingled code sequences with '${peer}'.`,
            file: rel,
            line: 1,
            suggestedFix: {
              description: `Extract the duplicated logic shared between ${rel} and ${peer} into a shared helper.`
            }
          });
          break;
        }
      }
    }
  }

  return findings;
}
