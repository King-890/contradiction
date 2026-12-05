import * as fs from "node:fs";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { analyzeArchitectureGraph } from "./architecture-graph.js";
import { analyzeFileWithTreeSitter } from "./ast-engine.js";
import { auditAsyncLifecycles } from "./async-auditor.js";
import { inspectRouteIntegrity } from "./build-auditor.js";
import { loadConfig, makeFingerprint, matchesGlob, toPosixRel } from "./config.js";
import { auditEnvContracts } from "./contract-auditor.js";
import { inspectStructuralErosion } from "./erosion-meter.js";
import { evaluateInvariantsOnFile, loadInvariants } from "./invariants.js";
import { isRuleOrSettingsFile, scanInstructionContent } from "./rule-security.js";
import { inspectSecurityCwes } from "./security-cwe.js";
import { inspectTestIntegrity, isTestFile } from "./test-integrity.js";
import { loadTsWorkspaceProgram } from "./ts-program.js";
import type { ContradictionFinding } from "./types.js";

export interface ParsedDiffFile {
  relPath: string;
  addedLines: Array<{ line: number; text: string }>;
  removedLines: Array<{ line: number; text: string }>;
}

function unquoteGitPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\")
      .replace(/\\t/g, "\t")
      .replace(/\\n/g, "\n");
  }
  return trimmed;
}

export function parseUnifiedDiff(diffText: string): ParsedDiffFile[] {
  const files: ParsedDiffFile[] = [];
  let current: ParsedDiffFile | null = null;
  let inFileHeader = false;
  let newLineNum = 0;
  let oldLineNum = 0;

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith("diff --git ")) {
      current = null;
      inFileHeader = true;
      continue;
    }

    if (inFileHeader || rawLine.startsWith("+++ ")) {
      if (rawLine.startsWith("+++ /dev/null")) {
        current = null;
        inFileHeader = false;
        continue;
      }
      if (rawLine.startsWith("+++ b/") || rawLine.startsWith('+++ "b/')) {
        const cleaned = unquoteGitPath(rawLine.slice(4)).replace(/^b\//, "");
        current = { relPath: cleaned, addedLines: [], removedLines: [] };
        files.push(current);
        inFileHeader = false;
        continue;
      }
      if (rawLine.startsWith("--- ") || rawLine.startsWith("index ") || rawLine.startsWith("new file") || rawLine.startsWith("deleted file")) {
        continue;
      }
    }

    const hunkMatch = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(rawLine);
    if (hunkMatch) {
      inFileHeader = false;
      oldLineNum = Number(hunkMatch[1]);
      newLineNum = Number(hunkMatch[2]);
      continue;
    }

    if (!current) continue;

    if (rawLine.startsWith("+")) {
      current.addedLines.push({ line: newLineNum, text: rawLine.slice(1) });
      newLineNum += 1;
    } else if (rawLine.startsWith("-")) {
      current.removedLines.push({ line: oldLineNum, text: rawLine.slice(1) });
      oldLineNum += 1;
    } else if (rawLine.startsWith(" ")) {
      oldLineNum += 1;
      newLineNum += 1;
    }
  }
  return files;
}

function collectGitDiffText(
  workspaceRoot: string,
  options: { staged?: boolean; baseRef?: string }
): string {
  const args = ["diff", "--unified=3"];
  if (options.staged) args.push("--cached");
  else if (options.baseRef) args.push(`${options.baseRef}...HEAD`);
  else args.push("HEAD");

  try {
    return execFileSync("git", args, {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 10 * 1024 * 1024
    });
  } catch {
    try {
      return execFileSync("git", ["diff", "--cached", "--unified=3"], {
        cwd: workspaceRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer: 10 * 1024 * 1024
      });
    } catch {
      return "";
    }
  }
}

function collectUntrackedSourceFiles(workspaceRoot: string): string[] {
  try {
    const out = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

function walkWorkspaceSourceFiles(workspaceRoot: string, maxFiles = 200): string[] {
  const skipDirs = new Set([
    "node_modules",
    ".git",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    ".contradiction"
  ]);
  const out: string[] = [];

  const visit = (dir: string): void => {
    if (out.length >= maxFiles) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= maxFiles) return;
      if (skipDirs.has(entry.name)) continue;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(abs);
      } else if (entry.isFile() && /\.(?:[cm]?[jt]sx?|py|go|rs|java)$/.test(entry.name)) {
        out.push(toPosixRel(workspaceRoot, abs));
      }
    }
  };
  visit(workspaceRoot);
  return out;
}

function listTrackedPeerFiles(workspaceRoot: string): string[] {
  if (!fs.existsSync(path.join(workspaceRoot, ".git"))) {
    return walkWorkspaceSourceFiles(workspaceRoot, 400);
  }
  try {
    const out = execFileSync("git", ["ls-files"], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((f) => /\.(?:[cm]?[jt]sx?|py|go|rs)$/.test(f));
  } catch {
    return walkWorkspaceSourceFiles(workspaceRoot, 400);
  }
}

function stripStringsAndRegexes(line: string, relPath = ""): string {
  const isPy = relPath.endsWith(".py");
  // Single left-to-right pass prevents URLs ("https://...") from being chopped at // before quotes
  const tokenRe = isPy
    ? /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#.*$)/g
    : /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\/(?:\\.|[^/\\\r\n])+\/[gimsuy]*|\/\/.*$)/g;
  return line.replace(tokenRe, (m) => {
    if (m.startsWith("//") || (isPy && m.startsWith("#"))) return "";
    if (m.startsWith("/")) return "//";
    return '""';
  });
}

function maskMultiLineLiterals(fullContent: string): string[] {
  const masked = fullContent
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ""))
    .replace(/`(?:\\[\s\S]|[^`\\])*`/g, (m) => (m.includes("\n") ? m.replace(/[^\n]/g, "") : m));
  return masked.split(/\r?\n/);
}

/**
 * Inspects single-file added/existing content for fast-path checks (used by both hooks and diff audit).
 */
export function inspectFileFastPatterns(
  relPath: string,
  addedLines: Array<{ line: number; text: string }>,
  fullContent?: string
): ContradictionFinding[] {
  const findings: ContradictionFinding[] = [];
  const isCode = /\.(?:[cm]?[jt]sx?|py|go|rs|java)$/.test(relPath);
  if (!isCode || isTestFile(relPath)) return findings;

  const maskedLines = fullContent ? maskMultiLineLiterals(fullContent) : undefined;

  for (const { line, text } of addedLines) {
    const effectiveText = maskedLines ? (maskedLines[line - 1] ?? text) : text;
    const codeOnly = stripStringsAndRegexes(effectiveText, relPath);

    if (/catch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(codeOnly) || /\bexcept(?:\s+\w+)?:\s*pass\b/.test(codeOnly)) {
      findings.push({
        id: "DIFF_SWALLOWED_ERROR",
        fingerprint: makeFingerprint(["DIFF_SWALLOWED_ERROR", relPath, line]),
        verdict: "PATCH_WRONG_LAYER",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Error handling in '${relPath}' surfaces or handles failures explicitly`,
        evidence: `${relPath}:${line} introduces an empty catch/except-pass block that silently swallows errors.`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Log, handle, or rethrow the error with context instead of swallowing it silently."
        }
      });
    }

    if (
      /throw\s+new\s+Error\s*\(\s*["']not implemented/i.test(text) ||
      /\braise\s+NotImplementedError\b/.test(codeOnly) ||
      /(?:\/\/|#)\s*(?:TODO|FIXME|XXX)\s*:/.test(text)
    ) {
      findings.push({
        id: "DIFF_INCOMPLETE_STUB",
        fingerprint: makeFingerprint(["DIFF_INCOMPLETE_STUB", relPath, line]),
        verdict: "UNVERIFIED_CLAIM",
        tier: "TIER2_HEURISTIC",
        severity: "MEDIUM",
        claim: `Changed code in '${relPath}' is complete and not a placeholder stub`,
        evidence: `${relPath}:${line} introduces stub/TODO marker: ${text.trim().slice(0, 100)}`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Complete the implementation or track the remaining work explicitly."
        }
      });
    }

    if (/\b(?:eval|new Function)\s*\(/.test(codeOnly)) {
      findings.push({
        id: "DIFF_INJECTION_SINK",
        fingerprint: makeFingerprint(["DIFF_INJECTION_SINK", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Changed code in '${relPath}' avoids unsafe dynamic code evaluation`,
        evidence: `${relPath}:${line} introduces dynamic eval/new Function sink: ${text.trim().slice(0, 100)}`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Replace eval/new Function with safe parsing or explicit structured lookups."
        }
      });
    }

    if (/\bas\s+any\b/.test(codeOnly) && !/\/\/\s*contradiction-ignore/.test(text)) {
      findings.push({
        id: "DIFF_TYPE_ESCAPE_ANY",
        fingerprint: makeFingerprint(["DIFF_TYPE_ESCAPE_ANY", relPath, line]),
        verdict: "PATCH_WRONG_LAYER",
        tier: "TIER2_HEURISTIC",
        severity: "MEDIUM",
        claim: `Types in '${relPath}' align cleanly without unsafe 'as any' casts`,
        evidence: `${relPath}:${line} introduces 'as any' cast, potentially masking an upstream contract mismatch.`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Fix the underlying type definition or narrow with a runtime type guard instead of 'as any'."
        }
      });
    }
  }

  return findings;
}

function getPreviousFileContent(workspaceRoot: string, relPath: string, baseRef?: string): string | null {
  try {
    const ref = baseRef ? `${baseRef}:${relPath}` : `HEAD:${relPath}`;
    return execFileSync("git", ["show", ref], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 5 * 1024 * 1024
    });
  } catch {
    return null;
  }
}

function extractTsFunctionRequiredCounts(
  ts: typeof import("typescript"),
  filePath: string,
  content: string
): Map<string, number> {
  const counts = new Map<string, number>();
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);

  const countReq = (params: readonly import("typescript").ParameterDeclaration[]): number =>
    params.filter((p) => !p.questionToken && !p.initializer && !p.dotDotDotToken).length;

  sf.forEachChild((node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      counts.set(node.name.text, countReq(node.parameters));
    } else if (ts.isClassDeclaration(node)) {
      for (const member of node.members) {
        if (ts.isMethodDeclaration(member) && ts.isIdentifier(member.name)) {
          counts.set(member.name.text, countReq(member.parameters));
        }
      }
    } else if (ts.isVariableStatement(node)) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          counts.set(decl.name.text, countReq(decl.initializer.parameters));
        }
      }
    }
  });
  return counts;
}

/**
 * Checks whether an exported TS/JS function or arrow function increased its required parameter count
 * compared to HEAD/baseRef while callers in peer files still pass fewer arguments.
 */
async function detectSignatureDriftCallers(
  workspaceRoot: string,
  parsedFiles: ParsedDiffFile[],
  peerFiles: string[],
  baseRef?: string
): Promise<ContradictionFinding[]> {
  const findings: ContradictionFinding[] = [];
  const tsFiles = parsedFiles.filter((f) => /\.[cm]?[jt]sx?$/.test(f.relPath) && !isTestFile(f.relPath));
  if (tsFiles.length === 0) return findings;

  let ts: typeof import("typescript");
  try {
    ts = await import("typescript");
  } catch {
    return findings;
  }

  const changedSymbols: Array<{ file: string; name: string; newReq: number; oldReq: number }> = [];

  for (const pf of tsFiles) {
    const abs = path.resolve(workspaceRoot, pf.relPath);
    if (!fs.existsSync(abs)) continue;
    const prevContent = getPreviousFileContent(workspaceRoot, pf.relPath, baseRef);
    if (!prevContent) continue;

    const currContent = fs.readFileSync(abs, "utf8");
    const oldCounts = extractTsFunctionRequiredCounts(ts, abs, prevContent);
    const newCounts = extractTsFunctionRequiredCounts(ts, abs, currContent);

    for (const [name, newReq] of newCounts.entries()) {
      const oldReq = oldCounts.get(name);
      if (oldReq !== undefined && newReq > oldReq) {
        changedSymbols.push({ file: pf.relPath, name, newReq, oldReq });
      }
    }
  }

  if (changedSymbols.length === 0) return findings;

  for (const peerRel of peerFiles) {
    if (!/\.[cm]?[jt]sx?$/.test(peerRel)) continue;
    const abs = path.resolve(workspaceRoot, peerRel);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, "utf8");
    let sf: import("typescript").SourceFile | undefined;

    for (const sym of changedSymbols) {
      if (peerRel === sym.file || !content.includes(`${sym.name}(`)) continue;
      const calleeBase = path.basename(sym.file).replace(/\.[cm]?[jt]sx?$/, "");
      if (calleeBase && calleeBase !== "index" && !content.includes(calleeBase)) continue;
      sf ??= ts.createSourceFile(abs, content, ts.ScriptTarget.Latest, true);

      const visit = (node: import("typescript").Node): void => {
        if (ts.isCallExpression(node)) {
          let calledName: string | undefined;
          if (ts.isIdentifier(node.expression)) {
            calledName = node.expression.text;
          } else if (ts.isPropertyAccessExpression(node.expression)) {
            const objText = node.expression.expression.getText(sf);
            if (objText === calleeBase || new RegExp(`import\\s*\\*\\s*as\\s+${objText}\\b`).test(content)) {
              calledName = node.expression.name.text;
            }
          }

          if (calledName === sym.name && node.arguments.length < sym.newReq) {
            const hasSpread = node.arguments.some((a) => ts.isSpreadElement(a));
            if (!hasSpread) {
              const pos = sf!.getLineAndCharacterOfPosition(node.getStart(sf));
              findings.push({
                id: "DIFF_BROKEN_CALLER",
                fingerprint: makeFingerprint(["DIFF_BROKEN_CALLER", peerRel, pos.line + 1, sym.name]),
                verdict: "CONTRADICTED_BY_EVIDENCE",
                tier: "TIER1_SOUND",
                severity: "BLOCKER",
                claim: `All callers of '${sym.name}' satisfy its updated parameter signature`,
                evidence: `${peerRel}:${pos.line + 1} calls ${sym.name}(...) with ${node.arguments.length} arg(s), but ${sym.file} now requires >= ${sym.newReq} (was ${sym.oldReq}).`,
                file: peerRel,
                line: pos.line + 1,
                suggestedFix: {
                  description: `Update call to '${sym.name}' at ${peerRel}:${pos.line + 1} to pass ${sym.newReq} required arguments.`
                }
              });
            }
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }
  }

  return findings;
}

export async function auditSingleFileContent(options: {
  relPath: string;
  content: string;
  addedLines: Array<{ line: number; text: string }>;
  removedLines?: Array<{ line: number; text: string }>;
}): Promise<ContradictionFinding[]> {
  const { relPath, content, addedLines, removedLines = [] } = options;
  const out: ContradictionFinding[] = [];
  if (isRuleOrSettingsFile(relPath)) {
    out.push(...scanInstructionContent(content, relPath));
  }
  const fastFindings = inspectFileFastPatterns(relPath, addedLines, content);
  const astFindings = await analyzeFileWithTreeSitter(relPath, content);
  const astCatchLines = new Set(
    astFindings
      .filter((a) => a.id === "AST_EMPTY_CATCH" || a.id === "AST_EMPTY_EXCEPT_PASS")
      .map((a) => a.line)
  );
  out.push(
    ...fastFindings.filter((f) => !(f.id === "DIFF_SWALLOWED_ERROR" && astCatchLines.has(f.line))),
    ...astFindings,
    ...inspectSecurityCwes(relPath, content, addedLines),
    ...inspectRouteIntegrity(relPath, content),
    ...inspectTestIntegrity({
      relPath,
      content,
      addedLines: addedLines.map((l) => l.text),
      removedLines: removedLines.map((l) => l.text)
    })
  );
  return out;
}

export async function contradictDiff(
  workspaceRoot: string,
  options: { staged?: boolean; baseRef?: string; targetFiles?: string[] } = {}
): Promise<ContradictionFinding[]> {
  const root = path.resolve(workspaceRoot);
  const config = loadConfig(root);
  const findings: ContradictionFinding[] = [];
  const invariants = loadInvariants(root);
  const isGitRepo = fs.existsSync(path.join(root, ".git"));

  let parsedFiles: ParsedDiffFile[];
  if (options.targetFiles) {
    parsedFiles = options.targetFiles.map((f) => {
      const abs = path.resolve(root, f);
      const relPath = toPosixRel(root, abs);
      const content = fs.existsSync(abs) && fs.statSync(abs).isFile() ? fs.readFileSync(abs, "utf8") : "";
      const addedLines = content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text }));
      return { relPath, addedLines, removedLines: [] } satisfies ParsedDiffFile;
    });
  } else if (!isGitRepo) {
    // Non-git fallback: scan workspace source files directly rather than returning empty
    parsedFiles = walkWorkspaceSourceFiles(root, 200).map((relPath) => {
      const abs = path.resolve(root, relPath);
      const content = fs.readFileSync(abs, "utf8");
      const addedLines = content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text }));
      return { relPath, addedLines, removedLines: [] } satisfies ParsedDiffFile;
    });
  } else {
    parsedFiles = parseUnifiedDiff(collectGitDiffText(root, options));
    if (!options.staged && !options.baseRef) {
      for (const untracked of collectUntrackedSourceFiles(root)) {
        const abs = path.resolve(root, untracked);
        if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
        if (parsedFiles.some((p) => p.relPath === untracked)) continue;
        const content = fs.readFileSync(abs, "utf8");
        parsedFiles.push({
          relPath: untracked,
          addedLines: content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text })),
          removedLines: []
        });
      }
    }
  }

  let addedProdLines = 0;
  let addedTestLines = 0;
  const changedRelPaths: string[] = [];

  for (const pf of parsedFiles) {
    if (matchesGlob(pf.relPath, config.ignorePaths)) continue;
    changedRelPaths.push(pf.relPath);
    const abs = path.resolve(root, pf.relPath);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const content = fs.readFileSync(abs, "utf8");

    if (isTestFile(pf.relPath)) addedTestLines += pf.addedLines.length;
    else if (/\.(?:[cm]?[jt]sx?|py|go|rs|java)$/.test(pf.relPath)) addedProdLines += pf.addedLines.length;

    findings.push(...evaluateInvariantsOnFile(root, pf.relPath, invariants));
    findings.push(
      ...(await auditSingleFileContent({
        relPath: pf.relPath,
        content,
        addedLines: pf.addedLines,
        removedLines: pf.removedLines
      }))
    );
  }

  const peerFiles = listTrackedPeerFiles(root);
  if (isGitRepo) {
    findings.push(...(await detectSignatureDriftCallers(root, parsedFiles, peerFiles, options.baseRef)));
  }
  findings.push(...auditEnvContracts(root, changedRelPaths));
  const tsTargets = changedRelPaths
    .filter((p) => /\.[cm]?[jt]sx?$/.test(p))
    .map((p) => path.resolve(root, p));
  if (tsTargets.length > 0) {
    const sharedBundle = await loadTsWorkspaceProgram(root, tsTargets, false);
    if (fs.existsSync(path.join(root, "tsconfig.json"))) {
      findings.push(...(await analyzeArchitectureGraph(root, sharedBundle)));
    }
    findings.push(...(await auditAsyncLifecycles(root, changedRelPaths, sharedBundle)));
  }
  findings.push(
    ...inspectStructuralErosion({
      workspaceRoot: root,
      changedFiles: changedRelPaths,
      peerSourceFiles: peerFiles,
      addedProdLines,
      addedTestLines
    })
  );

  const seen = new Set<string>();
  return findings.filter((f) => {
    if (seen.has(f.fingerprint)) return false;
    seen.add(f.fingerprint);
    return true;
  });
}
