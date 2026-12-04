import * as fs from "node:fs";
import { builtinModules } from "node:module";
import * as path from "node:path";
import { makeFingerprint, safeReadJson } from "./config.js";
import type { ContradictionFinding } from "./types.js";

const NODE_BUILTINS = new Set(builtinModules.flatMap((m) => [m, `node:${m}`]));

function collectWorkspaceBasenames(root: string, maxFiles = 1500): Set<string> {
  const basenames = new Set<string>();
  const skip = new Set(["node_modules", ".git", "dist", "coverage", ".next", "target", ".venv", "venv"]);
  const stack = [root];
  while (stack.length > 0 && basenames.size < maxFiles) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (skip.has(entry.name)) continue;
      if (entry.isDirectory()) {
        stack.push(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        basenames.add(entry.name);
      }
    }
  }
  return basenames;
}

function getManifestDeclaredPackages(workspaceRoot: string): Set<string> {
  const declared = new Set<string>();
  const pkg = safeReadJson<{
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  }>(path.join(workspaceRoot, "package.json"));

  for (const map of [pkg?.dependencies, pkg?.devDependencies, pkg?.peerDependencies, pkg?.optionalDependencies]) {
    if (!map) continue;
    for (const k of Object.keys(map)) declared.add(k);
  }

  const reqPath = path.join(workspaceRoot, "requirements.txt");
  if (fs.existsSync(reqPath)) {
    for (const line of fs.readFileSync(reqPath, "utf8").split(/\r?\n/)) {
      const m = /^([A-Za-z0-9_.-]+)/.exec(line.trim().replace(/#.*/, ""));
      if (m?.[1]) declared.add(m[1].toLowerCase());
    }
  }

  const pyPath = path.join(workspaceRoot, "pyproject.toml");
  if (fs.existsSync(pyPath)) {
    const raw = fs.readFileSync(pyPath, "utf8");
    for (const m of raw.matchAll(/["']([A-Za-z0-9_.-]+)(?:[><=!~].*)?["']/g)) {
      if (m[1]) declared.add(m[1].toLowerCase());
    }
  }
  return declared;
}

function getPackageJsonScripts(workspaceRoot: string): Set<string> {
  const pkg = safeReadJson<{ scripts?: Record<string, string> }>(
    path.join(workspaceRoot, "package.json")
  );
  return new Set(Object.keys(pkg?.scripts ?? {}));
}

function fileHasExportedSymbol(absFilePath: string, symbolName: string): boolean {
  try {
    const content = fs.readFileSync(absFilePath, "utf8");
    const escaped = symbolName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return [
      new RegExp(`export\\s+(?:async\\s+)?(?:function|class|const|let|var|type|interface|enum)\\s+${escaped}\\b`),
      new RegExp(`export\\s*\\{[^}]*\\b${escaped}\\b[^}]*\\}`),
      new RegExp(`^def\\s+${escaped}\\s*\\(`, "m"),
      new RegExp(`^class\\s+${escaped}\\b`, "m"),
      new RegExp(`pub\\s+(?:fn|struct|enum|trait|type)\\s+${escaped}\\b`)
    ].some((re) => re.test(content));
  } catch {
    return false;
  }
}

function auditFilePathClaims(
  root: string,
  claimText: string,
  findings: ContradictionFinding[],
  verifiedClaims: string[]
): void {
  const fileTokenRe =
    /`((?:\.[A-Za-z0-9_-]{2,}|[A-Za-z0-9_-])[A-Za-z0-9_./-]*\.(?:[cm]?[jt]sx?|py|go|rs|java|json|ya?ml|md|toml))(?::(\d+))?`/g;
  const checkedPaths = new Set<string>();
  const workspaceBasenames = collectWorkspaceBasenames(root);
  for (const m of claimText.matchAll(fileTokenRe)) {
    const rel = m[1];
    const claimedLine = m[2] ? Number(m[2]) : undefined;
    if (!rel || checkedPaths.has(`${rel}:${claimedLine ?? ""}`)) continue;
    checkedPaths.add(`${rel}:${claimedLine ?? ""}`);

    const abs = path.resolve(root, rel);
    if (!fs.existsSync(abs)) {
      if (!rel.includes("/") && claimedLine === undefined && workspaceBasenames.has(rel)) {
        verifiedClaims.push(`file-basename:${rel}`);
        continue;
      }
      findings.push({
        id: "CLAIM_MISSING_FILE",
        fingerprint: makeFingerprint(["CLAIM_MISSING_FILE", rel]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Referenced file '${rel}' exists in workspace`,
        evidence: `File '${rel}' does not exist at '${abs}'.`,
        file: rel,
        line: 1,
        suggestedFix: { description: `Verify the exact path or create '${rel}' if it is a planned new file.` }
      });
      continue;
    }

    if (claimedLine !== undefined) {
      const lineCount = fs.readFileSync(abs, "utf8").split(/\r?\n/).length;
      if (claimedLine > lineCount || claimedLine < 1) {
        findings.push({
          id: "CLAIM_INVALID_LINE_REF",
          fingerprint: makeFingerprint(["CLAIM_INVALID_LINE_REF", rel, claimedLine]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER1_SOUND",
          severity: "MEDIUM",
          claim: `Line reference '${rel}:${claimedLine}' is within file bounds`,
          evidence: `'${rel}' only has ${lineCount} line(s), cannot reference line ${claimedLine}.`,
          file: rel,
          line: lineCount
        });
        continue;
      }
    }
    verifiedClaims.push(`file:${rel}`);
  }
}

function auditScriptClaims(
  root: string,
  claimText: string,
  findings: ContradictionFinding[],
  verifiedClaims: string[]
): void {
  if (!fs.existsSync(path.join(root, "package.json"))) return;
  const scripts = getPackageJsonScripts(root);
  const scriptRe = /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]+)\b/g;
  const builtinCmds = new Set([
    "install",
    "i",
    "add",
    "remove",
    "uninstall",
    "link",
    "unlink",
    "pack",
    "publish",
    "update",
    "audit",
    "view",
    "version",
    "login",
    "whoami",
    "cache",
    "ls",
    "config",
    "outdated",
    "prune",
    "test",
    "ci",
    "init",
    "exec",
    "dlx",
    "x",
    "run"
  ]);

  for (const m of claimText.matchAll(scriptRe)) {
    const scriptName = m[1];
    if (!scriptName || builtinCmds.has(scriptName)) continue;
    if (!scripts.has(scriptName)) {
      findings.push({
        id: "CLAIM_MISSING_NPM_SCRIPT",
        fingerprint: makeFingerprint(["CLAIM_MISSING_NPM_SCRIPT", scriptName]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Package script '${scriptName}' exists in package.json`,
        evidence: `package.json scripts (${Array.from(scripts).join(", ") || "none"}) do not define '${scriptName}'.`,
        file: "package.json",
        line: 1,
        suggestedFix: { description: `Use an existing script or add '${scriptName}' to package.json.` }
      });
    } else {
      verifiedClaims.push(`script:${scriptName}`);
    }
  }
}

function auditSymbolAndPackageClaims(
  root: string,
  claimText: string,
  findings: ContradictionFinding[],
  verifiedClaims: string[]
): void {
  for (const rawLine of claimText.split(/\r?\n/)) {
    const lineFiles = Array.from(
      rawLine.matchAll(/`([A-Za-z0-9_./-]+\.(?:[cm]?[jt]sx?|py|rs))(?::\d+)?`/g)
    )
      .map((m) => m[1])
      .filter((f): f is string => typeof f === "string")
      .filter((f) => fs.existsSync(path.resolve(root, f)));

    const symRe =
      /(?:function|class|export|symbol|method)\s+`([A-Za-z_][A-Za-z0-9_]*)`(?:\s+(?:in|from|of)\s+`([A-Za-z0-9_./-]+\.(?:[cm]?[jt]sx?|py|rs))(?::\d+)?`)?/g;
    for (const sm of rawLine.matchAll(symRe)) {
      const symName = sm[1];
      const explicitFile = sm[2];
      const candidateFiles = explicitFile ? [explicitFile] : lineFiles;
      if (!symName || candidateFiles.length === 0) continue;

      const foundInAny = candidateFiles.some((f) => {
        const abs = path.resolve(root, f);
        return fs.existsSync(abs) && fileHasExportedSymbol(abs, symName);
      });

      const primaryFile = candidateFiles[0]!;
      if (!foundInAny) {
        findings.push({
          id: "CLAIM_MISSING_SYMBOL",
          fingerprint: makeFingerprint(["CLAIM_MISSING_SYMBOL", primaryFile, symName]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER1_SOUND",
          severity: "HIGH",
          claim: `Symbol '${symName}' is exported/defined in '${primaryFile}'`,
          evidence: `Could not locate exported definition '${symName}' in '${primaryFile}'.`,
          file: primaryFile,
          line: 1
        });
      } else {
        verifiedClaims.push(`symbol:${primaryFile}#${symName}`);
      }
    }
  }

  const declaredPackages = getManifestDeclaredPackages(root);
  const importClaimRe = /(?:from|import)\s+["']([@a-zA-Z0-9_.-]+(?:\/[a-zA-Z0-9_.-]+)?)["']/g;
  for (const m of claimText.matchAll(importClaimRe)) {
    const mod = m[1];
    if (!mod || mod.startsWith(".") || mod.startsWith("node:") || NODE_BUILTINS.has(mod)) continue;
    const pkgName = mod.startsWith("@") ? mod.split("/").slice(0, 2).join("/") : mod.split("/")[0]!;
    if (NODE_BUILTINS.has(pkgName)) continue;
    if (declaredPackages.size > 0 && !declaredPackages.has(pkgName)) {
      findings.push({
        id: "CLAIM_UNDECLARED_PACKAGE",
        fingerprint: makeFingerprint(["CLAIM_UNDECLARED_PACKAGE", pkgName]),
        verdict: "UNVERIFIED_CLAIM",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Package '${pkgName}' is declared in project dependencies`,
        evidence: `'${pkgName}' is referenced in code/plan snippet but is missing from package.json / requirements.txt / pyproject.toml.`,
        suggestedFix: { description: `Verify '${pkgName}' on npm/PyPI with contradict_deep_research before installing it.` }
      });
    }
  }
}

/**
 * Extracts concrete factual claims from markdown plans, specs, or PR descriptions
 * and verifies them against the real workspace filesystem, manifests, and symbols.
 */
export function auditClaims(
  workspaceRoot: string,
  claimText: string
): { findings: ContradictionFinding[]; verifiedClaims: string[] } {
  const root = path.resolve(workspaceRoot);
  const findings: ContradictionFinding[] = [];
  const verifiedClaims: string[] = [];

  auditFilePathClaims(root, claimText, findings, verifiedClaims);
  auditScriptClaims(root, claimText, findings, verifiedClaims);
  auditSymbolAndPackageClaims(root, claimText, findings, verifiedClaims);

  return { findings, verifiedClaims };
}
