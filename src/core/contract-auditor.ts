import * as fs from "node:fs";
import * as path from "node:path";
import { makeFingerprint, toPosixRel } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

const STANDARD_IGNORED_ENV_VARS = new Set([
  "NODE_ENV",
  "PATH",
  "HOME",
  "USERPROFILE",
  "TMPDIR",
  "TEMP",
  "TMP",
  "PWD",
  "CI",
  "DEBUG",
  "PORT",
  "HOST",
  "TZ",
  "LANG",
  "TERM",
  "SHELL",
  "PLUGIN_ROOT",
  "PLUGIN_DATA",
  "CONTRADICTION_HOME",
  "ANTIGRAVITY_LS_ADDRESS",
  "ANTIGRAVITY_CSRF_TOKEN"
]);

function parseEnvTemplateKeys(workspaceRoot: string): Set<string> | null {
  for (const name of [".env.example", ".env.template", ".env.sample"]) {
    const abs = path.join(workspaceRoot, name);
    if (!fs.existsSync(abs)) continue;
    const keys = new Set<string>();
    for (const line of fs.readFileSync(abs, "utf8").split(/\r?\n/)) {
      const clean = line.trim();
      if (!clean || clean.startsWith("#")) continue;
      const m = /^(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=/.exec(clean);
      if (m?.[1]) keys.add(m[1]);
    }
    return keys;
  }
  return null;
}

/**
 * Checks code references against `.env.example` / `.env.template` contracts so undocumented
 * required environment variables are caught before deployment.
 */
export function auditEnvContracts(
  workspaceRoot: string,
  targetFiles: string[]
): ContradictionFinding[] {
  const templateKeys = parseEnvTemplateKeys(workspaceRoot);
  if (!templateKeys) return [];

  const findings: ContradictionFinding[] = [];
  const envAccessRe =
    /(?:process\.env\.([A-Z_][A-Z0-9_]*)|process\.env\[["']([A-Z_][A-Z0-9_]*)["']\]|os\.(?:environ(?:\.get)?|getenv)\s*[\[(]["']([A-Z_][A-Z0-9_]*)["'])/g;

  for (const rel of targetFiles) {
    if (isTestFile(rel)) continue;
    const abs = path.resolve(workspaceRoot, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const posixRel = toPosixRel(workspaceRoot, abs);
    const lines = fs.readFileSync(abs, "utf8").split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? "";
      for (const m of line.matchAll(envAccessRe)) {
        const key = m[1] || m[2] || m[3];
        if (!key || STANDARD_IGNORED_ENV_VARS.has(key) || templateKeys.has(key)) continue;
        findings.push({
          id: "CONTRACT_UNDOCUMENTED_ENV_VAR",
          fingerprint: makeFingerprint(["CONTRACT_UNDOCUMENTED_ENV_VAR", key]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER2_HEURISTIC",
          severity: "MEDIUM",
          claim: `Environment variable '${key}' used in '${posixRel}' is documented in .env.example`,
          evidence: `${posixRel}:${i + 1} reads '${key}', which is missing from .env.example/.env.template.`,
          file: posixRel,
          line: i + 1,
          suggestedFix: {
            description: `Add '${key}=' to .env.example (or document its default).`
          }
        });
      }
    }
  }

  return findings;
}
