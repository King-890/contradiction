import * as fs from "node:fs";
import * as path from "node:path";
import yaml from "js-yaml";
import { makeFingerprint, matchesGlob, toPosixRel } from "./config.js";
import type { ContradictionFinding, InvariantRule } from "./types.js";

export const DEFAULT_INVARIANTS: InvariantRule[] = [
  {
    id: "INV_NO_PRIVATE_KEYS",
    description: "Source files must never contain private cryptographic keys",
    severity: "BLOCKER",
    forbiddenRegex: "-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
  },
  {
    id: "INV_NO_HARDCODED_TOKENS",
    description: "Source files must never hardcode cloud or API bearer tokens",
    severity: "BLOCKER",
    forbiddenRegex:
      "(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9]{20,})"
  }
];

function matchesAnyGlob(relPath: string, globs?: string[]): boolean {
  if (!globs || globs.length === 0) return true;
  return matchesGlob(relPath, globs);
}

export function loadInvariants(workspaceRoot: string): InvariantRule[] {
  const filePath = path.join(workspaceRoot, ".contradiction", "invariants.yml");
  if (!fs.existsSync(filePath)) return [...DEFAULT_INVARIANTS];

  try {
    const parsed = yaml.load(fs.readFileSync(filePath, "utf8")) as
      | { invariants?: InvariantRule[]; rules?: InvariantRule[] }
      | InvariantRule[]
      | null;
    const custom = Array.isArray(parsed)
      ? parsed
      : (parsed?.invariants ?? parsed?.rules ?? []);
    return [...DEFAULT_INVARIANTS, ...custom.filter((r) => Boolean(r?.id))];
  } catch {
    return [...DEFAULT_INVARIANTS];
  }
}

export function addInvariant(workspaceRoot: string, rule: InvariantRule): string {
  const filePath = path.join(workspaceRoot, ".contradiction", "invariants.yml");
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  let existing: InvariantRule[] = [];
  if (fs.existsSync(filePath)) {
    const parsed = yaml.load(fs.readFileSync(filePath, "utf8")) as
      | { invariants?: InvariantRule[] }
      | null;
    existing = parsed?.invariants ?? [];
  }
  const filtered = existing.filter((r) => r.id !== rule.id);
  filtered.push(rule);
  fs.writeFileSync(filePath, yaml.dump({ invariants: filtered }), "utf8");
  return filePath;
}

export function removeInvariant(workspaceRoot: string, ruleId: string): boolean {
  const filePath = path.join(workspaceRoot, ".contradiction", "invariants.yml");
  if (!fs.existsSync(filePath)) return false;
  const parsed = yaml.load(fs.readFileSync(filePath, "utf8")) as
    | { invariants?: InvariantRule[] }
    | null;
  const existing = parsed?.invariants ?? [];
  const filtered = existing.filter((r) => r.id !== ruleId);
  if (filtered.length === existing.length) return false;
  fs.writeFileSync(filePath, yaml.dump({ invariants: filtered }), "utf8");
  return true;
}

export function evaluateInvariantsOnFile(
  workspaceRoot: string,
  absOrRelFile: string,
  rules: InvariantRule[]
): ContradictionFinding[] {
  const abs = path.resolve(workspaceRoot, absOrRelFile);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) return [];
  const rel = toPosixRel(workspaceRoot, abs);
  // Skip checking invariants definitions themselves or tests of secret scanners when explicitly marked
  if (rel.startsWith(".contradiction/")) return [];

  let content: string;
  try {
    content = fs.readFileSync(abs, "utf8");
  } catch {
    return [];
  }
  const lines = content.split(/\r?\n/);
  const findings: ContradictionFinding[] = [];

  for (const rule of rules) {
    if (!matchesAnyGlob(rel, rule.paths)) continue;

    if (rule.forbiddenRegex) {
      const re = new RegExp(rule.forbiddenRegex);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? "";
        if (re.test(line)) {
          findings.push({
            id: rule.id,
            fingerprint: makeFingerprint([rule.id, rel, i + 1]),
            verdict: "CONTRADICTED_BY_EVIDENCE",
            tier: "TIER1_SOUND",
            severity: rule.severity,
            claim: rule.description,
            evidence: `${rel}:${i + 1} matched forbidden invariant pattern /${rule.forbiddenRegex}/.`,
            file: rel,
            line: i + 1,
            suggestedFix: {
              description: `Remove or refactor the violating pattern at ${rel}:${i + 1} (move secrets to env vars).`
            }
          });
        }
      }
    }

    if (rule.requiredRegex) {
      const re = new RegExp(rule.requiredRegex);
      if (!re.test(content)) {
        findings.push({
          id: rule.id,
          fingerprint: makeFingerprint([rule.id, rel]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER1_SOUND",
          severity: rule.severity,
          claim: rule.description,
          evidence: `${rel} is missing required invariant pattern /${rule.requiredRegex}/.`,
          file: rel,
          line: 1,
          suggestedFix: {
            description: `Add required construct matching /${rule.requiredRegex}/ to ${rel}.`
          }
        });
      }
    }

    if (rule.forbiddenImport) {
      const escapedImport = rule.forbiddenImport.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const importRe = new RegExp(
        `(?:from\\s+["']${escapedImport}|require\\(["']${escapedImport}|import\\s+${escapedImport})`
      );
      for (let i = 0; i < lines.length; i++) {
        if (importRe.test(lines[i] ?? "")) {
          findings.push({
            id: rule.id,
            fingerprint: makeFingerprint([rule.id, rel, i + 1]),
            verdict: "CONTRADICTED_BY_EVIDENCE",
            tier: "TIER1_SOUND",
            severity: rule.severity,
            claim: rule.description,
            evidence: `${rel}:${i + 1} imports forbidden module '${rule.forbiddenImport}'.`,
            file: rel,
            line: i + 1,
            suggestedFix: {
              description: `Replace forbidden import '${rule.forbiddenImport}' at ${rel}:${i + 1}.`
            }
          });
        }
      }
    }
  }

  return findings;
}
