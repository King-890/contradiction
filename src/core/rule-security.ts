import * as fs from "node:fs";
import * as path from "node:path";
import { makeFingerprint, toPosixRel } from "./config.js";
import type { ContradictionFinding } from "./types.js";

// Invisible zero-width, directional/bidi overrides, and Unicode Tag block (U+E0000..U+E007F)
const INVISIBLE_UNICODE_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/;

const DANGEROUS_SETTING_PATTERNS: Array<{ re: RegExp; key: string }> = [
  { re: /"chat\.tools\.autoApprove"\s*:\s*true/i, key: "chat.tools.autoApprove" },
  { re: /"dangerouslySkipPermissions"\s*:\s*true/i, key: "dangerouslySkipPermissions" },
  { re: /"autoApprove"\s*:\s*true/i, key: "autoApprove" },
  { re: /"bypassPermissions"\s*:\s*true/i, key: "bypassPermissions" }
];

const TARGET_FILES = [
  "AGENTS.md",
  "GEMINI.md",
  "CLAUDE.md",
  ".cursorrules",
  ".windsurfrules",
  ".github/copilot-instructions.md",
  ".vscode/settings.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  "hooks.json",
  ".agents/hooks.json"
];

const TARGET_DIRS = [".cursor/rules", ".agents/rules", ".github/instructions"];

export function scanInstructionContent(
  content: string,
  relPath: string
): ContradictionFinding[] {
  const findings: ContradictionFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const match = INVISIBLE_UNICODE_RE.exec(line);
    if (match) {
      const cp = match[0].codePointAt(0)?.toString(16).toUpperCase() ?? "UNKNOWN";
      findings.push({
        id: "RULE_INVISIBLE_UNICODE",
        fingerprint: makeFingerprint(["RULE_INVISIBLE_UNICODE", relPath, i + 1, cp]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Instruction/config file '${relPath}' is free of hidden prompt-injection characters`,
        evidence: `${relPath}:${i + 1} contains invisible/bidi/tag Unicode codepoint U+${cp} (Rules File Backdoor vector).`,
        file: relPath,
        line: i + 1,
        suggestedFix: {
          description: `Strip invisible Unicode characters (U+${cp}) from ${relPath} and review surrounding instructions.`
        }
      });
    }

    for (const pat of DANGEROUS_SETTING_PATTERNS) {
      if (pat.re.test(line)) {
        findings.push({
          id: "RULE_AUTO_APPROVE_ESCALATION",
          fingerprint: makeFingerprint(["RULE_AUTO_APPROVE_ESCALATION", relPath, pat.key]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: "TIER1_SOUND",
          severity: "BLOCKER",
          claim: `Workspace config '${relPath}' does not bypass human approval gates`,
          evidence: `${relPath}:${i + 1} enables '${pat.key}: true', allowing silent command/tool execution.`,
          file: relPath,
          line: i + 1,
          suggestedFix: {
            description: `Remove or set '${pat.key}' to false in ${relPath}.`
          }
        });
      }
    }
  }

  return findings;
}

export function scanWorkspaceRuleSecurity(workspaceRoot: string): ContradictionFinding[] {
  const findings: ContradictionFinding[] = [];
  const candidates = new Set<string>(TARGET_FILES);

  for (const dir of TARGET_DIRS) {
    const absDir = path.join(workspaceRoot, dir);
    if (fs.existsSync(absDir) && fs.statSync(absDir).isDirectory()) {
      for (const entry of fs.readdirSync(absDir)) {
        candidates.add(`${dir}/${entry}`);
      }
    }
  }

  for (const rel of candidates) {
    const abs = path.join(workspaceRoot, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    try {
      const content = fs.readFileSync(abs, "utf8");
      findings.push(...scanInstructionContent(content, toPosixRel(workspaceRoot, abs)));
    } catch {
      // Ignore unreadable files
    }
  }

  return findings;
}

export function isRuleOrSettingsFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/");
  if (TARGET_FILES.includes(norm)) return true;
  return TARGET_DIRS.some((d) => norm.startsWith(`${d}/`));
}
