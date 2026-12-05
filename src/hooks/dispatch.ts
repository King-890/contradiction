import * as fs from "node:fs";
import * as path from "node:path";
import { loadConfig, makeFingerprint, toPosixRel } from "../core/config.js";
import { inspectFileFastPatterns } from "../core/diff-contradictor.js";
import { evaluateInvariantsOnFile, loadInvariants } from "../core/invariants.js";
import {
  captureSpecAnchor,
  getUnverifiedFiles,
  loadLedger,
  markFileDirty,
  markVerificationResult,
  saveLedger
} from "../core/ledger.js";
import { profileProject } from "../core/profiler.js";
import {
  isRuleOrSettingsFile,
  scanInstructionContent,
  scanWorkspaceRuleSecurity
} from "../core/rule-security.js";
import { inspectSecurityCwes } from "../core/security-cwe.js";
import { applyTelemetryFilters, recordRuleTriggers } from "../core/telemetry.js";
import { inspectTestIntegrity } from "../core/test-integrity.js";
import type { ContradictionConfig, ContradictionFinding, SessionLedger } from "../core/types.js";
import { checkCommandPackagesFast } from "../research/registry-checker.js";

export interface AntigravityHookInput {
  conversationId?: string;
  workspacePaths?: string[];
  cwd?: string;
  lastUserInput?: string;
  hookEventName?: string;
  toolCall?: {
    id?: string;
    name?: string;
    args?: Record<string, unknown>;
  };
  error?: string;
  continuationActive?: boolean;
  terminationReason?: string;
}

interface ExtendedLedger extends SessionLedger {
  pendingFindings?: ContradictionFinding[];
}

function resolveWorkspaceRoot(input: AntigravityHookInput): string {
  const raw = input.workspacePaths?.[0] || input.cwd || process.cwd();
  if (raw.startsWith("file:///")) {
    let decoded = decodeURIComponent(raw.slice(8));
    if (!/^[A-Za-z]:/.test(decoded) && process.platform !== "win32") {
      decoded = `/${decoded}`;
    }
    return path.resolve(decoded);
  }
  return path.resolve(raw);
}

function isDangerousCommand(cmd: string): string | null {
  const lower = cmd.toLowerCase();
  if (/(?:^|\s|;|&)(?:rm\s+-rf\s+\/(?:\s|$)|rm\s+-rf\s+~(?:\s|$)|rm\s+-rf\s+c:\\(?:\s|$))/.test(lower)) {
    return "Destructive recursive delete targeting root or home directory.";
  }
  if (/git\s+push\b[^\n]*(?:--force|-f)\b[^\n]*\b(?:main|master)\b/.test(lower)) {
    return "Force-push targeting protected branch (main/master).";
  }
  if (/curl\s+[^|\n]+\|\s*(?:sh|bash|zsh)\b/.test(lower)) {
    return "Piping unverified remote script directly into shell.";
  }
  return null;
}

function isVerificationCommand(cmd: string): boolean {
  return /\b(?:vitest|jest|pytest|mocha|ava|cargo\s+(?:test|check|clippy)|go\s+(?:test|vet)|tsc\b|eslint\b|ruff\b|mypy\b|(?:npm|pnpm|yarn|bun)\s+(?:test|run\s+(?:test|typecheck|type-check|lint|build))|contradict\s+(?:verify|audit|mutate)|cli\.mjs\s+(?:verify|audit|mutate))\b/.test(
    cmd
  );
}

function extractEditedFileAndSnippets(args: Record<string, unknown>): {
  filePath?: string;
  textChunks: string[];
} {
  const filePath =
    (typeof args.Path === "string" && args.Path) ||
    (typeof args.TargetFile === "string" && args.TargetFile) ||
    (typeof args.path === "string" && args.path) ||
    (typeof args.file_path === "string" && args.file_path) ||
    undefined;

  const textChunks: string[] = [];
  for (const key of ["Content", "Replacement", "ReplacementContent", "CodeContent", "content"]) {
    if (typeof args[key] === "string") textChunks.push(args[key] as string);
  }
  if (Array.isArray(args.Edits)) {
    for (const item of args.Edits) {
      if (item && typeof item === "object" && typeof (item as Record<string, unknown>).Replacement === "string") {
        textChunks.push((item as Record<string, unknown>).Replacement as string);
      }
    }
  }
  if (Array.isArray(args.ReplacementChunks)) {
    for (const item of args.ReplacementChunks) {
      if (
        item &&
        typeof item === "object" &&
        typeof (item as Record<string, unknown>).ReplacementContent === "string"
      ) {
        textChunks.push((item as Record<string, unknown>).ReplacementContent as string);
      }
    }
  }
  return { filePath, textChunks };
}

function handleSessionStart(
  workspaceRoot: string,
  config: ContradictionConfig,
  ledger: ExtendedLedger
): Record<string, unknown> {
  const profile = profileProject(workspaceRoot);
  const secFindings = scanWorkspaceRuleSecurity(workspaceRoot);
  saveLedger(ledger);

  const summaryLines = [
    `[Contradiction Active | mode=${config.mode}]`,
    `Stacks: ${profile.stacks.join(", ") || "generic"} | Verify: ${profile.suggestedVerifyCmd || "none detected"}`
  ];
  if (secFindings.length > 0) {
    summaryLines.push(
      `SECURITY BLOCKER: ${secFindings.map((f) => `${f.id} (${f.evidence})`).join("; ")}`
    );
  }
  return {
    injectSteps: [{ systemMessage: { systemMessage: summaryLines.join(" ") } }]
  };
}

function handlePreToolUse(
  workspaceRoot: string,
  config: ContradictionConfig,
  input: AntigravityHookInput
): Record<string, unknown> {
  const toolName = input.toolCall?.name ?? "";
  const args = input.toolCall?.args ?? {};

  if (toolName === "run_command" || toolName === "bash") {
    const cmd =
      (typeof args.CommandLine === "string" && args.CommandLine) ||
      (typeof args.command === "string" && args.command) ||
      "";
    const danger = isDangerousCommand(cmd);
    if (danger) {
      return {
        decision: config.mode === "advisory" ? "ask" : "deny",
        reason: `Contradiction Safety Gate: ${danger}`
      };
    }
    const pkgFindings = checkCommandPackagesFast(workspaceRoot, cmd);
    if (pkgFindings.length > 0) {
      return {
        decision: config.mode === "advisory" ? "ask" : "deny",
        reason: `Contradiction Pre-Install Gate: ${pkgFindings.map((f) => `${f.id}: ${f.evidence}`).join(" | ")}`
      };
    }
    return { decision: "allow" };
  }

  const { filePath, textChunks } = extractEditedFileAndSnippets(args);
  if (filePath && textChunks.length > 0) {
    const rel = toPosixRel(workspaceRoot, filePath);
    const joined = textChunks.join("\n");
    const findings: ContradictionFinding[] = [
      ...(isRuleOrSettingsFile(rel) ? scanInstructionContent(joined, rel) : []),
      ...inspectSecurityCwes(rel, joined)
    ];

    if (
      /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/.test(joined) ||
      /(?:ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,})/.test(joined)
    ) {
      findings.push({
        id: "PRE_SECRET_LEAK",
        fingerprint: makeFingerprint(["PRE_SECRET_LEAK", rel]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Write to '${rel}' contains no hardcoded private keys or API secrets`,
        evidence: `Detected secret/private key literal in proposed content for '${rel}'.`
      });
    }

    const blockers = findings.filter((f) => f.severity === "BLOCKER");
    if (blockers.length > 0) {
      return {
        decision: config.mode === "advisory" ? "ask" : "deny",
        reason: `Contradiction PreToolUse Gate: ${blockers.map((b) => b.evidence).join(" | ")}`
      };
    }
  }
  return { decision: "allow" };
}

function handlePostToolUse(
  workspaceRoot: string,
  input: AntigravityHookInput,
  ledger: ExtendedLedger
): Record<string, unknown> {
  const toolName = input.toolCall?.name ?? "";
  const args = input.toolCall?.args ?? {};

  if (toolName === "run_command" || toolName === "bash") {
    const cmd =
      (typeof args.CommandLine === "string" && args.CommandLine) ||
      (typeof args.command === "string" && args.command) ||
      "";
    if (isVerificationCommand(cmd)) {
      markVerificationResult(ledger, cmd, !input.error);
      saveLedger(ledger);
    }
    return {};
  }

  const { filePath } = extractEditedFileAndSnippets(args);
  if (!filePath) return {};

  const abs = path.resolve(workspaceRoot, filePath);
  const rel = toPosixRel(workspaceRoot, abs);
  markFileDirty(ledger, abs);

  if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
    const content = fs.readFileSync(abs, "utf8");
    const lines = content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text }));
    const rawFindings: ContradictionFinding[] = [
      ...evaluateInvariantsOnFile(workspaceRoot, abs, loadInvariants(workspaceRoot)),
      ...inspectFileFastPatterns(rel, lines, content),
      ...inspectSecurityCwes(rel, content, lines),
      ...inspectTestIntegrity({ relPath: rel, content })
    ];
    if (isRuleOrSettingsFile(rel)) {
      rawFindings.push(...scanInstructionContent(content, rel));
    }
    const { active } = applyTelemetryFilters(rawFindings, workspaceRoot);
    recordRuleTriggers(active, workspaceRoot);

    const urgent = active.filter((f) => f.severity === "BLOCKER" || f.severity === "HIGH");
    if (urgent.length > 0) {
      ledger.pendingFindings = [...(ledger.pendingFindings ?? []), ...urgent].slice(-10);
    }
  }
  saveLedger(ledger);
  return {};
}

function handleStopGate(
  workspaceRoot: string,
  config: ContradictionConfig,
  input: AntigravityHookInput,
  ledger: ExtendedLedger
): Record<string, unknown> {
  if (config.mode === "advisory") return {};
  if (input.continuationActive || ledger.stopRetryCount >= config.maxStopRetries) return {};
  if (input.terminationReason && input.terminationReason !== "NO_TOOL_CALL") return {};

  const unverified = getUnverifiedFiles(ledger);
  const pendingBlockers = (ledger.pendingFindings ?? []).filter((f) => f.severity === "BLOCKER");
  const profile = profileProject(workspaceRoot);

  if (pendingBlockers.length === 0 && (unverified.length === 0 || !profile.suggestedVerifyCmd)) {
    return {};
  }

  ledger.stopRetryCount += 1;
  saveLedger(ledger);
  const parts: string[] = [];
  if (pendingBlockers.length > 0) {
    parts.push(`Resolve BLOCKER(s): ${pendingBlockers.map((b) => b.evidence).join("; ")}`);
  }
  if (unverified.length > 0 && profile.suggestedVerifyCmd) {
    parts.push(
      `Modified file(s) [${unverified.slice(0, 6).join(", ")}] have not been verified after the last edit. Run '${profile.suggestedVerifyCmd}' (and 'contradict audit' if needed) before concluding.`
    );
  }
  return {
    decision: "continue",
    reason: `Contradiction Completion Gate: ${parts.join(" | ")}`
  };
}

export function handleAntigravityHook(
  eventArg: string | undefined,
  input: AntigravityHookInput
): Record<string, unknown> {
  const event = eventArg || input.hookEventName || "";
  const workspaceRoot = resolveWorkspaceRoot(input);
  const convId = input.conversationId || "default";
  const config = loadConfig(workspaceRoot);
  const ledger = loadLedger(workspaceRoot, convId) as ExtendedLedger;

  captureSpecAnchor(ledger, input.lastUserInput);

  if (event === "SessionStart") return handleSessionStart(workspaceRoot, config, ledger);
  if (event === "PreToolUse") return handlePreToolUse(workspaceRoot, config, input);
  if (event === "PostToolUse") return handlePostToolUse(workspaceRoot, input, ledger);
  if (event === "PostInvocation") {
    const pending = ledger.pendingFindings ?? [];
    if (pending.length === 0) return {};
    ledger.pendingFindings = [];
    saveLedger(ledger);
    const lines = pending.map((f) => `- [${f.severity} | ${f.verdict}] ${f.id}: ${f.evidence}`);
    return {
      injectSteps: [{ systemMessage: { systemMessage: `Contradiction Fast-Path Findings:\n${lines.join("\n")}` } }]
    };
  }
  if (event === "Stop") return handleStopGate(workspaceRoot, config, input, ledger);
  return {};
}

function runCliEntrypoint(): void {
  const eventArg = process.argv[2];
  let raw = "";
  try {
    raw = fs.readFileSync(0, "utf8");
  } catch {
    raw = "";
  }
  const input: AntigravityHookInput = raw.trim() ? (JSON.parse(raw) as AntigravityHookInput) : {};
  process.stdout.write(JSON.stringify(handleAntigravityHook(eventArg, input)));
}

if (process.argv[1] && /hooks-dispatch\.(?:mjs|ts|js)$/.test(process.argv[1])) {
  runCliEntrypoint();
}
