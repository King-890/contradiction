import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  installAntigravityPlugin,
  uninstallAntigravityPlugin
} from "../adapters/antigravity.js";
import {
  attachClaudeCodeRepo,
  installClaudeCodeGlobal,
  uninstallClaudeCodeGlobal
} from "../adapters/claude-code.js";
import {
  attachCodexAndWindsurfRepo,
  installCodexAndWindsurfGlobal,
  uninstallCodexAndWindsurfGlobal
} from "../adapters/codex-windsurf.js";
import { attachCursorRepo, installCursorGlobal, uninstallCursorGlobal } from "../adapters/cursor.js";
import {
  attachGitAndCiRepo,
  installGlobalGitHooks,
  uninstallGlobalGitHooks
} from "../adapters/git-ci.js";
import { getBackupDir } from "../adapters/marker-fs.js";
import {
  attachVsCodeCopilotRepo,
  installVsCodeGlobal,
  uninstallVsCodeGlobal
} from "../adapters/vscode-copilot.js";
import { auditBuildIntegrity } from "../core/build-auditor.js";
import { auditClaims } from "../core/claim-auditor.js";
import {
  DEFAULT_CONFIG,
  getGlobalContradictionDir,
  getPackageVersion,
  loadConfig,
  safeWriteJson
} from "../core/config.js";
import { contradictDiff } from "../core/diff-contradictor.js";
import { addInvariant } from "../core/invariants.js";
import { runDifferentialMutationProbe } from "../core/mutation-probe.js";
import { profileProject } from "../core/profiler.js";
import { scanWorkspaceRuleSecurity } from "../core/rule-security.js";
import { buildSarifReport } from "../core/sarif.js";
import { applyTelemetryFilters, loadTelemetry, recordFeedback } from "../core/telemetry.js";
import type { ContradictionFinding, ContradictionMode, Severity } from "../core/types.js";
import { startLspServer } from "../lsp/lsp-server.js";
import { checkPackagesForCves, extractLockfilePackages } from "../research/cve-checker.js";
import { inspectLocalNpmSignatures } from "../research/doc-grounder.js";
import {
  packageCheckToFindings,
  verifyPackageInRegistry,
  type Ecosystem
} from "../research/registry-checker.js";
import { runWatcherPass, startWatchDaemon } from "../watch/watcher.js";

function resolvePackageRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..");
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

function severityRank(s: Severity): number {
  switch (s) {
    case "BLOCKER":
      return 4;
    case "HIGH":
      return 3;
    case "MEDIUM":
      return 2;
    case "INFO":
      return 1;
  }
}

function parseFailThreshold(threshold?: string): Severity {
  if (!threshold) return "HIGH";
  const upper = threshold.toUpperCase();
  if (upper === "BLOCKER" || upper === "HIGH" || upper === "MEDIUM" || upper === "INFO") {
    return upper;
  }
  throw new Error(`Invalid --fail-on severity '${threshold}'. Expected blocker, high, medium, or info.`);
}

function meetsFailThreshold(findings: ContradictionFinding[], threshold?: string): boolean {
  const minRank = severityRank(parseFailThreshold(threshold));
  return findings.some((f) => severityRank(f.severity) >= minRank);
}

function printFindings(findings: ContradictionFinding[]): void {
  if (findings.length === 0) {
    console.log("VERIFIED: 0 contradiction findings.");
    return;
  }
  for (const f of findings) {
    const loc = f.file ? `${f.file}:${f.line ?? 1}` : "workspace";
    console.log(`[${f.severity} | ${f.verdict}] ${f.id} (${loc})`);
    console.log(`  Claim:    ${f.claim}`);
    console.log(`  Evidence: ${f.evidence}`);
    if (f.suggestedFix) console.log(`  Fix:      ${f.suggestedFix.description}`);
    console.log(`  ID/Hash:  ${f.fingerprint}`);
  }
}

function printHelp(): void {
  console.log(`contradict — Adversarial Verification & Deep-Research Plugin CLI

Commands:
  install [--global] [--all-ides] [--global-git-hooks] [--mode balanced|strict|advisory]
  uninstall [--all]
  attach [dir] [--targets cursor,vscode,claude,codex,windsurf,git]
  init [dir]
  audit [--staged] [--base <ref>] [--claims <file>] [--deps] [--sarif] [--json] [--fail-on blocker|high|medium|info]
  research <pkg...> [--eco npm|pypi|cargo|go] [--offline] [--dir <path>]
  mutate [--test-cmd <cmd>] [--max <n>] [files...]
  verify [--dir <path>]
  watch [--dir <path>]
  lsp [--stdio]
  feedback --fingerprint <hash> [--rule <id>] --reason "<text>" [--global]
  doctor [--dir <path>]
  --version, -v`);
}

function runInstall(args: string[], pkgRoot: string): void {
  const mode = (getFlagValue(args, "--mode") as ContradictionMode | undefined) ?? "balanced";
  safeWriteJson(path.join(getGlobalContradictionDir(), "config.json"), { ...DEFAULT_CONFIG, mode });
  const agy = installAntigravityPlugin(pkgRoot, os.homedir());
  console.log(`Antigravity plugin installed (${agy.method}): ${agy.targetDir}`);

  if (hasFlag(args, "--all-ides")) {
    const backupDir = getBackupDir();
    const touched = [
      ...installClaudeCodeGlobal(pkgRoot, os.homedir(), backupDir),
      ...installCursorGlobal(pkgRoot, os.homedir(), backupDir),
      ...installVsCodeGlobal(pkgRoot, os.homedir(), backupDir),
      ...installCodexAndWindsurfGlobal(pkgRoot, os.homedir(), backupDir)
    ];
    console.log(`External IDE/AI adapters updated:\n  ${touched.join("\n  ")}`);
  }
  if (hasFlag(args, "--global-git-hooks")) {
    console.log(`Global git core.hooksPath configured: ${installGlobalGitHooks(pkgRoot)}`);
  }
}

function runUninstall(args: string[]): void {
  console.log(`Antigravity plugin removed: ${uninstallAntigravityPlugin(os.homedir())}`);
  if (!hasFlag(args, "--all")) return;
  const backupDir = getBackupDir();
  uninstallClaudeCodeGlobal(os.homedir(), backupDir);
  uninstallCursorGlobal(os.homedir(), backupDir);
  uninstallVsCodeGlobal(os.homedir(), backupDir);
  uninstallCodexAndWindsurfGlobal(os.homedir(), backupDir);
  uninstallGlobalGitHooks();
  console.log("All external IDE/AI adapters and global git hooks cleanly removed.");
}

function runAttach(args: string[], pkgRoot: string, cwd: string): void {
  const targetDir = path.resolve(args[1] && !args[1].startsWith("-") ? args[1] : cwd);
  const targetsRaw = getFlagValue(args, "--targets") ?? "cursor,vscode,claude,codex,windsurf,git";
  const targets = new Set(targetsRaw.split(",").map((t) => t.trim().toLowerCase()));
  const backupDir = getBackupDir();
  const touched: string[] = [];

  if (targets.has("claude")) touched.push(...attachClaudeCodeRepo(targetDir, pkgRoot, backupDir));
  if (targets.has("cursor")) touched.push(...attachCursorRepo(targetDir, pkgRoot, backupDir));
  if (targets.has("vscode")) touched.push(...attachVsCodeCopilotRepo(targetDir, pkgRoot, backupDir));
  if (targets.has("codex") || targets.has("windsurf")) {
    touched.push(...attachCodexAndWindsurfRepo(targetDir, pkgRoot, backupDir));
  }
  if (targets.has("git")) touched.push(...attachGitAndCiRepo(targetDir, pkgRoot));
  console.log(`Attached Contradiction adapters to ${targetDir}:\n  ${touched.join("\n  ")}`);
}

function runInit(args: string[], cwd: string): void {
  const targetDir = path.resolve(args[1] && !args[1].startsWith("-") ? args[1] : cwd);
  const cfgPath = path.join(targetDir, ".contradiction", "config.json");
  if (!fs.existsSync(cfgPath)) safeWriteJson(cfgPath, DEFAULT_CONFIG);
  const invPath = addInvariant(targetDir, {
    id: "INV_NO_DEBUG_CONSOLE_LOG",
    description: "Avoid leftover console.log statements in production source files",
    severity: "INFO",
    paths: ["src/**/*.ts"],
    forbiddenRegex: "\\bconsole\\.log\\("
  });
  console.log(`Initialized:\n  ${cfgPath}\n  ${invPath}`);
}

async function runAudit(args: string[], cwd: string): Promise<void> {
  const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
  const staged = hasFlag(args, "--staged");
  const baseRef = getFlagValue(args, "--base");
  const claimsFile = getFlagValue(args, "--claims");
  const failOn = getFlagValue(args, "--fail-on");

  const diffFindings = await contradictDiff(root, { staged, baseRef });
  const secFindings = scanWorkspaceRuleSecurity(root);
  const buildFindings = auditBuildIntegrity(root);
  const claimFindings =
    claimsFile && fs.existsSync(path.resolve(root, claimsFile))
      ? auditClaims(root, fs.readFileSync(path.resolve(root, claimsFile), "utf8")).findings
      : [];
  const depFindings = hasFlag(args, "--deps")
    ? (await checkPackagesForCves(extractLockfilePackages(root), { workspaceRoot: root })).findings
    : [];

  const { active } = applyTelemetryFilters([...secFindings, ...buildFindings, ...diffFindings, ...claimFindings, ...depFindings], root);
  if (hasFlag(args, "--sarif")) {
    const sarifPath = path.join(root, ".contradiction", "diagnostics.sarif");
    fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
    fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(active, root), null, 2), "utf8");
  }
  if (hasFlag(args, "--json")) console.log(JSON.stringify({ workspaceRoot: root, findings: active }, null, 2));
  else printFindings(active);

  if (meetsFailThreshold(active, failOn)) process.exitCode = 1;
}

async function runResearch(args: string[], cwd: string): Promise<void> {
  const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
  const ecoRaw = (getFlagValue(args, "--eco") ?? "npm").toLowerCase();
  if (!["npm", "pypi", "cargo", "go"].includes(ecoRaw)) {
    console.error(`Invalid --eco '${ecoRaw}'. Expected npm, pypi, cargo, or go.`);
    process.exitCode = 1;
    return;
  }
  const ecosystem = ecoRaw as Ecosystem;
  const allowNetwork = !hasFlag(args, "--offline") && loadConfig(root).enableNetworkResearch;
  const pkgNames = extractPositionalArgs(args, new Set(["--dir", "--eco"]));
  if (pkgNames.length === 0) {
    console.error("Usage: contradict research <pkg...> [--eco npm|pypi|cargo|go] [--offline]");
    process.exitCode = 1;
    return;
  }

  const findings: ContradictionFinding[] = [];
  const registryResults = [];
  const localSignatures = [];
  const cveInputs = [];

  for (const name of pkgNames) {
    const res = await verifyPackageInRegistry(name, ecosystem, { allowNetwork });
    registryResults.push(res);
    findings.push(...packageCheckToFindings(res));
    let localVer: string | undefined;
    if (ecosystem === "npm") {
      const sig = inspectLocalNpmSignatures(root, name);
      if (sig) {
        localSignatures.push(sig);
        localVer = sig.installedVersion;
      }
    }
    cveInputs.push({ name, ecosystem, version: localVer ?? res.latestVersion });
  }

  const cve = await checkPackagesForCves(cveInputs, { allowNetwork, workspaceRoot: root });
  findings.push(...cve.findings);
  console.log(JSON.stringify({ registryResults, localSignatures, findings }, null, 2));
  if (meetsFailThreshold(findings, "high")) process.exitCode = 1;
}

function extractPositionalArgs(args: string[], valueFlags: Set<string>): string[] {
  const out: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!;
    if (valueFlags.has(arg)) {
      i += 1;
      continue;
    }
    if (!arg.startsWith("-")) out.push(arg);
  }
  return out;
}

function runMutate(args: string[], cwd: string): void {
  const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
  const profile = profileProject(root);
  const testCommand = getFlagValue(args, "--test-cmd") ?? profile.verifyCommands.test;
  const maxMutants = Number(getFlagValue(args, "--max") ?? "5");
  const files = extractPositionalArgs(args, new Set(["--dir", "--test-cmd", "--max"]));
  if (!testCommand) {
    console.error("No test command detected. Pass --test-cmd \"...\".");
    process.exitCode = 1;
    return;
  }
  const res = runDifferentialMutationProbe({ workspaceRoot: root, targetFiles: files, testCommand, maxMutants });
  console.log(JSON.stringify(res, null, 2));
  if (res.survived > 0 || !res.baselinePassed) process.exitCode = 1;
}

async function runVerify(args: string[], cwd: string): Promise<void> {
  const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
  const profile = profileProject(root);
  const checks: Array<[string, string | undefined]> = [
    ["typecheck", profile.verifyCommands.typecheck],
    ["lint", profile.verifyCommands.lint],
    ["test", profile.verifyCommands.test],
    ["build", profile.verifyCommands.build]
  ];
  let allOk = true;
  for (const [stage, command] of checks) {
    if (!command) continue;
    console.log(`Running ${stage}: ${command}`);
    try {
      execSync(command, { cwd: root, stdio: "inherit" });
    } catch {
      console.error(`FAILED ${stage}: ${command}`);
      allOk = false;
    }
  }
  const diffFindings = await contradictDiff(root);
  const secFindings = scanWorkspaceRuleSecurity(root);
  const buildFindings = auditBuildIntegrity(root);
  const { active } = applyTelemetryFilters([...secFindings, ...buildFindings, ...diffFindings], root);
  printFindings(active);
  if (!allOk || meetsFailThreshold(active, "high")) process.exitCode = 1;
}

function runDoctor(args: string[], pkgRoot: string, cwd: string): void {
  const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
  const profile = profileProject(root);
  const cfg = loadConfig(root);
  const telemetry = loadTelemetry(root);
  console.log(
    JSON.stringify(
      {
        nodeVersion: process.version,
        packageRoot: pkgRoot,
        antigravityPluginLinked: fs.existsSync(
          path.join(os.homedir(), ".gemini", "config", "plugins", "contradiction", "plugin.json")
        ),
        artifactsBuilt: {
          mcpServer: fs.existsSync(path.join(pkgRoot, "dist", "mcp-server.mjs")),
          hooksDispatcher: fs.existsSync(path.join(pkgRoot, "dist", "hooks-dispatch.mjs")),
          lspServer: fs.existsSync(path.join(pkgRoot, "dist", "lsp-server.mjs"))
        },
        mode: cfg.mode,
        profile,
        telemetryRulesCount: Object.keys(telemetry.rules).length
      },
      null,
      2
    )
  );
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] || "help";
  const pkgRoot = resolvePackageRoot();
  const cwd = process.cwd();

  if (cmd === "help" || cmd === "--help" || cmd === "-h") return printHelp();
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(getPackageVersion(pkgRoot));
    return;
  }
  if (cmd === "install") return runInstall(args, pkgRoot);
  if (cmd === "uninstall") return runUninstall(args);
  if (cmd === "attach") return runAttach(args, pkgRoot, cwd);
  if (cmd === "init") return runInit(args, cwd);
  if (cmd === "audit") return runAudit(args, cwd);
  if (cmd === "research") return runResearch(args, cwd);
  if (cmd === "mutate") return runMutate(args, cwd);
  if (cmd === "verify") return runVerify(args, cwd);
  if (cmd === "lsp") return startLspServer();
  if (cmd === "doctor") return runDoctor(args, pkgRoot, cwd);
  if (cmd === "watch") {
    const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
    await runWatcherPass(root);
    console.log(`Contradiction watch active on ${root}. Updating .contradiction/diagnostics.sarif & live-report.md`);
    startWatchDaemon(root, (findings) => {
      console.log(`[${new Date().toLocaleTimeString()}] Watch pass: ${findings.length} finding(s).`);
    });
    return;
  }
  if (cmd === "feedback") {
    const store = recordFeedback({
      workspaceRoot: cwd,
      fingerprint: getFlagValue(args, "--fingerprint"),
      ruleId: getFlagValue(args, "--rule"),
      reason: getFlagValue(args, "--reason") ?? "Marked not useful by developer",
      notUseful: true,
      scope: hasFlag(args, "--global") ? "global" : "project"
    });
    console.log(JSON.stringify(store, null, 2));
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
