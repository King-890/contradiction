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
import { auditClaims } from "../core/claim-auditor.js";
import {
  DEFAULT_CONFIG,
  getGlobalContradictionDir,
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
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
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

function meetsFailThreshold(findings: ContradictionFinding[], threshold?: string): boolean {
  if (!threshold) return findings.some((f) => f.severity === "BLOCKER" || f.severity === "HIGH");
  const minRank = severityRank(threshold.toUpperCase() as Severity);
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

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] || "help";
  const pkgRoot = resolvePackageRoot();
  const cwd = process.cwd();

  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    console.log(`contradict — Adversarial Verification & Deep-Research Plugin CLI

Commands:
  install [--global] [--all-ides] [--global-git-hooks] [--mode balanced|strict|advisory]
  uninstall [--all]
  attach [dir] [--targets cursor,vscode,claude,codex,windsurf,git]
  init [dir]
  audit [--staged] [--base <ref>] [--claims <file>] [--deps] [--sarif] [--json] [--fail-on blocker|high|medium]
  mutate [--test-cmd <cmd>] [--max <n>] [files...]
  verify [--dir <path>]
  watch [--dir <path>]
  lsp [--stdio]
  feedback --fingerprint <hash> [--rule <id>] --reason "<text>" [--global]
  doctor [--dir <path>]`);
    return;
  }

  if (cmd === "install") {
    const mode = (getFlagValue(args, "--mode") as ContradictionMode | undefined) ?? "balanced";
    const globalCfgPath = path.join(getGlobalContradictionDir(), "config.json");
    safeWriteJson(globalCfgPath, { ...DEFAULT_CONFIG, mode });

    const agy = installAntigravityPlugin(pkgRoot, os.homedir());
    console.log(`Antigravity plugin installed (${agy.method}): ${agy.targetDir}`);

    if (hasFlag(args, "--all-ides")) {
      const backupDir = getBackupDir();
      const claude = installClaudeCodeGlobal(pkgRoot, os.homedir(), backupDir);
      const cursor = installCursorGlobal(pkgRoot, os.homedir(), backupDir);
      const vscode = installVsCodeGlobal(pkgRoot, os.homedir(), backupDir);
      const codex = installCodexAndWindsurfGlobal(pkgRoot, os.homedir(), backupDir);
      console.log(
        `External IDE/AI adapters updated:\n  ${[...claude, ...cursor, ...vscode, ...codex].join("\n  ")}`
      );
    }

    if (hasFlag(args, "--global-git-hooks")) {
      const hooksDir = installGlobalGitHooks(pkgRoot);
      console.log(`Global git core.hooksPath configured: ${hooksDir}`);
    }
    return;
  }

  if (cmd === "uninstall") {
    const removedAgy = uninstallAntigravityPlugin(os.homedir());
    console.log(`Antigravity plugin removed: ${removedAgy}`);
    if (hasFlag(args, "--all")) {
      const backupDir = getBackupDir();
      uninstallClaudeCodeGlobal(os.homedir(), backupDir);
      uninstallCursorGlobal(os.homedir(), backupDir);
      uninstallVsCodeGlobal(os.homedir(), backupDir);
      uninstallCodexAndWindsurfGlobal(os.homedir(), backupDir);
      uninstallGlobalGitHooks();
      console.log("All external IDE/AI adapters and global git hooks cleanly removed.");
    }
    return;
  }

  if (cmd === "attach") {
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
    return;
  }

  if (cmd === "init") {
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
    return;
  }

  if (cmd === "audit") {
    const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
    const staged = hasFlag(args, "--staged");
    const baseRef = getFlagValue(args, "--base");
    const claimsFile = getFlagValue(args, "--claims");
    const failOn = getFlagValue(args, "--fail-on");

    const diffFindings = await contradictDiff(root, { staged, baseRef });
    const secFindings = scanWorkspaceRuleSecurity(root);
    const claimFindings =
      claimsFile && fs.existsSync(path.resolve(root, claimsFile))
        ? auditClaims(root, fs.readFileSync(path.resolve(root, claimsFile), "utf8")).findings
        : [];
    const depFindings = hasFlag(args, "--deps")
      ? (await checkPackagesForCves(extractLockfilePackages(root), { workspaceRoot: root })).findings
      : [];

    const { active } = applyTelemetryFilters(
      [...secFindings, ...diffFindings, ...claimFindings, ...depFindings],
      root
    );

    if (hasFlag(args, "--sarif")) {
      const sarifPath = path.join(root, ".contradiction", "diagnostics.sarif");
      fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
      fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(active, root), null, 2), "utf8");
    }

    if (hasFlag(args, "--json")) {
      console.log(JSON.stringify({ workspaceRoot: root, findings: active }, null, 2));
    } else {
      printFindings(active);
    }

    if (meetsFailThreshold(active, failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "mutate") {
    const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
    const profile = profileProject(root);
    const testCommand = getFlagValue(args, "--test-cmd") ?? profile.verifyCommands.test;
    const maxMutants = Number(getFlagValue(args, "--max") ?? "5");
    const files = args.slice(1).filter((a) => !a.startsWith("-"));
    if (!testCommand) {
      console.error("No test command detected. Pass --test-cmd \"...\".");
      process.exitCode = 1;
      return;
    }
    const res = runDifferentialMutationProbe({
      workspaceRoot: root,
      targetFiles: files,
      testCommand,
      maxMutants
    });
    console.log(JSON.stringify(res, null, 2));
    if (res.survived > 0 || !res.baselinePassed) process.exitCode = 1;
    return;
  }

  if (cmd === "verify") {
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
    const { active } = applyTelemetryFilters([...secFindings, ...diffFindings], root);
    printFindings(active);

    if (!allOk || meetsFailThreshold(active, "high")) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "watch") {
    const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
    await runWatcherPass(root);
    console.log(`Contradiction watch active on ${root}. Updating .contradiction/diagnostics.sarif & live-report.md`);
    startWatchDaemon(root, (findings) => {
      console.log(`[${new Date().toLocaleTimeString()}] Watch pass: ${findings.length} finding(s).`);
    });
    return;
  }

  if (cmd === "lsp") {
    startLspServer();
    return;
  }

  if (cmd === "feedback") {
    const fingerprint = getFlagValue(args, "--fingerprint");
    const ruleId = getFlagValue(args, "--rule");
    const reason = getFlagValue(args, "--reason") ?? "Marked not useful by developer";
    const scope = hasFlag(args, "--global") ? "global" : "project";
    const store = recordFeedback({
      workspaceRoot: cwd,
      fingerprint,
      ruleId,
      reason,
      notUseful: true,
      scope
    });
    console.log(JSON.stringify(store, null, 2));
    return;
  }

  if (cmd === "doctor") {
    const root = path.resolve(getFlagValue(args, "--dir") ?? cwd);
    const profile = profileProject(root);
    const cfg = loadConfig(root);
    const telemetry = loadTelemetry(root);
    const agyInstalled = fs.existsSync(
      path.join(os.homedir(), ".gemini", "config", "plugins", "contradiction", "plugin.json")
    );
    const mcpBuilt = fs.existsSync(path.join(pkgRoot, "dist", "mcp-server.mjs"));
    const hooksBuilt = fs.existsSync(path.join(pkgRoot, "dist", "hooks-dispatch.mjs"));
    console.log(
      JSON.stringify(
        {
          nodeVersion: process.version,
          packageRoot: pkgRoot,
          antigravityPluginLinked: agyInstalled,
          artifactsBuilt: { mcpServer: mcpBuilt, hooksDispatcher: hooksBuilt },
          mode: cfg.mode,
          profile,
          telemetryRulesCount: Object.keys(telemetry.rules).length
        },
        null,
        2
      )
    );
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
