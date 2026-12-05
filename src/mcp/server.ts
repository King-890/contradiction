import * as fs from "node:fs";
import * as path from "node:path";
import { execSync } from "node:child_process";
import {
  registerAppResource,
  registerAppTool,
  RESOURCE_MIME_TYPE
} from "@modelcontextprotocol/ext-apps/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { auditRequirementsAmbiguity } from "../core/ambiguity-auditor.js";
import { auditBuildIntegrity } from "../core/build-auditor.js";
import { auditClaims } from "../core/claim-auditor.js";
import { getPackageVersion, loadConfig } from "../core/config.js";
import { contradictDiff } from "../core/diff-contradictor.js";
import { addInvariant, loadInvariants, removeInvariant } from "../core/invariants.js";
import { runDifferentialMutationProbe } from "../core/mutation-probe.js";
import { profileProject } from "../core/profiler.js";
import { scanWorkspaceRuleSecurity } from "../core/rule-security.js";
import { buildSarifReport } from "../core/sarif.js";
import { applyTelemetryFilters, loadTelemetry, recordFeedback, recordRuleTriggers } from "../core/telemetry.js";
import type { ContradictionFinding, Severity, TypedVerdict } from "../core/types.js";
import { checkPackagesForCves, extractLockfilePackages } from "../research/cve-checker.js";
import { inspectLocalNpmSignatures } from "../research/doc-grounder.js";
import {
  packageCheckToFindings,
  verifyPackageInRegistry,
  type Ecosystem
} from "../research/registry-checker.js";
import { DASHBOARD_URI, loadDashboardHtml } from "./app-ui.js";

function summarizeVerdict(findings: ContradictionFinding[]): TypedVerdict {
  if (findings.some((f) => f.verdict === "HOLLOW_TEST")) return "HOLLOW_TEST";
  if (findings.some((f) => f.verdict === "PATCH_WRONG_LAYER")) return "PATCH_WRONG_LAYER";
  if (findings.some((f) => f.verdict === "CONTRADICTED_BY_EVIDENCE")) return "CONTRADICTED_BY_EVIDENCE";
  if (findings.some((f) => f.verdict === "UNVERIFIED_CLAIM")) return "UNVERIFIED_CLAIM";
  return "VERIFIED";
}

function countBySeverity(findings: ContradictionFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { BLOCKER: 0, HIGH: 0, MEDIUM: 0, INFO: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

function jsonTextResult(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] };
}

function registerDashboardAndFeedback(server: McpServer): void {
  registerAppResource(
    server,
    "Contradiction Dashboard",
    DASHBOARD_URI,
    { description: "Interactive Contradiction audit dashboard and Tricorder feedback viewer" },
    async () => ({
      contents: [{ uri: DASHBOARD_URI, mimeType: RESOURCE_MIME_TYPE, text: loadDashboardHtml() }]
    })
  );

  registerAppTool(
    server,
    "contradict_open_dashboard",
    {
      title: "Contradiction",
      description: "Open the interactive Contradiction verification dashboard for the current or specified workspace.",
      inputSchema: {
        workspaceRoot: z.string().optional().describe("Optional workspace path (defaults to current working directory).")
      },
      _meta: {
        ui: { resourceUri: DASHBOARD_URI, visibility: ["model", "app"] },
        "com.google.antigravity/ui": {
          entrypoints: [
            { type: "aux_pane", title: "Contradiction" },
            { type: "global", title: "Contradiction" }
          ]
        }
      }
    },
    async ({ workspaceRoot }) => {
      const root = path.resolve(workspaceRoot || process.cwd());
      const profile = profileProject(root);
      const cfg = loadConfig(root);
      const raw = [...scanWorkspaceRuleSecurity(root), ...(await contradictDiff(root))];
      const { active } = applyTelemetryFilters(raw, root);
      const payload = {
        workspaceRoot: root,
        verdict: summarizeVerdict(active),
        mode: cfg.mode,
        stacks: profile.stacks,
        verifyCommand: profile.suggestedVerifyCmd,
        counts: countBySeverity(active),
        findings: active
      };
      return { ...jsonTextResult(payload), structuredContent: payload };
    }
  );

  registerAppTool(
    server,
    "contradict_feedback",
    {
      description: "Record Tricorder-style 'not_useful' feedback or suppress a finding fingerprint so noisy heuristic rules automatically self-demote.",
      inputSchema: {
        workspaceRoot: z.string().optional(),
        fingerprint: z.string().optional(),
        ruleId: z.string().optional(),
        reason: z.string(),
        notUseful: z.boolean().default(true),
        scope: z.enum(["project", "global"]).default("project")
      },
      _meta: { ui: { resourceUri: DASHBOARD_URI, visibility: ["model", "app"] } }
    },
    async ({ workspaceRoot, fingerprint, ruleId, reason, notUseful, scope }) => {
      const store = recordFeedback({
        workspaceRoot: workspaceRoot ? path.resolve(workspaceRoot) : undefined,
        fingerprint,
        ruleId,
        reason,
        notUseful,
        scope
      });
      return jsonTextResult({ updated: true, telemetry: loadTelemetry(workspaceRoot), store });
    }
  );
}

function registerCoreAuditTools(server: McpServer): void {
  server.tool(
    "contradict_profile_project",
    "Profile a repository's stacks, monorepo subpackages, test/typecheck/lint/build commands, instruction files, and rule-file security posture.",
    { workspaceRoot: z.string().describe("Absolute path to the repository or workspace root.") },
    async ({ workspaceRoot }) => {
      const root = path.resolve(workspaceRoot);
      return jsonTextResult({
        profile: profileProject(root),
        mode: loadConfig(root).mode,
        securityFindings: scanWorkspaceRuleSecurity(root)
      });
    }
  );

  server.tool(
    "contradict_audit_claims",
    "Verify factual claims in an AI plan, PR description, or prompt (file paths, line numbers, npm scripts, exported symbols, declared packages).",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      claimText: z.string().describe("Markdown plan, architecture proposal, or claim text to audit.")
    },
    async ({ workspaceRoot, claimText }) => {
      const root = path.resolve(workspaceRoot);
      const { findings, verifiedClaims } = auditClaims(root, claimText);
      const { active, suppressedCount } = applyTelemetryFilters(findings, root);
      recordRuleTriggers(active, root);
      return jsonTextResult({
        verdict: summarizeVerdict(active),
        counts: countBySeverity(active),
        suppressedCount,
        verifiedClaims,
        findings: active
      });
    }
  );

  server.tool(
    "contradict_diff",
    "Audit uncommitted, staged, branch diffs, or non-git workspaces for broken callers, swallowed errors, hollow tests, AST/async defects, OWASP/CWE security flaws, circular dependencies, env contracts, secrets, and invariants.",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      staged: z.boolean().optional().describe("Only audit staged git changes."),
      baseRef: z.string().optional().describe("Git base ref (e.g. main) to diff against HEAD."),
      writeSarif: z.boolean().optional().describe("Write SARIF 2.1.0 report to .contradiction/diagnostics.sarif.")
    },
    async ({ workspaceRoot, staged, baseRef, writeSarif }) => {
      const root = path.resolve(workspaceRoot);
      const { active, suppressedCount } = applyTelemetryFilters(await contradictDiff(root, { staged, baseRef }), root);
      recordRuleTriggers(active, root);
      let sarifPath: string | undefined;
      if (writeSarif) {
        sarifPath = path.join(root, ".contradiction", "diagnostics.sarif");
        fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
        fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(active, root), null, 2), "utf8");
      }
      return jsonTextResult({
        verdict: summarizeVerdict(active),
        counts: countBySeverity(active),
        suppressedCount,
        sarifPath,
        findings: active
      });
    }
  );

  server.tool(
    "contradict_audit_requirements",
    "Audit a feature prompt, PRD, or implementation plan for underspecified requirements across 6 axes (auth/security, error/edge handling, performance/scale, persistence/schema, deployment/env, validation/testing) and generate clarifying questions.",
    {
      specText: z.string().describe("The prompt, feature specification, PRD, or plan markdown to audit for ambiguity.")
    },
    async ({ specText }) => jsonTextResult(auditRequirementsAmbiguity(specText))
  );
}

function registerResearchAndVerifyTools(server: McpServer): void {
  server.tool(
    "contradict_deep_research",
    "Verify packages against npm/PyPI/crates.io/proxy.golang.org registries, check version-resolved OSV.dev CVEs (including lockfiles), and inspect installed .d.ts type signatures.",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      packages: z.array(
        z.object({ name: z.string(), ecosystem: z.enum(["npm", "pypi", "cargo", "go"]), version: z.string().optional() })
      ),
      scanLockfiles: z.boolean().optional(),
      allowNetwork: z.boolean().optional()
    },
    async ({ workspaceRoot, packages, scanLockfiles, allowNetwork }) => {
      const root = path.resolve(workspaceRoot);
      const net = allowNetwork ?? loadConfig(root).enableNetworkResearch;
      const registryResults = [];
      const findings: ContradictionFinding[] = [];
      const localSignatures = [];
      const resolvedForCve = [];

      for (const pkg of packages) {
        const res = await verifyPackageInRegistry(pkg.name, pkg.ecosystem as Ecosystem, { allowNetwork: net });
        registryResults.push(res);
        findings.push(...packageCheckToFindings(res));
        let localVer: string | undefined;
        if (pkg.ecosystem === "npm") {
          const sig = inspectLocalNpmSignatures(root, pkg.name);
          if (sig) {
            localSignatures.push(sig);
            localVer = sig.installedVersion;
          }
        }
        resolvedForCve.push({ ...pkg, version: pkg.version ?? localVer ?? res.latestVersion });
      }
      const lockPkgs = scanLockfiles ? extractLockfilePackages(root) : [];
      const cveRes = await checkPackagesForCves([...resolvedForCve, ...lockPkgs], { allowNetwork: net, workspaceRoot: root });
      findings.push(...cveRes.findings);

      return jsonTextResult({
        verdict: summarizeVerdict(findings),
        offline: cveRes.offline,
        skippedUnversioned: cveRes.skippedUnversioned,
        registryResults,
        localSignatures,
        findings
      });
    }
  );

  server.tool(
    "contradict_mutate_diff",
    "Inject differential micro-mutants into an isolated copy of changed files to prove whether the test suite actually catches logic inversions.",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      targetFiles: z.array(z.string()).describe("Modified production file paths to mutation-probe."),
      testCommand: z.string().optional().describe("Override test command (auto-detected if omitted)."),
      maxMutants: z.number().int().min(1).max(15).optional().describe("Max mutants to execute (default 5).")
    },
    async ({ workspaceRoot, targetFiles, testCommand, maxMutants }) => {
      const root = path.resolve(workspaceRoot);
      const cmd = testCommand || profileProject(root).verifyCommands.test;
      if (!cmd) {
        return jsonTextResult({ verdict: "UNVERIFIED_CLAIM", error: "No test command detected or provided for mutation probing." });
      }
      return jsonTextResult(runDifferentialMutationProbe({ workspaceRoot: root, targetFiles, testCommand: cmd, maxMutants: maxMutants ?? 5 }));
    }
  );

  server.tool(
    "contradict_verify_completion",
    "Execute real typecheck, lint, test, and build checks plus diff contradiction audit to issue a verified PASS or CONTRADICTED verdict.",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      specText: z.string().optional().describe("Optional original user prompt or spec to audit claims against.")
    },
    async ({ workspaceRoot, specText }) => {
      const root = path.resolve(workspaceRoot);
      const profile = profileProject(root);
      const commandResults: Array<{ stage: string; command: string; passed: boolean; output: string }> = [];
      const stages: Array<[string, string | undefined]> = [
        ["typecheck", profile.verifyCommands.typecheck],
        ["lint", profile.verifyCommands.lint],
        ["test", profile.verifyCommands.test],
        ["build", profile.verifyCommands.build]
      ];
      for (const [stage, cmd] of stages) {
        if (!cmd) continue;
        try {
          const out = execSync(cmd, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 });
          commandResults.push({ stage, command: cmd, passed: true, output: out.slice(-1500) });
        } catch (err) {
          commandResults.push({ stage, command: cmd, passed: false, output: (err instanceof Error ? err.message : String(err)).slice(-1500) });
        }
      }
      const diffFindings = await contradictDiff(root);
      const secFindings = scanWorkspaceRuleSecurity(root);
      const buildFindings = auditBuildIntegrity(root);
      const claimFindings = specText ? auditClaims(root, specText).findings : [];
      const { active } = applyTelemetryFilters([...secFindings, ...buildFindings, ...diffFindings, ...claimFindings], root);
      const allPassed = commandResults.every((c) => c.passed);
      const hasBlockers = active.some((f) => f.severity === "BLOCKER" || f.severity === "HIGH");
      return jsonTextResult({
        verdict: allPassed && !hasBlockers ? "VERIFIED" : "CONTRADICTED_BY_EVIDENCE",
        commandResults,
        counts: countBySeverity(active),
        findings: active
      });
    }
  );

  server.tool(
    "contradict_manage_invariants",
    "Read, add, or remove project-specific architectural invariants in .contradiction/invariants.yml.",
    {
      workspaceRoot: z.string().describe("Absolute path to the workspace root."),
      action: z.enum(["list", "add", "remove"]),
      ruleId: z.string().optional().describe("Rule id to remove when action is 'remove'."),
      rule: z
        .object({
          id: z.string(),
          description: z.string(),
          severity: z.enum(["BLOCKER", "HIGH", "MEDIUM", "INFO"]),
          paths: z.array(z.string()).optional(),
          forbiddenRegex: z.string().optional(),
          requiredRegex: z.string().optional(),
          forbiddenImport: z.string().optional()
        })
        .optional()
    },
    async ({ workspaceRoot, action, ruleId, rule }) => {
      const root = path.resolve(workspaceRoot);
      if (action === "add" && rule) return jsonTextResult({ savedPath: addInvariant(root, rule), rule });
      if (action === "remove" && ruleId) {
        return jsonTextResult({ removed: removeInvariant(root, ruleId), ruleId });
      }
      return jsonTextResult({ rules: loadInvariants(root) });
    }
  );
}

export function createContradictionMcpServer(): McpServer {
  const server = new McpServer({ name: "contradiction-engine", version: getPackageVersion() });
  registerDashboardAndFeedback(server);
  registerCoreAuditTools(server);
  registerResearchAndVerifyTools(server);
  return server;
}

if (process.argv[1] && /mcp-server\.(?:mjs|ts|js)$/.test(process.argv[1])) {
  const server = createContradictionMcpServer();
  await server.connect(new StdioServerTransport());
}
