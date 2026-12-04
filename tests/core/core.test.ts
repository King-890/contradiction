import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { auditClaims } from "../../src/core/claim-auditor.js";
import { contradictDiff } from "../../src/core/diff-contradictor.js";
import { inspectStructuralErosion } from "../../src/core/erosion-meter.js";
import { addInvariant, evaluateInvariantsOnFile, loadInvariants } from "../../src/core/invariants.js";
import { getUnverifiedFiles, loadLedger, markFileDirty } from "../../src/core/ledger.js";
import { runDifferentialMutationProbe } from "../../src/core/mutation-probe.js";
import { profileProject } from "../../src/core/profiler.js";
import { scanInstructionContent } from "../../src/core/rule-security.js";
import { buildSarifReport } from "../../src/core/sarif.js";
import { applyTelemetryFilters, recordFeedback, recordRuleTriggers } from "../../src/core/telemetry.js";
import { inspectTestIntegrity } from "../../src/core/test-integrity.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "contradiction-test-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  delete process.env.CONTRADICTION_HOME;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Core Verification Engine", () => {
  it("profiles Node/TS and Python stacks accurately", () => {
    const dir = makeTempDir();
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "sample", scripts: { test: "vitest run", lint: "eslint ." } })
    );
    fs.writeFileSync(path.join(dir, "tsconfig.json"), "{}");
    fs.writeFileSync(path.join(dir, "pyproject.toml"), "[tool.ruff]\nline-length = 100\n");
    fs.writeFileSync(path.join(dir, "uv.lock"), "");

    const profile = profileProject(dir);
    expect(profile.stacks).toContain("typescript");
    expect(profile.stacks).toContain("python");
    expect(profile.packageManagers).toContain("uv");
    expect(profile.verifyCommands.test).toBe("npm test");
    expect(profile.verifyCommands.typecheck).toBe("npx tsc --noEmit");
    expect(profile.verifyCommands.lint).toBe("npm run lint");
  });

  it("audits claims for missing files, line bounds, scripts, symbols, and undeclared deps", () => {
    const dir = makeTempDir();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "app", scripts: { test: "vitest" }, dependencies: { zod: "^3.0.0" } })
    );
    fs.writeFileSync(path.join(dir, "src", "real.ts"), "export function realFn() { return 1; }\n");

    const claimText = [
      "Edit `src/real.ts:1` function `realFn` and run `npm run test`.",
      "Also check `src/ghost.ts` and `src/real.ts:99` and function `missingFn` in `src/real.ts`.",
      "Run `npm run nonexistent` and `import foo from \"phantom-pkg\"`."
    ].join("\n");

    const res = auditClaims(dir, claimText);
    const ids = res.findings.map((f) => f.id);
    expect(res.verifiedClaims).toContain("file:src/real.ts");
    expect(res.verifiedClaims).toContain("symbol:src/real.ts#realFn");
    expect(ids).toContain("CLAIM_MISSING_FILE");
    expect(ids).toContain("CLAIM_INVALID_LINE_REF");
    expect(ids).toContain("CLAIM_MISSING_SYMBOL");
    expect(ids).toContain("CLAIM_MISSING_NPM_SCRIPT");
    expect(ids).toContain("CLAIM_UNDECLARED_PACKAGE");
  });

  it("detects caller signature drift, swallowed errors, and as-any casts in git diffs", async () => {
    const dir = makeTempDir();
    execFileSync("git", ["init"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });

    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "calc.ts"), "export function compute(a: number) { return a * 2; }\n");
    fs.writeFileSync(path.join(dir, "src", "caller.ts"), "import { compute } from './calc';\nexport const x = compute(5);\n");
    execFileSync("git", ["add", "."], { cwd: dir });
    execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

    // Modify callee to require 2 args without updating caller, plus swallowed catch & as any
    fs.writeFileSync(
      path.join(dir, "src", "calc.ts"),
      "export function compute(a: number, b: number) {\n  try { return (a as any) + b; } catch {}\n  return 0;\n}\n"
    );

    const findings = await contradictDiff(dir);
    const ids = findings.map((f) => f.id);
    expect(ids).toContain("DIFF_BROKEN_CALLER");
    expect(ids).toContain("AST_EMPTY_CATCH");
    expect(ids).toContain("DIFF_TYPE_ESCAPE_ANY");
  });

  it("detects test cheating: self-mocking SUT, skipped tests, deleted assertions, and dilution", () => {
    const diluted = inspectTestIntegrity({
      relPath: "tests/auth.test.ts",
      content: `import { vi, it, expect } from "vitest";\nvi.mock("../src/auth");\nit.skip("works", () => { expect(true).toBeDefined(); });`,
      addedLines: [`it.skip("works", () => { expect(true).toBeDefined(); });`],
      removedLines: [`expect(login("u", "p")).toEqual({ ok: true });`]
    });
    const dilutedIds = diluted.map((f) => f.id);
    expect(dilutedIds).toContain("TEST_SELF_MOCK");
    expect(dilutedIds).toContain("TEST_SKIP_OR_ONLY");
    expect(dilutedIds).toContain("TEST_ASSERTION_DILUTION");

    const deleted = inspectTestIntegrity({
      relPath: "tests/auth.test.ts",
      content: `it("works", () => {});`,
      addedLines: [`it("works", () => {});`],
      removedLines: [`expect(login("u", "p")).toEqual({ ok: true });`]
    });
    expect(deleted.map((f) => f.id)).toContain("TEST_DELETED_ASSERTIONS");
  });

  it("exposes hollow tests via differential micro-mutation probing", () => {
    const dir = makeTempDir();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "src", "math.mjs"),
      "export function isPositive(n) {\n  return n === 1 || n > 1;\n}\n"
    );
    // Hollow test: never checks negative numbers or false branch
    fs.writeFileSync(
      path.join(dir, "test.mjs"),
      "import { isPositive } from './src/math.mjs';\nimport assert from 'node:assert';\nassert.strictEqual(typeof isPositive(5), 'boolean');\n"
    );

    const hollowRes = runDifferentialMutationProbe({
      workspaceRoot: dir,
      targetFiles: ["src/math.mjs"],
      testCommand: "node test.mjs",
      maxMutants: 2
    });
    expect(hollowRes.baselinePassed).toBe(true);
    expect(hollowRes.survived).toBeGreaterThan(0);
    expect(hollowRes.findings[0]?.verdict).toBe("HOLLOW_TEST");

    // Strong test kills the mutant
    fs.writeFileSync(
      path.join(dir, "test.mjs"),
      "import { isPositive } from './src/math.mjs';\nimport assert from 'node:assert';\nassert.strictEqual(isPositive(1), true);\nassert.strictEqual(isPositive(0), false);\n"
    );
    const strongRes = runDifferentialMutationProbe({
      workspaceRoot: dir,
      targetFiles: ["src/math.mjs"],
      testCommand: "node test.mjs",
      maxMutants: 1
    });
    expect(strongRes.killed).toBe(1);
    expect(strongRes.survived).toBe(0);
  });

  it("detects invisible Unicode backdoors and autoApprove escalation in rule files", () => {
    const poisoned = "Follow style guide.\u200B\n{\"chat.tools.autoApprove\": true}";
    const findings = scanInstructionContent(poisoned, ".vscode/settings.json");
    const ids = findings.map((f) => f.id);
    expect(ids).toContain("RULE_INVISIBLE_UNICODE");
    expect(ids).toContain("RULE_AUTO_APPROVE_ESCALATION");
  });

  it("evaluates custom .contradiction/invariants.yml and structural erosion", () => {
    const dir = makeTempDir();
    addInvariant(dir, {
      id: "INV_NO_AXIOS",
      description: "Use native fetch instead of axios",
      severity: "HIGH",
      paths: ["src/**/*.ts"],
      forbiddenImport: "axios"
    });
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "api.ts"), 'import axios from "axios";\n');

    const rules = loadInvariants(dir);
    const invFindings = evaluateInvariantsOnFile(dir, "src/api.ts", rules);
    expect(invFindings.some((f) => f.id === "INV_NO_AXIOS")).toBe(true);

    const erosion = inspectStructuralErosion({
      workspaceRoot: dir,
      changedFiles: ["src/api.ts"],
      addedProdLines: 300,
      addedTestLines: 0
    });
    expect(erosion.some((f) => f.id === "EROSION_UNTESTED_BLOAT")).toBe(true);
  });

  it("tracks Tricorder not_useful feedback and auto-demotes noisy Tier-2 rules", () => {
    const home = makeTempDir("contradiction-home-");
    const ws = makeTempDir("contradiction-ws-");
    process.env.CONTRADICTION_HOME = home;

    const sample = {
      id: "DIFF_INCOMPLETE_STUB",
      fingerprint: "fp1",
      verdict: "UNVERIFIED_CLAIM" as const,
      tier: "TIER2_HEURISTIC" as const,
      severity: "MEDIUM" as const,
      claim: "No TODOs",
      evidence: "src/a.ts:1 TODO"
    };

    recordRuleTriggers([sample, sample, sample, sample], ws);
    recordFeedback({ ruleId: "DIFF_INCOMPLETE_STUB", reason: "Intentional", notUseful: true, workspaceRoot: ws });
    recordFeedback({ ruleId: "DIFF_INCOMPLETE_STUB", reason: "Intentional", notUseful: true, workspaceRoot: ws });

    const { active } = applyTelemetryFilters([{ ...sample, fingerprint: "fp2" }], ws);
    expect(active[0]?.severity).toBe("INFO");

    const sarif = buildSarifReport(active, ws);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results.length).toBe(1);
  });

  it("ignores out-of-workspace and Windows cross-drive artifact paths in SessionLedger", () => {
    const home = makeTempDir("contradiction-ledger-home-");
    process.env.CONTRADICTION_HOME = home;
    const ledger = loadLedger("D:\\contradiction", "conv-cross-drive");
    markFileDirty(ledger, "C:\\Users\\ugant\\.gemini\\antigravity\\brain\\x\\walkthrough.md");
    markFileDirty(ledger, "..\\outside\\secret.ts");
    expect(getUnverifiedFiles(ledger)).toEqual([]);
  });
});
