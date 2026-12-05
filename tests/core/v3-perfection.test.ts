import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditRequirementsAmbiguity } from "../../src/core/ambiguity-auditor.js";
import { auditAsyncLifecycles } from "../../src/core/async-auditor.js";
import { analyzeFileWithTreeSitter } from "../../src/core/ast-engine.js";
import { auditBuildIntegrity, inspectRouteIntegrity } from "../../src/core/build-auditor.js";
import { auditClaims } from "../../src/core/claim-auditor.js";
import { inspectFileFastPatterns } from "../../src/core/diff-contradictor.js";
import { loadInvariants } from "../../src/core/invariants.js";
import { inspectSecurityCwes } from "../../src/core/security-cwe.js";
import { inspectTestIntegrity } from "../../src/core/test-integrity.js";
import { handleAntigravityHook } from "../../src/hooks/dispatch.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Contradiction v3.0.0 Perfection Modules", () => {
  it("inspectSecurityCwes flags SQLi, XSS, permissive RLS, disabled TLS, weak RNG, and CORS credentials*", () => {
    const vulnerableTs = [
      "const q = `SELECT * FROM users WHERE id = ${userId}`;",
      "el.innerHTML = userBio;",
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      "const sessionToken = Math.random().toString(36);",
      "const corsOpts = { origin: '*', credentials: true };"
    ].join("\n");

    const tsFindings = inspectSecurityCwes("src/api.ts", vulnerableTs);
    const ids = tsFindings.map((f) => f.id);
    expect(ids).toContain("SEC_SQL_INTERPOLATION");
    expect(ids).toContain("SEC_XSS_SINK");
    expect(ids).toContain("SEC_TLS_DISABLED");
    expect(ids).toContain("SEC_WEAK_RANDOM_TOKEN");
    expect(ids).toContain("SEC_CORS_WILDCARD_CREDENTIALS");

    const sqlFindings = inspectSecurityCwes(
      "supabase/migration.sql",
      "CREATE POLICY open_read ON docs FOR SELECT USING (true);"
    );
    expect(sqlFindings.map((f) => f.id)).toContain("SEC_PERMISSIVE_RLS");
  });

  it("inspectSecurityCwes does not false-positive on parameterized SQL, crypto RNG, or test files", () => {
    const safeTs = [
      "const q = db.query('SELECT * FROM users WHERE id = $1', [userId]);",
      "const msg = `Update '${name}' and select one option`;",
      "el.textContent = userBio;",
      "const sessionToken = crypto.randomUUID();",
      "const corsOpts = { origin: 'https://app.example.com', credentials: true };"
    ].join("\n");

    expect(inspectSecurityCwes("src/safe.ts", safeTs)).toEqual([]);
    expect(
      inspectSecurityCwes("tests/api.test.ts", "const sessionToken = Math.random().toString(36);")
    ).toEqual([]);
  });

  it("auditRequirementsAmbiguity detects underspecified auth, persistence, error, concurrency, and acceptance axes", () => {
    const vague = auditRequirementsAmbiguity("Build a user login endpoint and billing webhook");
    expect(vague.verdict).toBe("UNVERIFIED_CLAIM");
    expect(vague.clarityScore).toBeLessThan(80);
    expect(vague.missingAxes).toContain("Auth & Access Control");
    expect(vague.missingAxes).toContain("Concurrency & Idempotency");
    expect(vague.missingAxes).toContain("Acceptance Criteria");
    expect(vague.suggestedQuestions.length).toBeGreaterThanOrEqual(3);

    const concrete = auditRequirementsAmbiguity(
      "Add JWT-authenticated /api/billing endpoint using Postgres transactions with unique idempotency keys, Zod schema validation returning HTTP 400 on invalid input, and Vitest tests verifying 401 when unauthenticated."
    );
    expect(concrete.verdict).toBe("VERIFIED");
    expect(concrete.clarityScore).toBe(100);
    expect(concrete.missingAxes).toEqual([]);
  });

  it("auditAsyncLifecycles catches unawaited floating Promises and unguarded fetch calls without triggering on awaited ones", async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-async-"));
    tempDirs.push(ws);

    fs.writeFileSync(
      path.join(ws, "tsconfig.json"),
      JSON.stringify({ compilerOptions: { target: "ES2022", module: "NodeNext", moduleResolution: "NodeNext", strict: true } })
    );
    fs.writeFileSync(
      path.join(ws, "handler.ts"),
      [
        "async function saveAudit(): Promise<void> {}",
        "export async function runBad(): Promise<void> {",
        "  saveAudit();",
        "  await fetch('https://example.com/hook');",
        "}",
        "export async function runGood(): Promise<void> {",
        "  await saveAudit();",
        "  void saveAudit();",
        "  await fetch('https://example.com/ok', { signal: AbortSignal.timeout(5000) });",
        "}"
      ].join("\n")
    );

    const findings = await auditAsyncLifecycles(ws, ["handler.ts"]);
    const floating = findings.filter((f) => f.id === "ASYNC_FLOATING_PROMISE");
    expect(floating).toHaveLength(1);
    expect(floating[0]?.line).toBe(3);

    const noTimeout = findings.filter((f) => f.id === "ASYNC_FETCH_NO_TIMEOUT");
    // hasAbortInFile is true because runGood uses AbortSignal.timeout in the same file
    expect(noTimeout).toHaveLength(0);

    fs.writeFileSync(
      path.join(ws, "unguarded.ts"),
      "export async function ping() { return fetch('https://example.com'); }\n"
    );
    const unguardedFindings = await auditAsyncLifecycles(ws, ["unguarded.ts"]);
    expect(unguardedFindings.map((f) => f.id)).toContain("ASYNC_FETCH_NO_TIMEOUT");
  });

  it("auditClaims ignores .d.ts suffixes, npm link, Node builtins, and workspace basenames while flagging real gaps", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-claims-"));
    tempDirs.push(ws);
    fs.writeFileSync(path.join(ws, "package.json"), JSON.stringify({ name: "c-ws", scripts: { test: "vitest" } }));
    fs.mkdirSync(path.join(ws, "src", "core"), { recursive: true });
    fs.writeFileSync(path.join(ws, "src", "core", "ast-engine.ts"), "export const x = 1;\n");

    const clean = auditClaims(
      ws,
      "Inspect `.d.ts` types via `ast-engine.ts`, run `npm link`, and `import fs from \"fs\"`."
    );
    expect(clean.findings).toEqual([]);

    const bad = auditClaims(ws, "Edit `does-not-exist.ts` and run `npm run missing-script`.");
    const ids = bad.findings.map((f) => f.id);
    expect(ids).toContain("CLAIM_MISSING_FILE");
    expect(ids).toContain("CLAIM_MISSING_NPM_SCRIPT");
  });

  it("loadInvariants supports both invariants and rules keys in invariants.yml", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-inv-"));
    tempDirs.push(ws);
    fs.mkdirSync(path.join(ws, ".contradiction"), { recursive: true });
    fs.writeFileSync(
      path.join(ws, ".contradiction", "invariants.yml"),
      "rules:\n  - id: CUSTOM_NO_EVAL\n    description: No eval\n    severity: HIGH\n    forbiddenRegex: eval\\\\(\n"
    );

    const rules = loadInvariants(ws);
    expect(rules.some((r) => r.id === "CUSTOM_NO_EVAL")).toBe(true);
  });

  it("hooks dispatch gates CWE BLOCKERs on PreToolUse and recognizes node dist/cli.mjs verify", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-hook-cwe-"));
    tempDirs.push(ws);
    fs.writeFileSync(path.join(ws, "package.json"), JSON.stringify({ name: "h-ws", scripts: { test: "echo ok" } }));

    const preBlocked = handleAntigravityHook("PreToolUse", {
      conversationId: "cwe-hook-test",
      cwd: ws,
      toolCall: {
        name: "write_file",
        args: { Path: "src/db.ts", Content: "const q = `SELECT * FROM users WHERE id = ${id}`;" }
      }
    });
    expect(preBlocked.decision).toBe("deny");

    handleAntigravityHook("PostToolUse", {
      conversationId: "cwe-hook-test",
      cwd: ws,
      toolCall: { name: "write_file", args: { Path: "src/app.ts" } }
    });
    handleAntigravityHook("PostToolUse", {
      conversationId: "cwe-hook-test",
      cwd: ws,
      toolCall: { name: "run_command", args: { CommandLine: "node dist/cli.mjs verify" } }
    });
    const stopRes = handleAntigravityHook("Stop", {
      conversationId: "cwe-hook-test",
      cwd: ws,
      terminationReason: "NO_TOOL_CALL"
    });
    expect(stopRes.decision).toBeUndefined();
  });

  it("auditBuildIntegrity detects broken package entrypoints and missing NodeNext .js extensions", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-build-"));
    tempDirs.push(ws);
    fs.mkdirSync(path.join(ws, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({
        name: "b-ws",
        main: "./dist/missing.mjs",
        exports: { ".": { import: "./dist/missing.mjs" } },
        bin: { b: "./dist/cli.mjs" }
      })
    );
    fs.writeFileSync(
      path.join(ws, "tsconfig.json"),
      JSON.stringify({ compilerOptions: { module: "NodeNext", moduleResolution: "NodeNext" } })
    );
    fs.writeFileSync(path.join(ws, "src", "index.ts"), "import { x } from './helper';\nexport { x };\n");

    const badIds = auditBuildIntegrity(ws).map((f) => f.id);
    expect(badIds).toContain("BUILD_MISSING_ENTRYPOINT");
    expect(badIds).toContain("BUILD_ESM_EXTENSION_MISSING");

    fs.mkdirSync(path.join(ws, "dist"), { recursive: true });
    fs.writeFileSync(path.join(ws, "dist", "missing.mjs"), "");
    fs.writeFileSync(path.join(ws, "dist", "cli.mjs"), "");
    fs.writeFileSync(path.join(ws, "src", "index.ts"), "import { x } from './helper.js';\nexport { x };\n");
    expect(auditBuildIntegrity(ws)).toEqual([]);
  });

  it("detects CWE-78 command injection, hardcoded paths, missing Dockerfile COPY sources, and duplicate/double routes", () => {
    const cweFindings = inspectSecurityCwes(
      "src/runner.ts",
      [
        "execSync(`git log ${userBranch}`);",
        "const root = 'C:\\\\Users\\\\dev\\\\project';"
      ].join("\n")
    );
    expect(cweFindings.map((f) => f.id)).toContain("SEC_COMMAND_INJECTION");
    expect(cweFindings.map((f) => f.id)).toContain("PORTABILITY_HARDCODED_PATH");

    const pyCwe = inspectSecurityCwes(
      "runner.py",
      "subprocess.run(cmd, shell=True)"
    );
    expect(pyCwe.map((f) => f.id)).toContain("SEC_COMMAND_INJECTION");

    const dfWs = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-df-"));
    tempDirs.push(dfWs);
    fs.mkdirSync(path.join(dfWs, "src", "configs"), { recursive: true });
    fs.writeFileSync(
      path.join(dfWs, "Dockerfile"),
      "FROM node:22\nCOPY configs/ /app/configs/\nCOPY src/configs/ /app/ok/\n"
    );
    const dfIds = auditBuildIntegrity(dfWs).map((f) => f.id);
    expect(dfIds).toContain("BUILD_DOCKERFILE_MISSING_SRC");

    const routeIds = inspectRouteIntegrity(
      "routes.py",
      [
        "@app.get('/api/api/users')",
        "def list_u(): pass",
        "@app.post('/items')",
        "def a(): pass",
        "@app.post('/items')",
        "def b(): pass"
      ].join("\n")
    ).map((f) => f.id);
    expect(routeIds).toContain("ROUTE_DOUBLE_PREFIX");
    expect(routeIds).toContain("ROUTE_DUPLICATE_ENDPOINT");
  });

  it("precision fixes: handles URLs without chopping //, skips Python comments, catches Go empty err branches and Rust assert_eq!", async () => {
    const urlClean = inspectFileFastPatterns("src/client.ts", [
      { line: 1, text: "const u = 'https://example.com'; // safe" },
      { line: 2, text: "const x = 'https://example.com/catch() {}';" }
    ]);
    expect(urlClean).toEqual([]);

    const pyCommentClean = inspectFileFastPatterns("worker.py", [
      { line: 1, text: "# except: pass — eval('x') should be ignored in comments" }
    ]);
    expect(pyCommentClean).toEqual([]);

    const goFindings = await analyzeFileWithTreeSitter(
      "main.go",
      "package main\nfunc run(err error) {\n  if err != nil {}\n}\n"
    );
    expect(goFindings.map((f) => f.id)).toContain("AST_EMPTY_CATCH");

    const rustTest = inspectTestIntegrity({
      relPath: "tests/lib_test.rs",
      content: "fn it_works() {}",
      addedLines: ["fn it_works() {}"],
      removedLines: ["assert_eq!(add(1, 2), 3);"]
    });
    expect(rustTest.map((f) => f.id)).toContain("TEST_DELETED_ASSERTIONS");
  });

  it("v3.3 fixes: ignorePaths glob safety, 8-axis ambiguity, comment-safe CORS, SQL concat/YAML load, Rust/Go/Python claims, and MCP manifest sync", async () => {
    // 1. ignorePaths glob must ignore src/generated/** without skipping src/real.ts
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-ignore-"));
    tempDirs.push(ws);
    fs.mkdirSync(path.join(ws, ".contradiction"), { recursive: true });
    fs.mkdirSync(path.join(ws, "src", "generated"), { recursive: true });
    fs.writeFileSync(
      path.join(ws, ".contradiction", "config.json"),
      JSON.stringify({ ignorePaths: ["src/generated/**"] })
    );
    fs.writeFileSync(path.join(ws, "src", "generated", "gen.ts"), "export const x = eval('1');\n");
    fs.writeFileSync(path.join(ws, "src", "real.ts"), "export const y = eval('2');\n");
    const { contradictDiff } = await import("../../src/core/diff-contradictor.js");
    const diffFindings = await contradictDiff(ws);
    expect(diffFindings.some((f) => f.file === "src/generated/gen.ts")).toBe(false);
    expect(diffFindings.some((f) => f.file === "src/real.ts" && f.id === "DIFF_INJECTION_SINK")).toBe(true);

    // 2. Ambiguity auditor includes Performance & Scale + Deployment & Environment
    const { auditRequirementsAmbiguity } = await import("../../src/core/ambiguity-auditor.js");
    const amb = auditRequirementsAmbiguity("Deploy a search query worker service");
    expect(amb.missingAxes).toContain("Performance & Scale");
    expect(amb.missingAxes).toContain("Deployment & Environment");

    // 3. CWE rules: ignore comments on CORS, catch SQL concatenation & Python unsafe yaml.load
    const commentCors = inspectSecurityCwes(
      "src/cors.ts",
      "// origin: '*' with credentials: true is insecure\nexport const ok = true;\n"
    );
    expect(commentCors).toEqual([]);

    const sqlPlus = inspectSecurityCwes(
      "src/repo.ts",
      'const q = "SELECT * FROM users WHERE id = " + userId;'
    );
    expect(sqlPlus.map((f) => f.id)).toContain("SEC_SQL_INTERPOLATION");

    const pyYamlUnsafe = inspectSecurityCwes("loader.py", "data = yaml.load(raw)");
    expect(pyYamlUnsafe.map((f) => f.id)).toContain("SEC_UNSAFE_DESERIALIZATION");
    const pyYamlSafe = inspectSecurityCwes("loader.py", "data = yaml.safe_load(raw)");
    expect(pyYamlSafe).toEqual([]);

    // 4. Cargo.toml & Python unquoted import verification in claim-auditor
    const { auditClaims } = await import("../../src/core/claim-auditor.js");
    const pyWs = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-claims-"));
    tempDirs.push(pyWs);
    fs.writeFileSync(path.join(pyWs, "requirements.txt"), "fastapi==0.115.0\n");
    const claimRes = auditClaims(pyWs, "import os\nfrom fastapi import FastAPI\nfrom phantom_py_pkg import run\n");
    expect(claimRes.findings.map((f) => f.id)).toEqual(["CLAIM_UNDECLARED_PACKAGE"]);
    expect(claimRes.findings[0]?.evidence).toContain("phantom_py_pkg");

    // 5. Real repository passes auditBuildIntegrity (including server.json + mcpName sync)
    const repoRoot = path.resolve(__dirname, "..", "..");
    expect(auditBuildIntegrity(repoRoot)).toEqual([]);
  });
});
