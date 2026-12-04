import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeArchitectureGraph } from "../../src/core/architecture-graph.js";
import { analyzeFileWithTreeSitter } from "../../src/core/ast-engine.js";
import { auditEnvContracts } from "../../src/core/contract-auditor.js";
import { contradictDiff, parseUnifiedDiff } from "../../src/core/diff-contradictor.js";
import { runDifferentialMutationProbe } from "../../src/core/mutation-probe.js";
import { profileProject } from "../../src/core/profiler.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "contradiction-v2-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v2 Bug Fixes & Multi-Language/Architecture Upgrades", () => {
  it("parses deleted files and quoted paths with spaces without bleeding across hunks", () => {
    const rawDiff = [
      'diff --git "a/dir with space/keep.ts" "b/dir with space/keep.ts"',
      '--- "a/dir with space/keep.ts"',
      '+++ "b/dir with space/keep.ts"',
      "@@ -1 +1 @@",
      "-export const a = 1;",
      "+export const a = 2;",
      "diff --git a/removed.ts b/removed.ts",
      "deleted file mode 100644",
      "--- a/removed.ts",
      "+++ /dev/null",
      "@@ -1,2 +0,0 @@",
      "-const oldLine = 1;",
      "-const secondOldLine = 2;"
    ].join("\n");

    const parsed = parseUnifiedDiff(rawDiff);
    expect(parsed.length).toBe(1);
    expect(parsed[0]?.relPath).toBe("dir with space/keep.ts");
    expect(parsed[0]?.removedLines.length).toBe(1);
  });

  it("ignores untracked workspace files on --staged and scans non-git directories directly", async () => {
    const gitDir = makeTempDir("v2-staged-");
    execFileSync("git", ["init"], { cwd: gitDir });
    execFileSync("git", ["config", "user.email", "t@e.com"], { cwd: gitDir });
    execFileSync("git", ["config", "user.name", "T"], { cwd: gitDir });
    fs.writeFileSync(path.join(gitDir, "clean.ts"), "export const ok = 1;\n");
    execFileSync("git", ["add", "clean.ts"], { cwd: gitDir });
    execFileSync("git", ["commit", "-m", "init"], { cwd: gitDir });

    // Untracked file with swallowed error must NOT fail `--staged`
    fs.writeFileSync(path.join(gitDir, "untracked.ts"), "export function u() { try {} catch {} }\n");
    const stagedFindings = await contradictDiff(gitDir, { staged: true });
    expect(stagedFindings.some((f) => f.file === "untracked.ts")).toBe(false);

    // Non-git repo still scans files instead of returning empty
    const nonGit = makeTempDir("v2-nongit-");
    fs.writeFileSync(path.join(nonGit, "bad.ts"), "export function b() { try {} catch {} }\n");
    const nonGitFindings = await contradictDiff(nonGit);
    expect(nonGitFindings.some((f) => f.file === "bad.ts")).toBe(true);
  });

  it("profiles monorepo subpackages and detects mypy even with custom lint config", () => {
    const dir = makeTempDir("v2-mono-");
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "mono", workspaces: ["packages/*"] })
    );
    fs.writeFileSync(path.join(dir, "pyproject.toml"), "[tool.mypy]\nstrict = true\n");
    fs.mkdirSync(path.join(dir, ".contradiction"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, ".contradiction", "config.json"),
      JSON.stringify({ verifyCommands: { lint: "custom-lint" } })
    );
    fs.mkdirSync(path.join(dir, "packages", "web"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "packages", "web", "package.json"),
      JSON.stringify({ name: "@mono/web", scripts: { test: "vitest" } })
    );

    const profile = profileProject(dir);
    expect(profile.verifyCommands.lint).toBe("custom-lint");
    expect(profile.verifyCommands.typecheck).toBe("mypy .");
    expect(profile.workspaces.some((w) => w.name === "@mono/web" && w.relPath === "packages/web")).toBe(true);
  });

  it("uses Tree-sitter WASM AST to detect Python except: pass and TypeScript empty catch", async () => {
    const pyFindings = await analyzeFileWithTreeSitter(
      "app.py",
      "def load():\n    try:\n        x = 1\n    except Exception:\n        pass\n"
    );
    expect(pyFindings.some((f) => f.id === "AST_EMPTY_EXCEPT_PASS")).toBe(true);

    const tsFindings = await analyzeFileWithTreeSitter(
      "app.ts",
      "export function load() { try { return 1; } catch (err) {} }\n"
    );
    expect(tsFindings.some((f) => f.id === "AST_EMPTY_CATCH")).toBe(true);
  });

  it("detects circular dependencies and architectural layer violations via TS compiler API", async () => {
    const dir = makeTempDir("v2-arch-");
    fs.writeFileSync(
      path.join(dir, "tsconfig.json"),
      JSON.stringify({ compilerOptions: { target: "ES2022", module: "NodeNext", moduleResolution: "NodeNext" }, include: ["src/**/*.ts"] })
    );
    fs.mkdirSync(path.join(dir, ".contradiction"), { recursive: true });
    fs.writeFileSync(path.join(dir, ".contradiction", "invariants.yml"), "layers:\n  - core\n  - ui\n");
    fs.mkdirSync(path.join(dir, "src", "core"), { recursive: true });
    fs.mkdirSync(path.join(dir, "src", "ui"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "core", "a.ts"), 'import { b } from "../ui/b.js";\nexport const a = b;\n');
    fs.writeFileSync(path.join(dir, "src", "ui", "b.ts"), 'import { a } from "../core/a.js";\nexport const b = a;\n');

    const findings = await analyzeArchitectureGraph(dir);
    const ids = findings.map((f) => f.id);
    expect(ids).toContain("ARCH_LAYER_VIOLATION");
    expect(ids).toContain("ARCH_CIRCULAR_DEPENDENCY");
  });

  it("detects undocumented environment variables against .env.example and blocks mutation traversal", () => {
    const dir = makeTempDir("v2-env-");
    fs.writeFileSync(path.join(dir, ".env.example"), "PORT=3000\nDATABASE_URL=\n");
    fs.writeFileSync(path.join(dir, "cfg.ts"), "export const secret = process.env.STRIPE_WEBHOOK_SECRET;\n");
    const envFindings = auditEnvContracts(dir, ["cfg.ts"]);
    expect(envFindings.some((f) => f.id === "CONTRACT_UNDOCUMENTED_ENV_VAR" && f.evidence.includes("STRIPE_WEBHOOK_SECRET"))).toBe(true);

    // Path traversal out of workspace is filtered cleanly
    const mutRes = runDifferentialMutationProbe({
      workspaceRoot: dir,
      targetFiles: ["../../outside.ts"],
      testCommand: "node -e \"process.exit(0)\""
    });
    expect(mutRes.totalMutants).toBe(0);
  });
});
