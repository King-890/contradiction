import * as fs from "node:fs";
import * as path from "node:path";
import { loadConfig, safeReadJson } from "./config.js";
import type { ProjectProfile, WorkspaceSubpackage } from "./types.js";

const INSTRUCTION_CANDIDATES = [
  "AGENTS.md",
  "GEMINI.md",
  "CLAUDE.md",
  ".cursorrules",
  ".windsurfrules",
  ".github/copilot-instructions.md",
  ".vscode/settings.json",
  ".claude/settings.json"
];

const LOCKFILE_CANDIDATES = [
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
  "uv.lock",
  "poetry.lock",
  "Pipfile.lock",
  "Cargo.lock",
  "go.sum"
];

function discoverSubpackages(root: string): WorkspaceSubpackage[] {
  const results: WorkspaceSubpackage[] = [];
  const seen = new Set<string>();
  const candidateContainers = new Set<string>(["packages", "apps", "services", "crates"]);

  const pkg = safeReadJson<{ workspaces?: string[] | { packages?: string[] } }>(
    path.join(root, "package.json")
  );
  const wsGlobs = Array.isArray(pkg?.workspaces)
    ? pkg.workspaces
    : (pkg?.workspaces?.packages ?? []);

  for (const g of wsGlobs) {
    const base = g.replace(/\/\*+$/, "").replace(/^\.\//, "");
    if (base && !base.includes("*")) candidateContainers.add(base);
  }

  for (const container of candidateContainers) {
    const absContainer = path.join(root, container);
    if (!fs.existsSync(absContainer) || !fs.statSync(absContainer).isDirectory()) continue;
    for (const entry of fs.readdirSync(absContainer, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const relPath = `${container}/${entry.name}`;
      if (seen.has(relPath)) continue;
      const subAbs = path.join(absContainer, entry.name);
      const stacks: string[] = [];
      let verifyCmd: string | undefined;

      const subPkg = safeReadJson<{ name?: string; scripts?: Record<string, string> }>(
        path.join(subAbs, "package.json")
      );
      if (subPkg) {
        stacks.push(fs.existsSync(path.join(subAbs, "tsconfig.json")) ? "typescript" : "javascript");
        if (subPkg.scripts?.test && !subPkg.scripts.test.includes("no test specified")) {
          verifyCmd = "npm test";
        }
      }
      if (fs.existsSync(path.join(subAbs, "pyproject.toml"))) {
        stacks.push("python");
        verifyCmd ??= "pytest";
      }
      if (fs.existsSync(path.join(subAbs, "Cargo.toml"))) {
        stacks.push("rust");
        verifyCmd ??= "cargo test";
      }
      if (fs.existsSync(path.join(subAbs, "go.mod"))) {
        stacks.push("go");
        verifyCmd ??= "go test ./...";
      }

      if (stacks.length > 0) {
        seen.add(relPath);
        results.push({
          name: subPkg?.name || entry.name,
          relPath,
          stacks,
          verifyCmd
        });
      }
    }
  }
  return results;
}

export function profileProject(workspaceRoot: string): ProjectProfile {
  const root = path.resolve(workspaceRoot);
  const cfg = loadConfig(root);
  const stacks = new Set<string>();
  const packageManagers = new Set<string>();
  const manifests: string[] = [];
  const lockfiles: string[] = [];
  const instructionFiles: string[] = [];
  const verifyCommands: ProjectProfile["verifyCommands"] = { ...cfg.verifyCommands };

  const exists = (rel: string): boolean => fs.existsSync(path.join(root, rel));

  for (const lf of LOCKFILE_CANDIDATES) {
    if (exists(lf)) lockfiles.push(lf);
  }
  for (const inst of INSTRUCTION_CANDIDATES) {
    if (exists(inst)) instructionFiles.push(inst);
  }

  for (const ruleDir of [".cursor/rules", ".agents/rules", ".github/instructions"]) {
    const abs = path.join(root, ruleDir);
    if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
      for (const entry of fs.readdirSync(abs)) {
        instructionFiles.push(`${ruleDir}/${entry}`);
      }
    }
  }

  if (exists("package.json")) {
    manifests.push("package.json");
    stacks.add(exists("tsconfig.json") ? "typescript" : "javascript");
    const pkg = safeReadJson<{
      scripts?: Record<string, string>;
    }>(path.join(root, "package.json"));

    if (exists("pnpm-lock.yaml")) packageManagers.add("pnpm");
    else if (exists("yarn.lock")) packageManagers.add("yarn");
    else if (exists("bun.lockb")) packageManagers.add("bun");
    else packageManagers.add("npm");

    const runner = packageManagers.has("pnpm")
      ? "pnpm"
      : packageManagers.has("yarn")
        ? "yarn"
        : packageManagers.has("bun")
          ? "bun run"
          : "npm run";

    const scripts = pkg?.scripts ?? {};
    if (!verifyCommands.test && scripts.test && !scripts.test.includes("no test specified")) {
      verifyCommands.test = runner === "npm run" ? "npm test" : `${runner} test`;
    }
    if (!verifyCommands.typecheck) {
      if (scripts.typecheck) verifyCommands.typecheck = `${runner} typecheck`;
      else if (scripts["type-check"]) verifyCommands.typecheck = `${runner} type-check`;
      else if (exists("tsconfig.json")) verifyCommands.typecheck = "npx tsc --noEmit";
    }
    if (!verifyCommands.lint && scripts.lint) verifyCommands.lint = `${runner} lint`;
    if (!verifyCommands.build && scripts.build) verifyCommands.build = `${runner} build`;
  }

  if (exists("pyproject.toml") || exists("requirements.txt") || exists("setup.py")) {
    stacks.add("python");
    if (exists("pyproject.toml")) manifests.push("pyproject.toml");
    if (exists("requirements.txt")) manifests.push("requirements.txt");
    if (exists("uv.lock")) packageManagers.add("uv");
    else if (exists("poetry.lock")) packageManagers.add("poetry");
    else packageManagers.add("pip");

    const pyPrefix = packageManagers.has("uv") ? "uv run " : "";
    if (!verifyCommands.test && (exists("tests") || exists("pytest.ini") || exists("pyproject.toml"))) {
      verifyCommands.test = `${pyPrefix}pytest`;
    }
    if (exists("pyproject.toml")) {
      const pyprojectRaw = fs.readFileSync(path.join(root, "pyproject.toml"), "utf8");
      if (!verifyCommands.lint && pyprojectRaw.includes("[tool.ruff")) {
        verifyCommands.lint = `${pyPrefix}ruff check .`;
      }
      if (!verifyCommands.typecheck && pyprojectRaw.includes("[tool.mypy")) {
        verifyCommands.typecheck = `${pyPrefix}mypy .`;
      }
    }
  }

  if (exists("Cargo.toml")) {
    stacks.add("rust");
    manifests.push("Cargo.toml");
    packageManagers.add("cargo");
    verifyCommands.test ??= "cargo test";
    verifyCommands.typecheck ??= "cargo check";
    verifyCommands.lint ??= "cargo clippy -- -D warnings";
    verifyCommands.build ??= "cargo build";
  }

  if (exists("go.mod")) {
    stacks.add("go");
    manifests.push("go.mod");
    packageManagers.add("go");
    verifyCommands.test ??= "go test ./...";
    verifyCommands.lint ??= "go vet ./...";
    verifyCommands.build ??= "go build ./...";
  }

  const workspaces = discoverSubpackages(root);
  for (const ws of workspaces) {
    for (const s of ws.stacks) stacks.add(s);
  }

  const orderedCmds = [
    verifyCommands.typecheck,
    verifyCommands.lint,
    verifyCommands.test,
    verifyCommands.build
  ].filter((c): c is string => Boolean(c));

  return {
    workspaceRoot: root,
    isGitRepo: exists(".git"),
    stacks: Array.from(stacks),
    packageManagers: Array.from(packageManagers),
    manifests,
    lockfiles,
    instructionFiles,
    workspaces,
    verifyCommands,
    suggestedVerifyCmd: orderedCmds[0],
    profiledAt: Date.now()
  };
}
