import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { getGlobalContradictionDir } from "../core/config.js";

function buildHookScript(cliPath: string, hookType: "pre-commit" | "pre-push"): string {
  const normCli = cliPath.replace(/\\/g, "/");
  const cmd =
    hookType === "pre-commit"
      ? `node "${normCli}" audit --staged --fail-on high --sarif`
      : `node "${normCli}" verify`;

  return `#!/usr/bin/env sh
# Contradiction ${hookType} gate (chains any existing repo .git/hooks/${hookType})
LOCAL_HOOK="$(git rev-parse --git-dir 2>/dev/null)/hooks/${hookType}"
if [ -x "$LOCAL_HOOK" ]; then
  "$LOCAL_HOOK" "$@" || exit $?
fi
${cmd}
`;
}

const GH_WORKFLOW = `name: Contradiction Adversarial Gate

on:
  pull_request:
  push:
    branches: [main, master]

jobs:
  contradict:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run Contradiction Audit
        run: npx contradiction audit --base origin/\${{ github.base_ref || 'main' }} --sarif --fail-on high
      - name: Upload SARIF
        if: always() && hashFiles('.contradiction/diagnostics.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .contradiction/diagnostics.sarif
`;

export function attachGitAndCiRepo(repoRoot: string, packageRoot: string): string[] {
  const cliPath = path.join(packageRoot, "dist", "cli.mjs");
  const hooksDir = path.join(repoRoot, ".githooks");
  fs.mkdirSync(hooksDir, { recursive: true });

  const preCommit = path.join(hooksDir, "pre-commit");
  const prePush = path.join(hooksDir, "pre-push");
  fs.writeFileSync(preCommit, buildHookScript(cliPath, "pre-commit"), { mode: 0o755 });
  fs.writeFileSync(prePush, buildHookScript(cliPath, "pre-push"), { mode: 0o755 });

  if (fs.existsSync(path.join(repoRoot, ".git"))) {
    try {
      execFileSync("git", ["config", "core.hooksPath", ".githooks"], {
        cwd: repoRoot,
        stdio: "ignore"
      });
    } catch {
      // ignore if git config fails
    }
  }

  const wfPath = path.join(repoRoot, ".github", "workflows", "contradiction.yml");
  fs.mkdirSync(path.dirname(wfPath), { recursive: true });
  fs.writeFileSync(wfPath, GH_WORKFLOW, "utf8");

  return [preCommit, prePush, wfPath];
}

export function installGlobalGitHooks(packageRoot: string): string {
  const cliPath = path.join(packageRoot, "dist", "cli.mjs");
  const hooksDir = path.join(getGlobalContradictionDir(), "git-hooks");
  fs.mkdirSync(hooksDir, { recursive: true });

  fs.writeFileSync(path.join(hooksDir, "pre-commit"), buildHookScript(cliPath, "pre-commit"), {
    mode: 0o755
  });
  fs.writeFileSync(path.join(hooksDir, "pre-push"), buildHookScript(cliPath, "pre-push"), {
    mode: 0o755
  });

  const prevFile = path.join(getGlobalContradictionDir(), "prev-git-hooks-path.txt");
  try {
    const prev = execFileSync("git", ["config", "--global", "--get", "core.hooksPath"], {
      encoding: "utf8"
    }).trim();
    if (prev && prev !== hooksDir) {
      fs.writeFileSync(prevFile, prev, "utf8");
    }
  } catch {
    // no prior global core.hooksPath
  }

  execFileSync("git", ["config", "--global", "core.hooksPath", hooksDir], { stdio: "ignore" });
  return hooksDir;
}

export function uninstallGlobalGitHooks(): void {
  const hooksDir = path.join(getGlobalContradictionDir(), "git-hooks");
  const prevFile = path.join(getGlobalContradictionDir(), "prev-git-hooks-path.txt");
  try {
    const current = execFileSync("git", ["config", "--global", "--get", "core.hooksPath"], {
      encoding: "utf8"
    }).trim();
    if (path.resolve(current) === path.resolve(hooksDir)) {
      if (fs.existsSync(prevFile)) {
        const prev = fs.readFileSync(prevFile, "utf8").trim();
        if (prev) {
          execFileSync("git", ["config", "--global", "core.hooksPath", prev], { stdio: "ignore" });
        }
        fs.unlinkSync(prevFile);
      } else {
        execFileSync("git", ["config", "--global", "--unset", "core.hooksPath"], { stdio: "ignore" });
      }
    }
  } catch {
    // ignore
  }
  void os.homedir();
}
