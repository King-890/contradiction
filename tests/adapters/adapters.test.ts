import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { installAntigravityPlugin, uninstallAntigravityPlugin } from "../../src/adapters/antigravity.js";
import { attachClaudeCodeRepo, installClaudeCodeGlobal, uninstallClaudeCodeGlobal } from "../../src/adapters/claude-code.js";
import { attachCodexAndWindsurfRepo, installCodexAndWindsurfGlobal, uninstallCodexAndWindsurfGlobal } from "../../src/adapters/codex-windsurf.js";
import { attachCursorRepo } from "../../src/adapters/cursor.js";
import { attachGitAndCiRepo } from "../../src/adapters/git-ci.js";
import { attachVsCodeCopilotRepo } from "../../src/adapters/vscode-copilot.js";

const tempDirs: string[] = [];
const pkgRoot = path.resolve(__dirname, "..", "..");

function makeTempDir(prefix = "contradiction-adp-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  delete process.env.CONTRADICTION_HOME;
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Cross-IDE & Global Plugin Adapters", () => {
  it("installs and uninstalls Antigravity plugin cleanly in isolated home", () => {
    const home = makeTempDir();
    const res = installAntigravityPlugin(pkgRoot, home);
    expect(res.method).toBe("copy");
    expect(fs.existsSync(path.join(res.targetDir, "plugin.json"))).toBe(true);
    expect(fs.existsSync(path.join(res.targetDir, "dist", "mcp-server.mjs"))).toBe(true);
    expect(fs.existsSync(path.join(res.targetDir, "dist", "hooks-dispatch.mjs"))).toBe(true);
    expect(uninstallAntigravityPlugin(home)).toBe(true);
    expect(fs.existsSync(res.targetDir)).toBe(false);
  });

  it("preserves existing user configs via marker blocks and backups across VS Code, Cursor, Claude, Codex, Windsurf, and Git", () => {
    const repo = makeTempDir("repo-");
    const home = makeTempDir("home-");
    process.env.CONTRADICTION_HOME = path.join(home, ".contradiction");
    const backupDir = path.join(home, ".contradiction", "backups");

    // Pre-existing user files that MUST NOT be clobbered
    fs.mkdirSync(path.join(repo, ".vscode"), { recursive: true });
    fs.writeFileSync(
      path.join(repo, ".vscode", "mcp.json"),
      JSON.stringify({ servers: { "user-server": { type: "stdio", command: "echo" } } })
    );
    fs.writeFileSync(path.join(repo, "CLAUDE.md"), "# User Claude Rules\nKeep it simple.\n");

    attachVsCodeCopilotRepo(repo, pkgRoot, backupDir);
    const vsMcp = JSON.parse(fs.readFileSync(path.join(repo, ".vscode", "mcp.json"), "utf8")) as {
      servers: Record<string, unknown>;
    };
    expect(vsMcp.servers["user-server"]).toBeDefined();
    expect(vsMcp.servers["contradiction-engine"]).toBeDefined();

    attachClaudeCodeRepo(repo, pkgRoot, backupDir);
    const claudeMd = fs.readFileSync(path.join(repo, "CLAUDE.md"), "utf8");
    expect(claudeMd).toContain("# User Claude Rules");
    expect(claudeMd).toContain("<!-- BEGIN CONTRADICTION -->");

    attachCursorRepo(repo, pkgRoot, backupDir);
    expect(fs.readFileSync(path.join(repo, ".cursor", "rules", "contradiction.mdc"), "utf8")).toContain(
      "alwaysApply: true"
    );
    const cursorHooks = JSON.parse(
      fs.readFileSync(path.join(repo, ".cursor", "hooks.json"), "utf8")
    ) as { version: number; hooks: Record<string, unknown[]> };
    expect(cursorHooks.version).toBe(1);
    expect(cursorHooks.hooks.beforeShellExecution).toBeDefined();
    expect(cursorHooks.hooks.afterFileEdit).toBeDefined();

    attachCodexAndWindsurfRepo(repo, pkgRoot, backupDir);
    expect(fs.readFileSync(path.join(repo, ".codex", "config.toml"), "utf8")).toContain(
      "[mcp_servers.contradiction-engine]"
    );

    attachGitAndCiRepo(repo, pkgRoot);
    expect(fs.existsSync(path.join(repo, ".githooks", "pre-commit"))).toBe(true);
    expect(fs.existsSync(path.join(repo, ".github", "workflows", "contradiction.yml"))).toBe(true);

    // Global install + uninstall preserves user keys
    fs.writeFileSync(path.join(home, ".claude.json"), JSON.stringify({ mcpServers: { existing: { command: "x" } } }));
    installClaudeCodeGlobal(pkgRoot, home, backupDir);
    installCodexAndWindsurfGlobal(pkgRoot, home, backupDir);
    uninstallClaudeCodeGlobal(home, backupDir);
    uninstallCodexAndWindsurfGlobal(home, backupDir);
    const afterClaude = JSON.parse(fs.readFileSync(path.join(home, ".claude.json"), "utf8")) as {
      mcpServers: Record<string, unknown>;
    };
    expect(afterClaude.mcpServers.existing).toBeDefined();
    expect(afterClaude.mcpServers["contradiction-engine"]).toBeUndefined();
  });
});
