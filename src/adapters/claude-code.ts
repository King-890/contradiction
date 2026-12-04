import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { safeReadJson, safeWriteJson } from "../core/config.js";
import {
  CONTRADICTION_RULE_SNIPPET,
  backupExistingFile,
  mergeMcpConfigEntry,
  removeMarkerBlock,
  removeMcpConfigEntry,
  upsertMarkerBlock
} from "./marker-fs.js";

export function attachClaudeCodeRepo(
  repoRoot: string,
  packageRoot: string,
  backupDir?: string
): string[] {
  const created: string[] = [];
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");
  const claudeHookPath = path.join(packageRoot, "dist", "claude-dispatch.mjs");

  const claudeMdPath = path.join(repoRoot, "CLAUDE.md");
  upsertMarkerBlock(claudeMdPath, CONTRADICTION_RULE_SNIPPET, { backupDir });
  created.push(claudeMdPath);

  const mcpPath = path.join(repoRoot, ".mcp.json");
  mergeMcpConfigEntry(
    mcpPath,
    "mcpServers",
    "contradiction-engine",
    { command: "node", args: [mcpServerPath] },
    backupDir
  );
  created.push(mcpPath);

  // Repo-local .claude/settings.local.json hooks so Claude Code gets deterministic PreToolUse + Stop gates
  const settingsPath = path.join(repoRoot, ".claude", "settings.local.json");
  backupExistingFile(settingsPath, backupDir);
  const existing = safeReadJson<Record<string, unknown>>(settingsPath) ?? {};
  const hooks =
    typeof existing.hooks === "object" && existing.hooks !== null
      ? { ...(existing.hooks as Record<string, unknown>) }
      : {};

  hooks.PreToolUse = [
    {
      matcher: "Bash|Write|Edit|MultiEdit",
      hooks: [{ type: "command", command: `node "${claudeHookPath}" PreToolUse`, timeout: 10 }]
    }
  ];
  hooks.PostToolUse = [
    {
      matcher: "Bash|Write|Edit|MultiEdit",
      hooks: [{ type: "command", command: `node "${claudeHookPath}" PostToolUse`, timeout: 15 }]
    }
  ];
  hooks.Stop = [
    {
      matcher: "*",
      hooks: [{ type: "command", command: `node "${claudeHookPath}" Stop`, timeout: 15 }]
    }
  ];
  safeWriteJson(settingsPath, { ...existing, hooks });
  created.push(settingsPath);

  return created;
}

export function installClaudeCodeGlobal(
  packageRoot: string,
  homeDir = os.homedir(),
  backupDir?: string
): string[] {
  const touched: string[] = [];
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");
  const claudeConfig = path.join(homeDir, ".claude.json");
  mergeMcpConfigEntry(
    claudeConfig,
    "mcpServers",
    "contradiction-engine",
    { command: "node", args: [mcpServerPath] },
    backupDir
  );
  touched.push(claudeConfig);

  const globalClaudeMd = path.join(homeDir, ".claude", "CLAUDE.md");
  upsertMarkerBlock(globalClaudeMd, CONTRADICTION_RULE_SNIPPET, { backupDir });
  touched.push(globalClaudeMd);
  return touched;
}

export function uninstallClaudeCodeGlobal(homeDir = os.homedir(), backupDir?: string): void {
  removeMcpConfigEntry(path.join(homeDir, ".claude.json"), "mcpServers", "contradiction-engine", backupDir);
  removeMarkerBlock(path.join(homeDir, ".claude", "CLAUDE.md"), { backupDir });
}
