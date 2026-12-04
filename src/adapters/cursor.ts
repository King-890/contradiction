import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  CONTRADICTION_RULE_SNIPPET,
  mergeMcpConfigEntry,
  removeMcpConfigEntry
} from "./marker-fs.js";

const CURSOR_MDC_CONTENT = `---
description: Always-on Contradiction adversarial verification and deep-research grounding rules
alwaysApply: true
---

${CONTRADICTION_RULE_SNIPPET}
`;

export function attachCursorRepo(repoRoot: string, packageRoot: string, backupDir?: string): string[] {
  const mdcPath = path.join(repoRoot, ".cursor", "rules", "contradiction.mdc");
  fs.mkdirSync(path.dirname(mdcPath), { recursive: true });
  fs.writeFileSync(mdcPath, CURSOR_MDC_CONTENT, "utf8");

  const mcpPath = path.join(repoRoot, ".cursor", "mcp.json");
  mergeMcpConfigEntry(
    mcpPath,
    "mcpServers",
    "contradiction-engine",
    { command: "node", args: [path.join(packageRoot, "dist", "mcp-server.mjs")] },
    backupDir
  );
  return [mdcPath, mcpPath];
}

export function installCursorGlobal(
  packageRoot: string,
  homeDir = os.homedir(),
  backupDir?: string
): string[] {
  const mcpPath = path.join(homeDir, ".cursor", "mcp.json");
  mergeMcpConfigEntry(
    mcpPath,
    "mcpServers",
    "contradiction-engine",
    { command: "node", args: [path.join(packageRoot, "dist", "mcp-server.mjs")] },
    backupDir
  );
  return [mcpPath];
}

export function uninstallCursorGlobal(homeDir = os.homedir(), backupDir?: string): void {
  removeMcpConfigEntry(path.join(homeDir, ".cursor", "mcp.json"), "mcpServers", "contradiction-engine", backupDir);
}
