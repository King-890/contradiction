import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { safeWriteJson } from "../core/config.js";
import {
  CONTRADICTION_RULE_SNIPPET,
  backupExistingFile,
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

  const cursorHooksPath = path.join(repoRoot, ".cursor", "hooks.json");
  const cursorHookScript = path.join(packageRoot, "dist", "cursor-dispatch.mjs");
  backupExistingFile(cursorHooksPath, backupDir);
  safeWriteJson(cursorHooksPath, {
    $schema: "https://unpkg.com/cursor-hooks/schema/hooks.schema.json",
    version: 1,
    hooks: {
      beforeShellExecution: [
        {
          command: `node "${cursorHookScript}" beforeShellExecution`,
          timeout: 10,
          failClosed: true
        }
      ],
      afterFileEdit: [
        {
          command: `node "${cursorHookScript}" afterFileEdit`,
          timeout: 15
        }
      ]
    }
  });
  return [mdcPath, mcpPath, cursorHooksPath];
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
