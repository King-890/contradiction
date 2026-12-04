import * as os from "node:os";
import * as path from "node:path";
import {
  CONTRADICTION_RULE_SNIPPET,
  mergeMcpConfigEntry,
  removeMcpConfigEntry,
  upsertMarkerBlock
} from "./marker-fs.js";

export function attachVsCodeCopilotRepo(
  repoRoot: string,
  packageRoot: string,
  backupDir?: string
): string[] {
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");

  // VS Code uses root key "servers" with "type": "stdio"
  const vscodeMcp = path.join(repoRoot, ".vscode", "mcp.json");
  mergeMcpConfigEntry(
    vscodeMcp,
    "servers",
    "contradiction-engine",
    { type: "stdio", command: "node", args: [mcpServerPath] },
    backupDir
  );

  const copilotInstructions = path.join(repoRoot, ".github", "copilot-instructions.md");
  upsertMarkerBlock(copilotInstructions, CONTRADICTION_RULE_SNIPPET, { backupDir });

  return [vscodeMcp, copilotInstructions];
}

export function installVsCodeGlobal(
  packageRoot: string,
  homeDir = os.homedir(),
  backupDir?: string
): string[] {
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");
  const candidates =
    process.platform === "win32"
      ? [path.join(homeDir, "AppData", "Roaming", "Code", "User", "mcp.json")]
      : process.platform === "darwin"
        ? [path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json")]
        : [path.join(homeDir, ".config", "Code", "User", "mcp.json")];

  const touched: string[] = [];
  for (const mcpPath of candidates) {
    mergeMcpConfigEntry(
      mcpPath,
      "servers",
      "contradiction-engine",
      { type: "stdio", command: "node", args: [mcpServerPath] },
      backupDir
    );
    touched.push(mcpPath);
  }
  return touched;
}

export function uninstallVsCodeGlobal(homeDir = os.homedir(), backupDir?: string): void {
  const mcpPath =
    process.platform === "win32"
      ? path.join(homeDir, "AppData", "Roaming", "Code", "User", "mcp.json")
      : process.platform === "darwin"
        ? path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json")
        : path.join(homeDir, ".config", "Code", "User", "mcp.json");
  removeMcpConfigEntry(mcpPath, "servers", "contradiction-engine", backupDir);
}
