import * as os from "node:os";
import * as path from "node:path";
import {
  CONTRADICTION_RULE_SNIPPET,
  mergeMcpConfigEntry,
  removeMarkerBlock,
  removeMcpConfigEntry,
  upsertMarkerBlock
} from "./marker-fs.js";

const TOML_BEGIN = "# BEGIN CONTRADICTION";
const TOML_END = "# END CONTRADICTION";

function buildCodexTomlBlock(mcpServerPath: string): string {
  const escapedPath = mcpServerPath.replace(/\\/g, "\\\\");
  return `[mcp_servers.contradiction-engine]
command = "node"
args = ["${escapedPath}"]`;
}

export function attachCodexAndWindsurfRepo(
  repoRoot: string,
  packageRoot: string,
  backupDir?: string
): string[] {
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");
  const touched: string[] = [];

  const agentsMd = path.join(repoRoot, "AGENTS.md");
  upsertMarkerBlock(agentsMd, CONTRADICTION_RULE_SNIPPET, { backupDir });
  touched.push(agentsMd);

  const codexToml = path.join(repoRoot, ".codex", "config.toml");
  upsertMarkerBlock(codexToml, buildCodexTomlBlock(mcpServerPath), {
    beginMarker: TOML_BEGIN,
    endMarker: TOML_END,
    backupDir
  });
  touched.push(codexToml);

  const windsurfRule = path.join(repoRoot, ".windsurf", "rules", "contradiction.md");
  upsertMarkerBlock(windsurfRule, CONTRADICTION_RULE_SNIPPET, { backupDir });
  touched.push(windsurfRule);

  return touched;
}

export function installCodexAndWindsurfGlobal(
  packageRoot: string,
  homeDir = os.homedir(),
  backupDir?: string
): string[] {
  const mcpServerPath = path.join(packageRoot, "dist", "mcp-server.mjs");
  const touched: string[] = [];

  const codexToml = path.join(homeDir, ".codex", "config.toml");
  upsertMarkerBlock(codexToml, buildCodexTomlBlock(mcpServerPath), {
    beginMarker: TOML_BEGIN,
    endMarker: TOML_END,
    backupDir
  });
  touched.push(codexToml);

  const codexAgents = path.join(homeDir, ".codex", "AGENTS.md");
  upsertMarkerBlock(codexAgents, CONTRADICTION_RULE_SNIPPET, { backupDir });
  touched.push(codexAgents);

  const windsurfMcp = path.join(homeDir, ".codeium", "windsurf", "mcp_config.json");
  mergeMcpConfigEntry(
    windsurfMcp,
    "mcpServers",
    "contradiction-engine",
    { command: "node", args: [mcpServerPath] },
    backupDir
  );
  touched.push(windsurfMcp);

  return touched;
}

export function uninstallCodexAndWindsurfGlobal(homeDir = os.homedir(), backupDir?: string): void {
  removeMarkerBlock(path.join(homeDir, ".codex", "config.toml"), {
    beginMarker: TOML_BEGIN,
    endMarker: TOML_END,
    backupDir
  });
  removeMarkerBlock(path.join(homeDir, ".codex", "AGENTS.md"), { backupDir });
  removeMcpConfigEntry(
    path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
    "mcpServers",
    "contradiction-engine",
    backupDir
  );
}
