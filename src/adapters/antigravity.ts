import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as os from "node:os";
import * as path from "node:path";

const require = createRequire(import.meta.url);

function resolveInstalledDepDir(resolvedSource: string, dep: string): string | null {
  const localDir = path.join(resolvedSource, "node_modules", dep);
  if (fs.existsSync(localDir)) return localDir;
  try {
    return path.dirname(require.resolve(`${dep}/package.json`, { paths: [resolvedSource] }));
  } catch {
    return null;
  }
}

export function getAntigravityPluginsDir(homeDir = os.homedir()): string {
  return path.join(homeDir, ".gemini", "config", "plugins");
}

/**
 * Installs or upgrades Contradiction as a self-contained native Antigravity plugin directory.
 * Uses in-place copy without deleting the root directory so live upgrades succeed on Windows
 * even while Antigravity holds a working-directory handle for the running MCP server.
 */
export function installAntigravityPlugin(
  packageRoot: string,
  homeDir = os.homedir()
): { targetDir: string; method: "copy" } {
  const pluginsDir = getAntigravityPluginsDir(homeDir);
  fs.mkdirSync(pluginsDir, { recursive: true });
  const targetDir = path.join(pluginsDir, "contradiction");
  const resolvedSource = path.resolve(packageRoot);

  // Replace if a leftover symlink/junction exists; otherwise update files in place
  if (fs.existsSync(targetDir)) {
    try {
      if (fs.lstatSync(targetDir).isSymbolicLink()) {
        fs.unlinkSync(targetDir);
      }
    } catch {
      // Ignore lstat edge cases
    }
  }
  fs.mkdirSync(targetDir, { recursive: true });

  for (const item of [
    "plugin.json",
    "mcp_config.json",
    "hooks.json",
    "README.md",
    "assets",
    "rules",
    "agents",
    "skills",
    "dist"
  ]) {
    const src = path.join(resolvedSource, item);
    if (fs.existsSync(src)) {
      fs.cpSync(src, path.join(targetDir, item), { recursive: true, force: true });
    }
  }

  // Copy externalized runtime dependencies (supporting hoisted npm/npx/pnpm layouts)
  for (const dep of ["typescript", "web-tree-sitter", "tree-sitter-wasms"]) {
    const depSrc = resolveInstalledDepDir(resolvedSource, dep);
    if (depSrc && fs.existsSync(depSrc)) {
      const depDst = path.join(targetDir, "node_modules", dep);
      fs.mkdirSync(path.dirname(depDst), { recursive: true });
      fs.cpSync(depSrc, depDst, { recursive: true, force: true });
    }
  }

  return { targetDir, method: "copy" };
}

export function uninstallAntigravityPlugin(homeDir = os.homedir()): boolean {
  const targetDir = path.join(getAntigravityPluginsDir(homeDir), "contradiction");
  if (!fs.existsSync(targetDir)) return false;
  fs.rmSync(targetDir, { recursive: true, force: true });
  return true;
}
