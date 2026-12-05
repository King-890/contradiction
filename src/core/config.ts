import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as crypto from "node:crypto";
import type { ContradictionConfig, ContradictionMode } from "./types.js";

export const DEFAULT_CONFIG: ContradictionConfig = {
  mode: "balanced",
  enableNetworkResearch: true,
  mutationMaxMutants: 5,
  maxStopRetries: 2,
  ignorePaths: [
    "node_modules/**",
    "dist/**",
    "build/**",
    ".git/**",
    ".venv/**",
    "venv/**",
    "__pycache__/**",
    "target/**"
  ]
};

export function getGlobalContradictionDir(): string {
  return process.env.CONTRADICTION_HOME
    ? path.resolve(process.env.CONTRADICTION_HOME)
    : path.join(os.homedir(), ".contradiction");
}

export function getPluginDataDir(): string {
  if (process.env.PLUGIN_DATA && process.env.PLUGIN_DATA.trim().length > 0) {
    return path.resolve(process.env.PLUGIN_DATA);
  }
  return path.join(getGlobalContradictionDir(), "data");
}

export function getWorkspaceId(workspaceRoot: string): string {
  return crypto
    .createHash("sha256")
    .update(path.resolve(workspaceRoot).toLowerCase())
    .digest("hex")
    .slice(0, 16);
}

export function safeReadJson<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8");
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function safeWriteJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2) + "\n", "utf8");
    fs.renameSync(tmpPath, filePath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Best-effort temp cleanup
      }
    }
  }
}

function isValidMode(mode: unknown): mode is ContradictionMode {
  return mode === "strict" || mode === "balanced" || mode === "advisory";
}

export function loadConfig(workspaceRoot?: string): ContradictionConfig {
  const globalCfgPath = path.join(getGlobalContradictionDir(), "config.json");
  const globalCfg = safeReadJson<Partial<ContradictionConfig>>(globalCfgPath) ?? {};
  const projectCfgPath = workspaceRoot
    ? path.join(workspaceRoot, ".contradiction", "config.json")
    : "";
  const projectCfg =
    projectCfgPath && fs.existsSync(projectCfgPath)
      ? (safeReadJson<Partial<ContradictionConfig>>(projectCfgPath) ?? {})
      : {};

  const mergedMode = isValidMode(projectCfg.mode)
    ? projectCfg.mode
    : isValidMode(globalCfg.mode)
      ? globalCfg.mode
      : DEFAULT_CONFIG.mode;

  return {
    mode: mergedMode,
    enableNetworkResearch:
      projectCfg.enableNetworkResearch ??
      globalCfg.enableNetworkResearch ??
      DEFAULT_CONFIG.enableNetworkResearch,
    mutationMaxMutants:
      projectCfg.mutationMaxMutants ??
      globalCfg.mutationMaxMutants ??
      DEFAULT_CONFIG.mutationMaxMutants,
    maxStopRetries:
      projectCfg.maxStopRetries ??
      globalCfg.maxStopRetries ??
      DEFAULT_CONFIG.maxStopRetries,
    ignorePaths:
      projectCfg.ignorePaths ??
      globalCfg.ignorePaths ??
      DEFAULT_CONFIG.ignorePaths,
    verifyCommands: {
      ...globalCfg.verifyCommands,
      ...projectCfg.verifyCommands
    }
  };
}

export function makeFingerprint(parts: Array<string | number | undefined>): string {
  const key = parts.map((p) => String(p ?? "")).join("::");
  return crypto.createHash("sha256").update(key).digest("hex").slice(0, 16);
}

export function toPosixRel(root: string, targetPath: string): string {
  const isWinRoot = /^[A-Za-z]:[\\/]/.test(root);
  const isWinTarget = /^[A-Za-z]:[\\/]/.test(targetPath);
  if (isWinRoot) {
    return path.win32.relative(root, path.win32.resolve(root, targetPath)).replace(/\\/g, "/");
  }
  if (isWinTarget) {
    return targetPath.replace(/\\/g, "/");
  }
  const normalizedTarget = targetPath.includes("\\") ? targetPath.replace(/\\/g, "/") : targetPath;
  const rel = path.relative(root, path.resolve(root, normalizedTarget));
  return rel.replace(/\\/g, "/");
}
