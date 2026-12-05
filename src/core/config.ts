import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as crypto from "node:crypto";
import type {
  ContradictionConfig,
  ContradictionFinding,
  ContradictionMode,
  Severity,
  SoundnessTier,
  TypedVerdict
} from "./types.js";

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

export function getPackageVersion(pkgRoot?: string): string {
  const candidates = [
    ...(pkgRoot ? [path.join(pkgRoot, "package.json")] : []),
    path.resolve(process.cwd(), "package.json")
  ];
  for (const p of candidates) {
    const pkg = safeReadJson<{ name?: string; version?: string }>(p);
    if (pkg?.version && (!pkg.name || pkg.name === "contradiction")) {
      return pkg.version;
    }
  }
  return "3.3.0";
}

export function globToRegex(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "::DOUBLESTAR_SLASH::")
    .replace(/\*\*/g, "::DOUBLESTAR::")
    .replace(/\*/g, "[^/]*")
    .replace(/::DOUBLESTAR_SLASH::/g, "(?:.*/)?")
    .replace(/::DOUBLESTAR::/g, ".*");
  return new RegExp(`^${escaped}$`);
}

export function matchesGlob(relPath: string, globs?: string[]): boolean {
  if (!globs || globs.length === 0) return false;
  const norm = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  return globs.some((g) => globToRegex(g.replace(/\\/g, "/").replace(/^\.\//, "")).test(norm));
}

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

export function walkFiles(
  startDir: string,
  options: { skipDirs?: Set<string>; maxFiles?: number; includeFile?: (name: string) => boolean } = {}
): string[] {
  const skip =
    options.skipDirs ??
    new Set(["node_modules", ".git", "dist", "build", "out", ".venv", "venv", "__pycache__", "target"]);
  const maxFiles = options.maxFiles ?? 1500;
  const out: string[] = [];
  const stack = [startDir];

  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (out.length >= maxFiles) break;
      if (skip.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && (!options.includeFile || options.includeFile(entry.name))) {
        out.push(full);
      }
    }
  }
  return out;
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
  const rand = Math.random().toString(36).slice(2, 8);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${rand}.tmp`;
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

export function createFinding(
  id: string,
  fingerprintParts: Array<string | number | undefined>,
  claim: string,
  evidence: string,
  opts: {
    verdict?: TypedVerdict;
    tier?: SoundnessTier;
    severity?: Severity;
    file?: string;
    line?: number;
    fix?: string;
  } = {}
): ContradictionFinding {
  return {
    id,
    fingerprint: makeFingerprint([id, ...fingerprintParts]),
    verdict: opts.verdict ?? "CONTRADICTED_BY_EVIDENCE",
    tier: opts.tier ?? "TIER1_SOUND",
    severity: opts.severity ?? "HIGH",
    claim,
    evidence,
    ...(opts.file ? { file: opts.file } : {}),
    ...(opts.line !== undefined ? { line: opts.line } : {}),
    ...(opts.fix ? { suggestedFix: { description: opts.fix } } : {})
  };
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
