import * as fs from "node:fs";
import * as path from "node:path";
import { safeReadJson } from "../core/config.js";

export interface LocalPackageSignatureInfo {
  packageName: string;
  installedVersion?: string;
  typesEntry?: string;
  exportedSymbols: string[];
}

function resolveTypesEntry(workspaceRoot: string, packageName: string, pkgDir: string, pkgJson: Record<string, unknown> | null): string | undefined {
  const candidates: string[] = [];

  const exportsField = pkgJson?.exports as Record<string, unknown> | undefined;
  const exportEntries = exportsField
    ? [
        exportsField["."],
        ...Object.entries(exportsField)
          .filter(([k]) => k !== "." && !k.includes("*") && k !== "./package.json")
          .map(([, v]) => v)
      ]
    : [];

  for (const expEntry of exportEntries) {
    if (expEntry && typeof expEntry === "object") {
      const obj = expEntry as Record<string, unknown>;
      const imp = obj.import as Record<string, unknown> | undefined;
      const req = obj.require as Record<string, unknown> | undefined;
      if (typeof imp?.types === "string") candidates.push(imp.types);
      if (typeof obj.types === "string") candidates.push(obj.types);
      if (typeof req?.types === "string") candidates.push(req.types);
      if (typeof obj.default === "string" && obj.default.endsWith(".d.ts")) {
        candidates.push(obj.default);
      }
    }
  }

  if (typeof pkgJson?.types === "string") candidates.push(pkgJson.types);
  if (typeof pkgJson?.typings === "string") candidates.push(pkgJson.typings);
  candidates.push("index.d.ts", "dist/index.d.ts", "dist/esm/types.d.ts");

  for (const rel of candidates) {
    const abs = path.resolve(pkgDir, rel);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) return abs;
  }

  // Fallback to DefinitelyTyped @types/<pkg>
  const dtName = packageName.startsWith("@")
    ? packageName.slice(1).replace("/", "__")
    : packageName;
  const dtCandidate = path.join(workspaceRoot, "node_modules", "@types", dtName, "index.d.ts");
  if (fs.existsSync(dtCandidate)) return dtCandidate;

  return undefined;
}

function collectDtsExports(filePath: string, symbols: Set<string>, depth = 0, visited = new Set<string>()): void {
  if (depth > 2 || visited.has(filePath) || !fs.existsSync(filePath)) return;
  visited.add(filePath);

  const content = fs.readFileSync(filePath, "utf8");
  const declRe =
    /export\s+(?:declare\s+)?(?:abstract\s+)?(?:function|class|const|let|type|interface|enum|namespace)\s+([A-Za-z_$][\w$]*)/g;
  for (const m of content.matchAll(declRe)) {
    if (m[1]) symbols.add(m[1]);
  }

  const namedRe = /export\s*\{([^}]+)\}/g;
  for (const m of content.matchAll(namedRe)) {
    for (const part of (m[1] ?? "").split(",")) {
      const clean = part.trim().split(/\s+as\s+/).pop()?.trim();
      if (clean && /^[A-Za-z_$][\w$]*$/.test(clean)) symbols.add(clean);
    }
  }

  // Follow relative barrel re-exports: `export * from "./foo.js";`
  const barrelRe = /export\s+(?:\*|\{[^}]+\})\s+from\s+["'](\.[^"']+)["']/g;
  for (const m of content.matchAll(barrelRe)) {
    const rel = m[1];
    if (!rel) continue;
    const base = path.resolve(path.dirname(filePath), rel.replace(/\.[cm]?js$/, ""));
    for (const candidate of [`${base}.d.ts`, `${base}.d.mts`, path.join(base, "index.d.ts")]) {
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        collectDtsExports(candidate, symbols, depth + 1, visited);
        break;
      }
    }
  }
}

/**
 * Inspects locally installed node_modules/<pkg> metadata, @types, and .d.ts barrel declarations
 * so agents verify exact API signatures from primary local files rather than guessing.
 */
export function inspectLocalNpmSignatures(
  workspaceRoot: string,
  packageName: string
): LocalPackageSignatureInfo | null {
  const pkgDir = path.join(workspaceRoot, "node_modules", ...packageName.split("/"));
  const pkgJsonPath = path.join(pkgDir, "package.json");
  if (!fs.existsSync(pkgJsonPath)) return null;

  const pkg = safeReadJson<Record<string, unknown>>(pkgJsonPath);
  const absTypes = resolveTypesEntry(workspaceRoot, packageName, pkgDir, pkg);
  const exportedSymbols = new Set<string>();

  if (absTypes) {
    collectDtsExports(absTypes, exportedSymbols);
  }

  return {
    packageName,
    installedVersion: typeof pkg?.version === "string" ? pkg.version : undefined,
    typesEntry: absTypes ? path.relative(workspaceRoot, absTypes) : undefined,
    exportedSymbols: Array.from(exportedSymbols).slice(0, 120)
  };
}
