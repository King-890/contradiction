import * as fs from "node:fs";
import * as path from "node:path";
import { createFinding, safeReadJson, toPosixRel, walkFiles } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

function collectExportTargets(node: unknown, out: Array<{ key: string; target: string }>): void {
  if (typeof node === "string") {
    out.push({ key: "exports", target: node });
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectExportTargets(item, out);
    return;
  }
  if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === "string") out.push({ key: `exports.${k}`, target: v });
      else collectExportTargets(v, out);
    }
  }
}

function checkPackageManifestTargets(root: string, findings: ContradictionFinding[]): void {
  const pkgPath = path.join(root, "package.json");
  if (!fs.existsSync(pkgPath)) return;

  const pkg = safeReadJson<{
    name?: string;
    bin?: string | Record<string, string>;
    main?: string;
    module?: string;
    types?: string;
    typings?: string;
    exports?: unknown;
    files?: string[];
  }>(pkgPath);
  if (!pkg) return;

  const targets: Array<{ label: string; relPath: string }> = [];
  if (typeof pkg.bin === "string") {
    targets.push({ label: "bin", relPath: pkg.bin });
  } else if (pkg.bin && typeof pkg.bin === "object") {
    for (const [cmd, p] of Object.entries(pkg.bin)) {
      if (typeof p === "string") targets.push({ label: `bin.${cmd}`, relPath: p });
    }
  }
  if (pkg.main) targets.push({ label: "main", relPath: pkg.main });
  if (pkg.module) targets.push({ label: "module", relPath: pkg.module });
  if (pkg.types) targets.push({ label: "types", relPath: pkg.types });
  if (pkg.typings) targets.push({ label: "typings", relPath: pkg.typings });

  const exportTargets: Array<{ key: string; target: string }> = [];
  collectExportTargets(pkg.exports, exportTargets);
  for (const et of exportTargets) {
    if (!et.target.includes("*") && et.target.startsWith(".")) {
      targets.push({ label: et.key, relPath: et.target });
    }
  }

  for (const { label, relPath } of targets) {
    const abs = path.resolve(root, relPath);
    if (!fs.existsSync(abs)) {
      findings.push(
        createFinding(
          "BUILD_MISSING_ENTRYPOINT",
          [label, relPath],
          `Package field '${label}' resolves to an existing built or source file`,
          `package.json '${label}' points to '${relPath}', which does not exist at '${abs}'.`,
          {
            file: "package.json",
            line: 1,
            fix: `Run your build script or fix '${label}' in package.json so '${relPath}' exists before packaging.`
          }
        )
      );
    }
  }

  for (const fileEntry of pkg.files ?? []) {
    const clean = fileEntry.replace(/\/\*+$/, "").replace(/^\.\//, "");
    if (!clean || clean.includes("*")) continue;
    const abs = path.resolve(root, clean);
    if (!fs.existsSync(abs)) {
      findings.push(
        createFinding(
          "BUILD_MISSING_PACKAGE_FILE",
          [fileEntry],
          `Declared package.files entry '${fileEntry}' exists on disk`,
          `package.json 'files' includes '${fileEntry}', which is missing from '${root}'.`,
          {
            severity: "MEDIUM",
            file: "package.json",
            line: 1,
            fix: `Create '${fileEntry}', run the build, or remove the stale entry from package.json 'files'.`
          }
        )
      );
    }
  }
}

function scanEsmFileImports(
  root: string,
  fullPath: string,
  modRes: string,
  findings: ContradictionFinding[]
): void {
  const importRe = /(?:import|export)\s+(?:[^"']*?\s+from\s+)?["'](\.[^"']+)["']/g;
  const hasKnownExt = /\.(?:[cm]?js|json|node|s?css|sass|less|svg|png|jpe?g|webp|gif|txt|md|wasm)$/i;
  const rel = toPosixRel(root, fullPath);
  const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    for (const m of line.matchAll(importRe)) {
      const spec = m[1];
      if (!spec || spec === "." || spec === ".." || spec.endsWith("/") || hasKnownExt.test(spec)) {
        continue;
      }
      findings.push(
        createFinding(
          "BUILD_ESM_EXTENSION_MISSING",
          [rel, i + 1, spec],
          `Relative import '${spec}' in NodeNext module includes an explicit file extension`,
          `${rel}:${i + 1} imports '${spec}' without a '.js'/'.mjs' extension required by tsconfig moduleResolution='${modRes}'.`,
          {
            file: rel,
            line: i + 1,
            fix: `Update '${spec}' to '${spec}.js' (or '${spec}/index.js' for a directory barrel).`
          }
        )
      );
    }
  }
}

function checkNodeNextEsmImports(root: string, findings: ContradictionFinding[]): void {
  const tsconfigPath = path.join(root, "tsconfig.json");
  if (!fs.existsSync(tsconfigPath)) return;

  const tsconfig = safeReadJson<{
    compilerOptions?: { moduleResolution?: string; module?: string };
  }>(tsconfigPath);
  const modRes = (tsconfig?.compilerOptions?.moduleResolution ?? tsconfig?.compilerOptions?.module ?? "").toLowerCase();
  if (modRes !== "nodenext" && modRes !== "node16") return;

  const srcDir = fs.existsSync(path.join(root, "src")) ? path.join(root, "src") : root;
  const tsFiles = walkFiles(srcDir, {
    skipDirs: new Set(["node_modules", "dist", "build", ".git"]),
    maxFiles: 250,
    includeFile: (name) => /\.(?:ts|mts|cts|tsx)$/.test(name) && !name.endsWith(".d.ts")
  });
  for (const full of tsFiles) {
    scanEsmFileImports(root, full, modRes, findings);
  }
}

function checkDockerfileCopyPaths(root: string, findings: ContradictionFinding[]): void {
  const dfPath = path.join(root, "Dockerfile");
  if (!fs.existsSync(dfPath)) return;

  const lines = fs.readFileSync(dfPath, "utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    const m = /^(?:COPY|ADD)\s+(.+)$/i.exec(trimmed);
    if (!m?.[1] || trimmed.startsWith("#") || trimmed.startsWith("[")) continue;

    const tokens = m[1].split(/\s+/).filter((t) => !t.startsWith("--"));
    if (tokens.length < 2) continue;
    if (/--from=/i.test(m[1])) continue;

    const sources = tokens.slice(0, -1);
    for (const src of sources) {
      if (/^https?:\/\//i.test(src) || /[*?]/.test(src) || src.startsWith("$")) continue;
      const cleanSrc = src.replace(/\/+$/, "");
      if (!cleanSrc) continue;
      const abs = path.resolve(root, cleanSrc);
      if (!fs.existsSync(abs)) {
        findings.push(
          createFinding(
            "BUILD_DOCKERFILE_MISSING_SRC",
            [cleanSrc, i + 1],
            `Dockerfile instruction references existing build context path '${src}'`,
            `Dockerfile:${i + 1} copies '${src}', which does not exist in '${root}'.`,
            {
              file: "Dockerfile",
              line: i + 1,
              fix: `Update Dockerfile:${i + 1} source path '${src}' to match the real workspace directory.`
            }
          )
        );
      }
    }
  }
}

/**
 * Inspects backend route modules for duplicated API prefixes and duplicate HTTP endpoints.
 */
export function inspectRouteIntegrity(relPath: string, content: string): ContradictionFinding[] {
  if (isTestFile(relPath) || !/\.(?:[cm]?[jt]sx?|py)$/.test(relPath)) return [];
  const findings: ContradictionFinding[] = [];
  const lines = content.split(/\r?\n/);
  const seenRoutes = new Map<string, number>();
  const doublePrefixRe = new RegExp("[\"'`]/api/" + "api/");
  const routeRe = /(?:@(?:app|router)|\b(?:app|router))\.(get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*") || trimmed.startsWith("/*")) {
      continue;
    }

    if (doublePrefixRe.test(line)) {
      findings.push(
        createFinding(
          "ROUTE_DOUBLE_PREFIX",
          [relPath, i + 1],
          `API route in '${relPath}:${i + 1}' does not double-prefix its base path`,
          `${relPath}:${i + 1} contains a duplicated API segment prefix.`,
          {
            file: relPath,
            line: i + 1,
            fix: "Remove the duplicate '/api/' prefix so the router mounts cleanly once."
          }
        )
      );
    }

    const rm = routeRe.exec(line);
    if (rm?.[1] && rm?.[2]) {
      const key = `${rm[1].toUpperCase()} ${rm[2]}`;
      const firstLine = seenRoutes.get(key);
      if (firstLine !== undefined) {
        findings.push(
          createFinding(
            "ROUTE_DUPLICATE_ENDPOINT",
            [relPath, key, i + 1],
            `Route '${key}' in '${relPath}' is registered at most once`,
            `${relPath}:${i + 1} re-registers '${key}', already defined at line ${firstLine}.`,
            {
              file: relPath,
              line: i + 1,
              fix: `Remove or disambiguate duplicate handler for '${key}'.`
            }
          )
        );
      } else {
        seenRoutes.set(key, i + 1);
      }
    }
  }

  return findings;
}

function checkMcpManifestConsistency(root: string, findings: ContradictionFinding[]): void {
  const serverPath = path.join(root, "server.json");
  if (!fs.existsSync(serverPath)) return;

  const serverJson = safeReadJson<Record<string, unknown>>(serverPath);
  if (!serverJson) return;

  if ("package" in serverJson && !Array.isArray(serverJson.packages)) {
    findings.push(
      createFinding(
        "BUILD_MCP_SCHEMA_DRIFT",
        ["packages"],
        "server.json uses official 'packages' array instead of deprecated 'package' object",
        "server.json defines 'package' instead of 'packages[]' required by official MCP server.schema.json.",
        {
          severity: "MEDIUM",
          file: "server.json",
          line: 1,
          fix: "Migrate server.json to the official 'packages' array with registryType, identifier, version, and transport."
        }
      )
    );
  }

  const pkg = safeReadJson<{ mcpName?: string }>(path.join(root, "package.json"));
  const serverName = typeof serverJson.name === "string" ? serverJson.name : undefined;
  if (pkg && serverName && pkg.mcpName !== serverName) {
    findings.push(
      createFinding(
        "BUILD_MCP_NAME_MISMATCH",
        [serverName, pkg.mcpName],
        "package.json mcpName matches server.json name for MCP Registry verification",
        `package.json mcpName (${pkg.mcpName ?? "missing"}) does not match server.json name '${serverName}'.`,
        {
          severity: "MEDIUM",
          file: "package.json",
          line: 1,
          fix: `Set "mcpName": "${serverName}" in package.json.`
        }
      )
    );
  }
}

/**
 * Verifies build outputs, package manifest entrypoints (`bin`, `main`, `types`, `exports`, `files`),
 * Dockerfile build-context COPY/ADD paths, and TypeScript NodeNext relative ESM import extensions.
 */
export function auditBuildIntegrity(workspaceRoot: string): ContradictionFinding[] {
  const root = path.resolve(workspaceRoot);
  const findings: ContradictionFinding[] = [];
  checkPackageManifestTargets(root, findings);
  checkMcpManifestConsistency(root, findings);
  checkNodeNextEsmImports(root, findings);
  checkDockerfileCopyPaths(root, findings);
  return findings;
}
