import * as fs from "node:fs";
import * as path from "node:path";
import { makeFingerprint, safeReadJson, toPosixRel } from "./config.js";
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
      findings.push({
        id: "BUILD_MISSING_ENTRYPOINT",
        fingerprint: makeFingerprint(["BUILD_MISSING_ENTRYPOINT", label, relPath]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Package field '${label}' resolves to an existing built or source file`,
        evidence: `package.json '${label}' points to '${relPath}', which does not exist at '${abs}'.`,
        file: "package.json",
        line: 1,
        suggestedFix: {
          description: `Run your build script or fix '${label}' in package.json so '${relPath}' exists before packaging.`
        }
      });
    }
  }

  for (const fileEntry of pkg.files ?? []) {
    const clean = fileEntry.replace(/\/\*+$/, "").replace(/^\.\//, "");
    if (!clean || clean.includes("*")) continue;
    const abs = path.resolve(root, clean);
    if (!fs.existsSync(abs)) {
      findings.push({
        id: "BUILD_MISSING_PACKAGE_FILE",
        fingerprint: makeFingerprint(["BUILD_MISSING_PACKAGE_FILE", fileEntry]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "MEDIUM",
        claim: `Declared package.files entry '${fileEntry}' exists on disk`,
        evidence: `package.json 'files' includes '${fileEntry}', which is missing from '${root}'.`,
        file: "package.json",
        line: 1,
        suggestedFix: {
          description: `Create '${fileEntry}', run the build, or remove the stale entry from package.json 'files'.`
        }
      });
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
  const stack = [srcDir];
  const importRe = /(?:import|export)\s+(?:[^"']*?\s+from\s+)?["'](\.[^"']+)["']/g;
  const hasKnownExt = /\.(?:[cm]?js|json|node|css|svg|wasm)$/i;
  let scanned = 0;

  while (stack.length > 0 && scanned < 250) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (["node_modules", "dist", "build", ".git"].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && /\.(?:ts|mts|cts|tsx)$/.test(entry.name) && !entry.name.endsWith(".d.ts")) {
        scanned += 1;
        const rel = toPosixRel(root, full);
        const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i] ?? "";
          for (const m of line.matchAll(importRe)) {
            const spec = m[1];
            if (!spec || spec === "." || spec === ".." || hasKnownExt.test(spec)) continue;
            if (spec.endsWith("/")) continue;
            findings.push({
              id: "BUILD_ESM_EXTENSION_MISSING",
              fingerprint: makeFingerprint(["BUILD_ESM_EXTENSION_MISSING", rel, i + 1, spec]),
              verdict: "CONTRADICTED_BY_EVIDENCE",
              tier: "TIER1_SOUND",
              severity: "HIGH",
              claim: `Relative import '${spec}' in NodeNext module includes an explicit file extension`,
              evidence: `${rel}:${i + 1} imports '${spec}' without a '.js'/'.mjs' extension required by tsconfig moduleResolution='${modRes}'.`,
              file: rel,
              line: i + 1,
              suggestedFix: {
                description: `Update '${spec}' to '${spec}.js' (or '${spec}/index.js' for a directory barrel).`
              }
            });
          }
        }
      }
    }
  }
}

/**
 * Verifies build outputs, package manifest entrypoints (`bin`, `main`, `types`, `exports`, `files`),
 * and TypeScript NodeNext relative ESM import extensions.
 */
export function auditBuildIntegrity(workspaceRoot: string): ContradictionFinding[] {
  const root = path.resolve(workspaceRoot);
  const findings: ContradictionFinding[] = [];
  checkPackageManifestTargets(root, findings);
  checkNodeNextEsmImports(root, findings);
  return findings;
}
