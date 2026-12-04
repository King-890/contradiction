import * as fs from "node:fs";
import * as path from "node:path";
import yaml from "js-yaml";
import { makeFingerprint, toPosixRel } from "./config.js";
import type { ContradictionFinding } from "./types.js";

function loadDeclaredLayers(workspaceRoot: string): string[] {
  const invPath = path.join(workspaceRoot, ".contradiction", "invariants.yml");
  if (!fs.existsSync(invPath)) return [];
  try {
    const parsed = yaml.load(fs.readFileSync(invPath, "utf8")) as { layers?: string[] } | null;
    return Array.isArray(parsed?.layers) ? parsed.layers : [];
  } catch {
    return [];
  }
}

function getLayer(relPath: string, layers: string[]): string | undefined {
  const norm = relPath.replace(/\\/g, "/");
  return layers.find((l) => norm.includes(`/${l}/`) || norm.startsWith(`${l}/`));
}

function checkLayerBoundary(
  fromRel: string,
  toRel: string,
  line: number,
  layers: string[]
): ContradictionFinding | null {
  if (layers.length === 0) return null;
  const srcLayer = getLayer(fromRel, layers);
  const dstLayer = getLayer(toRel, layers);
  if (!srcLayer || !dstLayer) return null;

  if (layers.indexOf(srcLayer) >= layers.indexOf(dstLayer)) return null;
  return {
    id: "ARCH_LAYER_VIOLATION",
    fingerprint: makeFingerprint(["ARCH_LAYER_VIOLATION", fromRel, toRel]),
    verdict: "CONTRADICTED_BY_EVIDENCE",
    tier: "TIER1_SOUND",
    severity: "HIGH",
    claim: `Lower layer '${srcLayer}' does not depend on higher layer '${dstLayer}'`,
    evidence: `${fromRel}:${line} imports higher layer module '${toRel}' (layer order: ${layers.join(" -> ")}).`,
    file: fromRel,
    line,
    suggestedFix: {
      description: `Move shared abstractions down to '${srcLayer}' or invert dependency via an interface.`
    }
  };
}

function collectEdgesForSourceFile(
  ts: typeof import("typescript"),
  checker: import("typescript").TypeChecker,
  sf: import("typescript").SourceFile,
  root: string,
  fromRel: string,
  layers: string[],
  graph: Map<string, Set<string>>,
  findings: ContradictionFinding[]
): void {
  const walk = (node: import("typescript").Node): void => {
    const isImportOrExport = ts.isImportDeclaration(node) || ts.isExportDeclaration(node);
    if (isImportOrExport && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const sym = checker.getSymbolAtLocation(node.moduleSpecifier);
      const targetSf = sym?.valueDeclaration?.getSourceFile() ?? sym?.declarations?.[0]?.getSourceFile();
      if (targetSf && !targetSf.isDeclarationFile && !targetSf.fileName.includes("node_modules")) {
        const toRel = toPosixRel(root, targetSf.fileName);
        if (!toRel.startsWith("..") && toRel !== fromRel) {
          graph.get(fromRel)!.add(toRel);
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
          const boundaryViolation = checkLayerBoundary(fromRel, toRel, line, layers);
          if (boundaryViolation) findings.push(boundaryViolation);
        }
      }
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
}

/**
 * Builds an AST import graph via TypeScript Compiler API to detect circular dependencies
 * and architectural layer-boundary violations declared in `.contradiction/invariants.yml`.
 */
export async function analyzeArchitectureGraph(
  workspaceRoot: string
): Promise<ContradictionFinding[]> {
  const root = path.resolve(workspaceRoot);
  const tsconfigPath = path.join(root, "tsconfig.json");
  if (!fs.existsSync(tsconfigPath)) return [];

  let ts: typeof import("typescript");
  try {
    ts = await import("typescript");
  } catch {
    return [];
  }

  const findings: ContradictionFinding[] = [];
  const layers = loadDeclaredLayers(root);

  try {
    const readRes = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (readRes.error) return [];
    const parsed = ts.parseJsonConfigFileContent(readRes.config, ts.sys, root);
    const program = ts.createProgram(parsed.fileNames, parsed.options);
    const checker = program.getTypeChecker();

    const graph = new Map<string, Set<string>>();
    const sourceFiles = program
      .getSourceFiles()
      .filter((sf) => !sf.isDeclarationFile && !sf.fileName.includes("node_modules"));

    for (const sf of sourceFiles) {
      const fromRel = toPosixRel(root, sf.fileName);
      if (fromRel.startsWith("..")) continue;
      if (!graph.has(fromRel)) graph.set(fromRel, new Set());
      collectEdgesForSourceFile(ts, checker, sf, root, fromRel, layers, graph, findings);
    }

    const visited = new Set<string>();
    const visiting = new Set<string>();
    const reportedCycles = new Set<string>();

    const dfs = (node: string, stack: string[]): void => {
      visiting.add(node);
      stack.push(node);

      for (const next of graph.get(node) ?? []) {
        if (visiting.has(next)) {
          const idx = stack.indexOf(next);
          const cycleNodes = [...stack.slice(idx), next];
          const canonical = [...cycleNodes.slice(0, -1)].sort().join("->");
          if (!reportedCycles.has(canonical)) {
            reportedCycles.add(canonical);
            findings.push({
              id: "ARCH_CIRCULAR_DEPENDENCY",
              fingerprint: makeFingerprint(["ARCH_CIRCULAR_DEPENDENCY", canonical]),
              verdict: "CONTRADICTED_BY_EVIDENCE",
              tier: "TIER1_SOUND",
              severity: "HIGH",
              claim: "Module import graph contains no circular dependencies",
              evidence: `Circular import cycle detected: ${cycleNodes.join(" -> ")}`,
              file: cycleNodes[0],
              line: 1,
              suggestedFix: {
                description: "Break the cycle by extracting shared types/helpers into a leaf module."
              }
            });
          }
        } else if (!visited.has(next)) {
          dfs(next, stack);
        }
      }

      stack.pop();
      visiting.delete(node);
      visited.add(node);
    };

    for (const file of graph.keys()) {
      if (!visited.has(file)) dfs(file, []);
    }
  } catch {
    return [];
  }

  return findings;
}
