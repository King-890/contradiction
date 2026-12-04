import * as fs from "node:fs";
import * as path from "node:path";
import { makeFingerprint, toPosixRel } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

function isPromiseLikeType(
  checker: import("typescript").TypeChecker,
  type: import("typescript").Type
): boolean {
  const thenProp = type.getProperty("then");
  if (!thenProp) return false;
  const symbolName = type.symbol?.escapedName ?? "";
  if (symbolName === "Promise" || symbolName === "PromiseLike") return true;
  const signatures = checker.getSignaturesOfType(
    checker.getTypeOfSymbol(thenProp),
    /* Call */ 0
  );
  return signatures.length > 0;
}

function isHandledPromiseExpression(
  ts: typeof import("typescript"),
  expr: import("typescript").Expression
): boolean {
  if (ts.isAwaitExpression(expr) || ts.isVoidExpression(expr)) return true;
  if (ts.isCallExpression(expr) && ts.isPropertyAccessExpression(expr.expression)) {
    const method = expr.expression.name.text;
    if (method === "catch" || method === "then" || method === "finally") return true;
  }
  return false;
}

function checkFetchMissingTimeout(
  ts: typeof import("typescript"),
  node: import("typescript").CallExpression,
  sf: import("typescript").SourceFile,
  relPath: string,
  hasAbortInFile: boolean
): ContradictionFinding | null {
  if (!ts.isIdentifier(node.expression) || node.expression.text !== "fetch") return null;
  if (hasAbortInFile) return null;

  const optsArg = node.arguments[1];
  const hasSignalProp =
    optsArg &&
    ts.isObjectLiteralExpression(optsArg) &&
    optsArg.properties.some((p) => p.name && ts.isIdentifier(p.name) && p.name.text === "signal");
  if (hasSignalProp) return null;

  const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  return {
    id: "ASYNC_FETCH_NO_TIMEOUT",
    fingerprint: makeFingerprint(["ASYNC_FETCH_NO_TIMEOUT", relPath, line]),
    verdict: "UNVERIFIED_CLAIM",
    tier: "TIER2_HEURISTIC",
    severity: "INFO",
    claim: `Network call fetch() in '${relPath}' sets an abort signal or timeout`,
    evidence: `${relPath}:${line} calls fetch() without a 'signal' timeout option (risk of hanging indefinitely).`,
    file: relPath,
    line,
    suggestedFix: {
      description: "Pass { signal: AbortSignal.timeout(5000) } or an AbortController signal."
    }
  };
}

/**
 * Uses the TypeScript Compiler API TypeChecker to detect real floating/unawaited Promises
 * and unguarded fetch calls without timeouts.
 */
export async function auditAsyncLifecycles(
  workspaceRoot: string,
  targetFiles: string[]
): Promise<ContradictionFinding[]> {
  const root = path.resolve(workspaceRoot);
  const tsTargets = targetFiles
    .map((f) => path.resolve(root, f))
    .filter((abs) => /\.[cm]?[jt]sx?$/.test(abs) && fs.existsSync(abs) && !isTestFile(toPosixRel(root, abs)));

  if (tsTargets.length === 0) return [];

  let ts: typeof import("typescript");
  try {
    ts = await import("typescript");
  } catch {
    return [];
  }

  const tsconfigPath = path.join(root, "tsconfig.json");
  let compilerOptions: import("typescript").CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowJs: true,
    skipLibCheck: true
  };
  let programFiles = tsTargets;

  if (fs.existsSync(tsconfigPath)) {
    const readRes = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (!readRes.error) {
      const parsed = ts.parseJsonConfigFileContent(readRes.config, ts.sys, root);
      compilerOptions = parsed.options;
      programFiles = Array.from(new Set([...parsed.fileNames, ...tsTargets]));
    }
  }

  const findings: ContradictionFinding[] = [];
  const targetSet = new Set(tsTargets.map((t) => path.normalize(t).toLowerCase()));

  try {
    const program = ts.createProgram(programFiles, compilerOptions);
    const checker = program.getTypeChecker();

    for (const sf of program.getSourceFiles()) {
      if (sf.isDeclarationFile || sf.fileName.includes("node_modules")) continue;
      if (!targetSet.has(path.normalize(sf.fileName).toLowerCase())) continue;

      const relPath = toPosixRel(root, sf.fileName);
      const text = sf.getFullText();
      const hasAbortInFile = /\bAbortController\b|\bAbortSignal\.timeout\b/.test(text);

      const walk = (node: import("typescript").Node): void => {
        if (ts.isExpressionStatement(node)) {
          const expr = node.expression;
          if (!isHandledPromiseExpression(ts, expr) && ts.isCallExpression(expr)) {
            const type = checker.getTypeAtLocation(expr);
            if (isPromiseLikeType(checker, type)) {
              const line = sf.getLineAndCharacterOfPosition(expr.getStart(sf)).line + 1;
              findings.push({
                id: "ASYNC_FLOATING_PROMISE",
                fingerprint: makeFingerprint(["ASYNC_FLOATING_PROMISE", relPath, line]),
                verdict: "CONTRADICTED_BY_EVIDENCE",
                tier: "TIER1_SOUND",
                severity: "HIGH",
                claim: `Async Promise call in '${relPath}:${line}' is awaited or explicitly handled`,
                evidence: `${relPath}:${line} evaluates a Promise-returning call without await, .catch(), .then(), or void.`,
                file: relPath,
                line,
                suggestedFix: {
                  description: `Add 'await' (or '.catch(...)' / 'void' if intentional fire-and-forget) at ${relPath}:${line}.`
                }
              });
            }
          }
        }

        if (ts.isCallExpression(node)) {
          const fetchFinding = checkFetchMissingTimeout(ts, node, sf, relPath, hasAbortInFile);
          if (fetchFinding) findings.push(fetchFinding);
        }

        ts.forEachChild(node, walk);
      };
      walk(sf);
    }
  } catch {
    return [];
  }

  return findings;
}
