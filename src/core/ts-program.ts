import * as fs from "node:fs";
import * as path from "node:path";

export interface TsProgramBundle {
  ts: typeof import("typescript");
  program: import("typescript").Program;
  checker: import("typescript").TypeChecker;
}

/**
 * Loads the workspace `tsconfig.json` (or sensible defaults) and builds a shared TypeScript program.
 */
export async function loadTsWorkspaceProgram(
  workspaceRoot: string,
  extraFiles: string[] = [],
  requireTsconfig = false
): Promise<TsProgramBundle | null> {
  const root = path.resolve(workspaceRoot);
  const tsconfigPath = path.join(root, "tsconfig.json");
  if (requireTsconfig && !fs.existsSync(tsconfigPath)) return null;

  let ts: typeof import("typescript");
  try {
    ts = await import("typescript");
  } catch {
    return null;
  }

  let compilerOptions: import("typescript").CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowJs: true,
    skipLibCheck: true
  };
  let programFiles = [...extraFiles];

  if (fs.existsSync(tsconfigPath)) {
    const readRes = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (readRes.error && requireTsconfig) return null;
    if (!readRes.error) {
      const parsed = ts.parseJsonConfigFileContent(readRes.config, ts.sys, root);
      compilerOptions = parsed.options;
      programFiles = Array.from(new Set([...parsed.fileNames, ...extraFiles]));
    }
  }

  if (programFiles.length === 0) return null;

  try {
    const program = ts.createProgram(programFiles, compilerOptions);
    return { ts, program, checker: program.getTypeChecker() };
  } catch {
    return null;
  }
}
