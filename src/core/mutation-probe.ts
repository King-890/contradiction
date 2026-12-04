import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execSync } from "node:child_process";
import { makeFingerprint, toPosixRel } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

interface MutantSpec {
  line: number;
  original: string;
  mutated: string;
  label: string;
}

const JS_MUTATION_OPERATORS: Array<{ re: RegExp; replace: (m: string) => string; label: string }> = [
  { re: /===/, replace: () => "!==", label: "flip === to !==" },
  { re: /!==/, replace: () => "===", label: "flip !== to ===" },
  { re: /<=/, replace: () => ">", label: "flip <= to >" },
  { re: />=/, replace: () => "<", label: "flip >= to <" },
  { re: /&&/, replace: () => "||", label: "flip && to ||" },
  { re: /\|\|/, replace: () => "&&", label: "flip || to &&" },
  { re: /\breturn\s+true\b/, replace: () => "return false", label: "flip return true to false" },
  { re: /\breturn\s+false\b/, replace: () => "return true", label: "flip return false to true" }
];

const PY_MUTATION_OPERATORS: Array<{ re: RegExp; replace: (m: string) => string; label: string }> = [
  { re: /==/, replace: () => "!=", label: "flip == to !=" },
  { re: /!=/, replace: () => "==", label: "flip != to ==" },
  { re: /<=/, replace: () => ">", label: "flip <= to >" },
  { re: />=/, replace: () => "<", label: "flip >= to <" },
  { re: /\band\b/, replace: () => "or", label: "flip and to or" },
  { re: /\bor\b/, replace: () => "and", label: "flip or to and" },
  { re: /\breturn\s+True\b/, replace: () => "return False", label: "flip return True to False" },
  { re: /\breturn\s+False\b/, replace: () => "return True", label: "flip return False to True" }
];

const SKIP_COPY_DIRS = new Set([
  ".git",
  "dist",
  "build",
  "out",
  "coverage",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  ".pytest_cache",
  "target"
]);

export function generateLineMutants(
  content: string,
  maxMutants = 5,
  ext = ".ts"
): MutantSpec[] {
  const lines = content.split(/\r?\n/);
  const mutants: MutantSpec[] = [];
  const ops = ext === ".py" ? PY_MUTATION_OPERATORS : JS_MUTATION_OPERATORS;

  for (let i = 0; i < lines.length && mutants.length < maxMutants; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (
      trimmed.startsWith("//") ||
      trimmed.startsWith("*") ||
      trimmed.startsWith("#") ||
      trimmed.startsWith("import ") ||
      trimmed.startsWith("from ")
    ) {
      continue;
    }
    for (const op of ops) {
      if (op.re.test(line)) {
        const mutated = line.replace(op.re, op.replace);
        if (mutated !== line) {
          mutants.push({
            line: i + 1,
            original: line,
            mutated,
            label: op.label
          });
          break;
        }
      }
    }
  }
  return mutants;
}

function copyDirForMutation(src: string, dst: string): void {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (SKIP_COPY_DIRS.has(entry.name)) continue;
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.name === "node_modules") {
      try {
        fs.symlinkSync(srcPath, dstPath, process.platform === "win32" ? "junction" : "dir");
      } catch {
        // Avoid duplicating huge node_modules trees if symlink/junction is disallowed
      }
      continue;
    }
    if (entry.isDirectory()) {
      copyDirForMutation(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function resolveContainedPath(tempRoot: string, rel: string): string | null {
  if (path.isAbsolute(rel) || rel.startsWith("..") || /^[A-Za-z]:/.test(rel)) {
    return null;
  }
  const resolved = path.resolve(tempRoot, rel);
  const rootWithSep = tempRoot.endsWith(path.sep) ? tempRoot : `${tempRoot}${path.sep}`;
  if (resolved !== tempRoot && !resolved.startsWith(rootWithSep)) {
    return null;
  }
  return resolved;
}

export interface MutationProbeResult {
  totalMutants: number;
  killed: number;
  survived: number;
  findings: ContradictionFinding[];
  baselinePassed: boolean;
}

/**
 * Runs differential micro-mutation in an isolated temp workspace copy (never modifying the user's tree).
 */
export function runDifferentialMutationProbe(options: {
  workspaceRoot: string;
  targetFiles: string[];
  testCommand: string;
  maxMutants?: number;
  timeoutMs?: number;
}): MutationProbeResult {
  const { workspaceRoot, targetFiles, testCommand, maxMutants = 5, timeoutMs = 20_000 } = options;
  const prodFiles = targetFiles
    .map((f) => toPosixRel(workspaceRoot, f))
    .filter(
      (f) =>
        !path.isAbsolute(f) &&
        !f.startsWith("..") &&
        /\.(?:[cm]?[jt]sx?|py)$/.test(f) &&
        !isTestFile(f)
    );

  if (prodFiles.length === 0) {
    return { totalMutants: 0, killed: 0, survived: 0, findings: [], baselinePassed: true };
  }

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-mut-"));
  const findings: ContradictionFinding[] = [];
  let killed = 0;
  let survived = 0;
  let totalMutants = 0;

  try {
    copyDirForMutation(workspaceRoot, tempRoot);

    try {
      execSync(testCommand, { cwd: tempRoot, stdio: "ignore", timeout: timeoutMs });
    } catch {
      return {
        totalMutants: 0,
        killed: 0,
        survived: 0,
        baselinePassed: false,
        findings: [
          {
            id: "MUTATION_BASELINE_FAIL",
            fingerprint: makeFingerprint(["MUTATION_BASELINE_FAIL", testCommand]),
            verdict: "CONTRADICTED_BY_EVIDENCE",
            tier: "TIER1_SOUND",
            severity: "HIGH",
            claim: `Test command '${testCommand}' passes on unmodified code`,
            evidence: "Baseline test run failed in isolated copy before mutation probing.",
            suggestedFix: {
              description: `Fix failing tests with '${testCommand}' before mutation verification.`,
              command: testCommand
            }
          }
        ]
      };
    }

    for (const rel of prodFiles) {
      if (totalMutants >= maxMutants) break;
      const tempFile = resolveContainedPath(tempRoot, rel);
      if (!tempFile || !fs.existsSync(tempFile)) continue;
      const originalContent = fs.readFileSync(tempFile, "utf8");
      const lines = originalContent.split(/\r?\n/);
      const ext = path.extname(rel).toLowerCase();
      const mutants = generateLineMutants(originalContent, maxMutants - totalMutants, ext);

      for (const m of mutants) {
        totalMutants += 1;
        const mutatedLines = [...lines];
        mutatedLines[m.line - 1] = m.mutated;
        fs.writeFileSync(tempFile, mutatedLines.join("\n"), "utf8");

        let testsPassedWithMutant = false;
        try {
          execSync(testCommand, { cwd: tempRoot, stdio: "ignore", timeout: timeoutMs });
          testsPassedWithMutant = true;
        } catch {
          testsPassedWithMutant = false;
        }

        fs.writeFileSync(tempFile, originalContent, "utf8");

        if (testsPassedWithMutant) {
          survived += 1;
          findings.push({
            id: "HOLLOW_TEST_SURVIVING_MUTANT",
            fingerprint: makeFingerprint(["HOLLOW_TEST_SURVIVING_MUTANT", rel, m.line, m.label]),
            verdict: "HOLLOW_TEST",
            tier: "TIER1_SOUND",
            severity: "HIGH",
            claim: `Tests detect behavioral logic inversions in '${rel}:${m.line}'`,
            evidence: `Mutant (${m.label}) at ${rel}:${m.line} survived '${testCommand}' without failing any test.`,
            file: rel,
            line: m.line,
            suggestedFix: {
              description: `Add a test assertion that fails when '${m.original.trim()}' changes to '${m.mutated.trim()}'.`
            }
          });
        } else {
          killed += 1;
        }
      }
    }
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }

  return { totalMutants, killed, survived, findings, baselinePassed: true };
}
