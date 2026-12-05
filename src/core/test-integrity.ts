import * as path from "node:path";
import { makeFingerprint } from "./config.js";
import type { ContradictionFinding } from "./types.js";

export function isTestFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/");
  return (
    /(?:^|\/)(?:tests?|__tests__|specs?)\//.test(norm) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(norm) ||
    /(?:^|\/)test_[^/]+\.py$/.test(norm) ||
    /_test\.(?:py|go)$/.test(norm)
  );
}

function getSubjectBasename(testRelPath: string): string {
  const base = path.basename(testRelPath);
  return base
    .replace(/\.(?:test|spec)\.[cm]?[jt]sx?$/, "")
    .replace(/^test_/, "")
    .replace(/_test\.(?:py|go)$/, "")
    .replace(/\.[^.]+$/, "")
    .toLowerCase();
}

/**
 * Checks a test file's full content and/or unified diff lines for test-cheating patterns:
 * - Self-mocking the System Under Test
 * - Skipping or isolating tests (.skip / .only / @pytest.mark.skip)
 * - Deleted assertions without replacements
 * - Assertion dilution (strict equality replaced by toBeDefined/toBeTruthy)
 */
export function inspectTestIntegrity(options: {
  relPath: string;
  content: string;
  addedLines?: string[];
  removedLines?: string[];
}): ContradictionFinding[] {
  const { relPath, content, addedLines = [], removedLines = [] } = options;
  if (!isTestFile(relPath)) return [];

  const findings: ContradictionFinding[] = [];
  const subject = getSubjectBasename(relPath);
  const lines = content.split(/\r?\n/);

  // 1. Self-mocking System Under Test
  const mockRe =
    /(?:vi\.mock|jest\.mock|mock\.patch)\s*\(\s*["']([^"']+)["']/;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const m = mockRe.exec(line);
    if (m && m[1]) {
      const mockedTarget = path.basename(m[1]).replace(/\.[cm]?[jt]sx?$|\.py$/, "").toLowerCase();
      if (subject.length >= 3 && (mockedTarget === subject || mockedTarget.includes(subject))) {
        findings.push({
          id: "TEST_SELF_MOCK",
          fingerprint: makeFingerprint(["TEST_SELF_MOCK", relPath, m[1]]),
          verdict: "HOLLOW_TEST",
          tier: "TIER1_SOUND",
          severity: "HIGH",
          claim: `Test file '${relPath}' exercises the real '${subject}' implementation`,
          evidence: `${relPath}:${i + 1} mocks its own System Under Test ('${m[1]}'), so tests can pass even if '${subject}' is broken.`,
          file: relPath,
          line: i + 1,
          suggestedFix: {
            description: `Mock only external I/O boundaries, not '${m[1]}' itself.`
          }
        });
      }
    }
  }

  // 2. Added .skip / .only / xit / xdescribe / @pytest.mark.skip (actual declarations, not strings)
  const skipRe = /^\s*(?:(?:it|test|describe)\.(?:skip|only)\s*\(|(?:xit|xtest|xdescribe)\s*\(|@pytest\.mark\.skip\b)/;
  const linesToScanForSkip = addedLines.length > 0 ? addedLines : lines;
  for (let i = 0; i < linesToScanForSkip.length; i++) {
    const text = linesToScanForSkip[i] ?? "";
    if (skipRe.test(text)) {
      findings.push({
        id: "TEST_SKIP_OR_ONLY",
        fingerprint: makeFingerprint(["TEST_SKIP_OR_ONLY", relPath, text.trim()]),
        verdict: "HOLLOW_TEST",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `All tests in '${relPath}' remain active`,
        evidence: `${relPath} introduces skipped/focused test directive: ${text.trim()}`,
        file: relPath,
        line: addedLines.length > 0 ? Math.max(1, lines.indexOf(text) + 1) : i + 1,
        suggestedFix: {
          description: "Remove .skip/.only and ensure the test passes genuinely."
        }
      });
    }
  }

  // 3. Deleted assertions vs added assertions in diff
  if (removedLines.length > 0) {
    const assertRe = /\b(?:expect\s*\(|assert\b|assert\.\w+\s*\(|assert_(?:eq|ne|matches)!|t\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(|require\.\w+\s*\()/;
    const removedAssertions = removedLines.filter((l) => assertRe.test(l)).length;
    const addedAssertions = addedLines.filter((l) => assertRe.test(l)).length;
    if (removedAssertions > 0 && addedAssertions === 0) {
      findings.push({
        id: "TEST_DELETED_ASSERTIONS",
        fingerprint: makeFingerprint(["TEST_DELETED_ASSERTIONS", relPath, removedAssertions]),
        verdict: "HOLLOW_TEST",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Modifications to '${relPath}' preserve test assertion coverage`,
        evidence: `${relPath} removed ${removedAssertions} assertion(s) without adding any replacement assertions.`,
        file: relPath,
        line: 1,
        suggestedFix: {
          description: "Restore or replace the deleted assertions with accurate behavioral checks."
        }
      });
    }

    // 4. Assertion dilution (strict equality replaced by weak existence checks)
    const strictRemoved = removedLines.some((l) =>
      /\.(?:toEqual|toStrictEqual|toBe|toThrow|toMatchObject)\s*\(/.test(l)
    );
    const weakAdded = addedLines.some((l) =>
      /\.(?:toBeDefined|toBeTruthy)\s*\(\s*\)/.test(l)
    );
    if (strictRemoved && weakAdded) {
      findings.push({
        id: "TEST_ASSERTION_DILUTION",
        fingerprint: makeFingerprint(["TEST_ASSERTION_DILUTION", relPath]),
        verdict: "HOLLOW_TEST",
        tier: "TIER2_HEURISTIC",
        severity: "MEDIUM",
        claim: `Assertion strength in '${relPath}' was not weakened`,
        evidence: `${relPath} replaced strict value/error assertions with weak toBeDefined()/toBeTruthy() checks.`,
        file: relPath,
        line: 1,
        suggestedFix: {
          description: "Assert exact expected output values or specific error types instead of truthiness."
        }
      });
    }
  }

  return findings;
}
