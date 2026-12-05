import { makeFingerprint } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding } from "./types.js";

function stripCommentsAndRegexes(line: string): string {
  return line
    .replace(/\/\/.*$/, "")
    .replace(/#.*$/, "")
    .replace(/\/(?:\\.|[^/\\\r\n])+\/[gimsuy]*/g, "//");
}

function isParameterizedSql(line: string): boolean {
  return /\$\d+|\?\s*,|\?\s*\)|:\w+\b/.test(line);
}

/**
 * Detects empirically dominant OWASP / CWE security defects in code and SQL changes
 * (Deng et al. 2026 Vibe-Coding Security study: CWE-89, CWE-79, CWE-284, CWE-295, CWE-330).
 */
export function inspectSecurityCwes(
  relPath: string,
  content: string,
  targetLines?: Array<{ line: number; text: string }>
): ContradictionFinding[] {
  if (isTestFile(relPath)) return [];
  if (!/\.(?:[cm]?[jt]sx?|py|go|rs|java|sql)$/.test(relPath)) return [];

  const findings: ContradictionFinding[] = [];
  const lines =
    targetLines ??
    content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text }));

  const sqlClause =
    "(?:SELECT\\b[^`\"']*\\bFROM\\b|INSERT\\s+INTO\\b|UPDATE\\s+[\\w.`\"\\[\\]]+\\s+SET\\b|DELETE\\s+FROM\\b)";
  const sqlRe = new RegExp(
    "(?:`[^`]*" + sqlClause + "[^`]*\\$\\{[^`]+`|f[\"'][^\"']*" + sqlClause + "[^\"']*\\{[^\"']+[\"'])",
    "i"
  );
  const xssRe = /\b(?:dangerouslySetInnerHTML|document\.write\s*\()|\.innerHTML\s*=/;
  const rlsPermissiveRe = /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i;
  const tlsDisabledRe =
    /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b/;
  const weakTokenRngRe =
    /(?:token|secret|otp|session|password|apiKey|authKey)\w*\s*=.*Math\.random\s*\(/i;

  for (const { line, text } of lines) {
    const codeOnly = stripCommentsAndRegexes(text);
    if (!codeOnly.trim()) continue;

    if (sqlRe.test(codeOnly) && !isParameterizedSql(codeOnly)) {
      findings.push({
        id: "SEC_SQL_INTERPOLATION",
        fingerprint: makeFingerprint(["SEC_SQL_INTERPOLATION", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `SQL query in '${relPath}' uses parameterized bindings instead of string interpolation`,
        evidence: `${relPath}:${line} interpolates dynamic expressions directly into an SQL query (CWE-89).`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Use parameterized placeholders ($1, ?, :param) or an ORM query builder."
        }
      });
    }

    if (xssRe.test(codeOnly) && !/["'][^"']*(?:dangerouslySetInnerHTML|\.innerHTML|document\.write)/.test(codeOnly)) {
      findings.push({
        id: "SEC_XSS_SINK",
        fingerprint: makeFingerprint(["SEC_XSS_SINK", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `DOM rendering in '${relPath}' avoids unescaped HTML injection sinks`,
        evidence: `${relPath}:${line} uses an unsafe HTML injection sink (CWE-79).`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Render via textContent / framework escaping, or sanitize with DOMPurify first."
        }
      });
    }

    if (rlsPermissiveRe.test(codeOnly)) {
      findings.push({
        id: "SEC_PERMISSIVE_RLS",
        fingerprint: makeFingerprint(["SEC_PERMISSIVE_RLS", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Row-Level Security policy in '${relPath}' enforces tenant/user authorization`,
        evidence: `${relPath}:${line} uses unconditional '(true)' RLS policy, exposing table data (CWE-284).`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Restrict policy predicate to authenticated ownership (e.g. auth.uid() = user_id)."
        }
      });
    }

    if (tlsDisabledRe.test(codeOnly)) {
      findings.push({
        id: "SEC_TLS_DISABLED",
        fingerprint: makeFingerprint(["SEC_TLS_DISABLED", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Network client in '${relPath}' validates TLS certificates`,
        evidence: `${relPath}:${line} disables TLS certificate verification (CWE-295).`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Remove TLS verification bypass and configure a valid CA bundle if using private certs."
        }
      });
    }

    if (weakTokenRngRe.test(codeOnly)) {
      findings.push({
        id: "SEC_WEAK_RANDOM_TOKEN",
        fingerprint: makeFingerprint(["SEC_WEAK_RANDOM_TOKEN", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Security tokens/secrets in '${relPath}' use cryptographically secure randomness`,
        evidence: `${relPath}:${line} derives a secret/token/OTP using predictable Math.random() (CWE-330).`,
        file: relPath,
        line,
        suggestedFix: {
          description: "Use crypto.randomBytes() or crypto.randomUUID() from node:crypto / Web Crypto."
        }
      });
    }
  }

  // Cross-line CORS wildcard + credentials check
  if (/origin\s*:\s*["']\*["']/.test(content) && /credentials\s*:\s*true/.test(content)) {
    findings.push({
      id: "SEC_CORS_WILDCARD_CREDENTIALS",
      fingerprint: makeFingerprint(["SEC_CORS_WILDCARD_CREDENTIALS", relPath]),
      verdict: "CONTRADICTED_BY_EVIDENCE",
      tier: "TIER1_SOUND",
      severity: "HIGH",
      claim: `CORS configuration in '${relPath}' does not combine wildcard origin with credentials`,
      evidence: `${relPath} configures origin '*' alongside credentials: true (CWE-942).`,
      file: relPath,
      line: 1,
      suggestedFix: {
        description: "Replace '*' with an explicit origin allowlist when credentials: true is enabled."
      }
    });
  }

  return findings;
}
