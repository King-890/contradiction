import { makeFingerprint } from "./config.js";
import { isTestFile } from "./test-integrity.js";
import type { ContradictionFinding, Severity } from "./types.js";

function stripCommentsAndRegexes(line: string, relPath = ""): string {
  const isPy = relPath.endsWith(".py");
  // Preserve strings intact while stripping comments/regexes left-to-right (so "https://..." isn't chopped at //)
  const tokenRe = isPy
    ? /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#.*$)/g
    : /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\/(?:\\.|[^/\\\r\n])+\/[gimsuy]*|\/\/.*$)/g;
  return line.replace(tokenRe, (m) => {
    if (m.startsWith("//") || (isPy && m.startsWith("#"))) return "";
    if (m.startsWith("/")) return "//";
    return m;
  });
}

function isParameterizedSql(line: string): boolean {
  return /\$\d+|\?\s*,|\?\s*\)|:\w+\b/.test(line);
}

interface CweLineRule {
  id: string;
  severity: Severity;
  re: RegExp;
  claim: (rel: string) => string;
  evidence: (rel: string, line: number) => string;
  fix: string;
  guard?: (codeOnly: string) => boolean;
}

function buildLineCweRules(): CweLineRule[] {
  const sqlClause =
    "(?:SELECT\\b[^`\"']*\\bFROM\\b|INSERT\\s+INTO\\b|UPDATE\\s+[\\w.`\"\\[\\]]+\\s+SET\\b|DELETE\\s+FROM\\b)";
  const sqlRe = new RegExp(
    "(?:`[^`]*" +
      sqlClause +
      "[^`]*\\$\\{[^`]+`|f[\"'][^\"']*" +
      sqlClause +
      "[^\"']*\\{[^\"']+[\"']|[\"'][^\"']*" +
      sqlClause +
      "[^\"']*[\"']\\s*\\+\\s*[A-Za-z_$])",
    "i"
  );
  const cmdRe = new RegExp(
    "(?:\\b(?:exec|execSync)\\s*\\(\\s*`[^`]*\\$\\{[^`]+`|\\bsubprocess\\.(?:run|Popen|call|check_output)\\s*\\([^)]*shell\\s*=\\s*True|\\bos\\.system\\s*\\(\\s*f[\"'])"
  );
  return [
    {
      id: "SEC_SQL_INTERPOLATION",
      severity: "BLOCKER",
      re: sqlRe,
      guard: (code) => !isParameterizedSql(code),
      claim: (rel) => `SQL query in '${rel}' uses parameterized bindings instead of string interpolation`,
      evidence: (rel, line) => `${rel}:${line} interpolates dynamic expressions directly into an SQL query (CWE-89).`,
      fix: "Use parameterized placeholders ($1, ?, :param) or an ORM query builder."
    },
    {
      id: "SEC_XSS_SINK",
      severity: "HIGH",
      re: /\b(?:dangerouslySetInnerHTML|document\.write\s*\()|\.innerHTML\s*=/,
      guard: (code) => !/["'][^"']*(?:dangerouslySetInnerHTML|\.innerHTML|document\.write)/.test(code),
      claim: (rel) => `DOM rendering in '${rel}' avoids unescaped HTML injection sinks`,
      evidence: (rel, line) => `${rel}:${line} uses an unsafe HTML injection sink (CWE-79).`,
      fix: "Render via textContent / framework escaping, or sanitize with DOMPurify first."
    },
    {
      id: "SEC_PERMISSIVE_RLS",
      severity: "BLOCKER",
      re: /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i,
      claim: (rel) => `Row-Level Security policy in '${rel}' enforces tenant/user authorization`,
      evidence: (rel, line) => `${rel}:${line} uses unconditional '(true)' RLS policy, exposing table data (CWE-284).`,
      fix: "Restrict policy predicate to authenticated ownership (e.g. auth.uid() = user_id)."
    },
    {
      id: "SEC_TLS_DISABLED",
      severity: "BLOCKER",
      re: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b/,
      claim: (rel) => `Network client in '${rel}' validates TLS certificates`,
      evidence: (rel, line) => `${rel}:${line} disables TLS certificate verification (CWE-295).`,
      fix: "Remove TLS verification bypass and configure a valid CA bundle if using private certs."
    },
    {
      id: "SEC_WEAK_RANDOM_TOKEN",
      severity: "HIGH",
      re: /(?:token|secret|otp|session|password|apiKey|authKey)\w*\s*=.*Math\.random\s*\(/i,
      claim: (rel) => `Security tokens/secrets in '${rel}' use cryptographically secure randomness`,
      evidence: (rel, line) => `${rel}:${line} derives a secret/token/OTP using predictable Math.random() (CWE-330).`,
      fix: "Use crypto.randomBytes() or crypto.randomUUID() from node:crypto / Web Crypto."
    },
    {
      id: "SEC_COMMAND_INJECTION",
      severity: "BLOCKER",
      re: cmdRe,
      claim: (rel) => `Process execution in '${rel}' avoids shell interpolation and shell=True`,
      evidence: (rel, line) => `${rel}:${line} executes shell commands with interpolated arguments or shell=True (CWE-78).`,
      fix: "Use execFile/execFileSync or subprocess.run(argv, shell=False) with an explicit argument array."
    },
    {
      id: "PORTABILITY_HARDCODED_PATH",
      severity: "MEDIUM",
      re: /["'](?:[A-Za-z]:(?:\\\\|\/)(?:Users|home)(?:\\\\|\/)[A-Za-z0-9._-]+(?:(?:\\\\|\/)[^"']*)?|\/(?:Users|home)\/[A-Za-z0-9._-]+\/[^"']+)["']/,
      claim: (rel) => `Paths in '${rel}' are resolved dynamically instead of hardcoded machine paths`,
      evidence: (rel, line) => `${rel}:${line} hardcodes a developer home-directory path.`,
      fix: "Use os.homedir(), process.cwd(), or configurable environment variables instead."
    }
  ];
}

const LINE_CWE_RULES = buildLineCweRules();

/**
 * Detects OWASP/CWE security defects (CWE-89, CWE-79, CWE-284, CWE-295, CWE-330, CWE-78, CWE-942)
 * and hardcoded local home paths across code and SQL changes.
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

  const codeLines: string[] = [];
  for (const { line, text } of lines) {
    const codeOnly = stripCommentsAndRegexes(text, relPath);
    if (!codeOnly.trim()) continue;
    codeLines.push(codeOnly);

    for (const rule of LINE_CWE_RULES) {
      if (rule.re.test(codeOnly) && (!rule.guard || rule.guard(codeOnly))) {
        findings.push({
          id: rule.id,
          fingerprint: makeFingerprint([rule.id, relPath, line]),
          verdict: "CONTRADICTED_BY_EVIDENCE",
          tier: rule.severity === "MEDIUM" ? "TIER2_HEURISTIC" : "TIER1_SOUND",
          severity: rule.severity,
          claim: rule.claim(relPath),
          evidence: rule.evidence(relPath, line),
          file: relPath,
          line,
          suggestedFix: { description: rule.fix }
        });
      }
    }

    if (relPath.endsWith(".py") && /\byaml\.load\s*\([^)]*\)/.test(codeOnly) && !/Loader\s*=/.test(codeOnly)) {
      findings.push({
        id: "SEC_UNSAFE_DESERIALIZATION",
        fingerprint: makeFingerprint(["SEC_UNSAFE_DESERIALIZATION", relPath, line]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `YAML deserialization in '${relPath}' uses safe loaders`,
        evidence: `${relPath}:${line} calls yaml.load() without SafeLoader, enabling arbitrary code execution (CWE-502).`,
        file: relPath,
        line,
        suggestedFix: { description: "Use yaml.safe_load(...) or pass Loader=yaml.SafeLoader." }
      });
    }
  }

  const joinedCode = codeLines.join("\n");
  if (/origin\s*:\s*["']\*["']/.test(joinedCode) && /credentials\s*:\s*true/.test(joinedCode)) {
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
