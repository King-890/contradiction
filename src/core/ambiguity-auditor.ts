import { makeFingerprint } from "./config.js";
import type { ContradictionFinding, TypedVerdict } from "./types.js";

export interface AmbiguityAuditResult {
  verdict: TypedVerdict;
  clarityScore: number;
  triggeredAxes: string[];
  missingAxes: string[];
  suggestedQuestions: string[];
  findings: ContradictionFinding[];
}

interface RiskAxis {
  name: string;
  triggerRe: RegExp;
  satisfiedRe: RegExp;
  question: string;
}

const RISK_AXES: RiskAxis[] = [
  {
    name: "Auth & Access Control",
    triggerRe: /\b(?:auth|login|signup|register|endpoint|api|route|admin|user|dashboard|webhook)\b/i,
    satisfiedRe: /\b(?:jwt|oauth|session\w*|rbac|roles?|permissions?|401|403|public|unauthenticated|bearer|api\s*keys?|hmac|acl)\b/i,
    question: "Who is authorized to call/use this (public vs. authenticated vs. role-scoped), and how are tokens/sessions validated?"
  },
  {
    name: "Persistence & Schema",
    triggerRe: /\b(?:save|store|persist|database|db|table|model|session|migration|schema)\b/i,
    satisfiedRe: /\b(?:postgres\w*|sqlite|mysql|mongo\w*|redis|prisma|drizzle|migrations?|schemas?|ttl|expir\w*|index\w*|rollback\w*|foreign\s*keys?|files?|in[- ]?memory)\b/i,
    question: "Where is state persisted (DB/file/memory), what is the schema/TTL, and are migrations backward-compatible?"
  },
  {
    name: "Error & Failure Modes",
    triggerRe: /\b(?:api|endpoint|upload|parse|import|webhook|payment|fetch|request|sync)\b/i,
    satisfiedRe: /\b(?:errors?|fail\w*|invalid|timeouts?|retr(?:y|ies)|400|404|429|500|fallback\w*|reject\w*|validat\w*|zod|schemas?)\b/i,
    question: "How should invalid inputs, timeouts, and downstream failures behave (HTTP status codes, validation, retries)?"
  },
  {
    name: "Concurrency & Idempotency",
    triggerRe: /\b(?:payment|billing|checkout|webhook|queue|worker|cron|sync|batch|transfer)\b/i,
    satisfiedRe: /\b(?:idempoten\w*|locks?|transactions?|atomic\w*|dedup\w*|race\w*|mutex\w*|unique\s*keys?)\b/i,
    question: "How are duplicate deliveries, concurrent updates, and partial failures prevented (idempotency keys, transactions)?"
  },
  {
    name: "Performance & Scale",
    triggerRe: /\b(?:search|query|list|feed|stream|analytics|export|bulk|pagination|cache|concurrent|throughput|latency)\b/i,
    satisfiedRe: /\b(?:limit|page|cursor|offset|pagination|cache|ttl|index|timeout|rate\s*limit|batch\s*size|debounce|throttle|max|cap|o\(n\)|complexity)\b/i,
    question: "What are the pagination/batch bounds, caching/timeout limits, and expected scale?"
  },
  {
    name: "Deployment & Environment",
    triggerRe: /\b(?:deploy|release|publish|docker|container|env|secret|config|webhook|ci|worker|cron)\b/i,
    satisfiedRe: /\b(?:env\.example|environment\s*variables?|process\.env|secrets?|docker|port|healthcheck|ci|oidc|region|node\s*>=\s*\d+)\b/i,
    question: "Which environment variables, secrets, runtime versions, and deployment targets are required?"
  },
  {
    name: "Backward Compatibility",
    triggerRe: /\b(?:refactor|migrate|replace|rename|deprecate|upgrade|breaking|remove)\b/i,
    satisfiedRe: /\b(?:compat\w*|deprecat\w*|alias\w*|fallback\w*|version\w*|adapter\w*|shims?|breaking)\b/i,
    question: "Must existing callers, configs, or stored data remain backward-compatible during this change?"
  }
];

const ACCEPTANCE_RE = /\b(?:tests?|testing|expect\w*|verif\w*|must|should|criteria|when|returns?\s+\d+|status\s+\d+|<=|>=|assert\w*)\b/i;

/**
 * Cognitive forcing function countering user/AI requirements ambiguity and automation bias
 * (arXiv:2505.07270, arXiv:2601.08045) prior to code generation.
 */
export function auditRequirementsAmbiguity(specText: string): AmbiguityAuditResult {
  const trimmed = specText.trim();
  const findings: ContradictionFinding[] = [];
  const triggeredAxes: string[] = [];
  const missingAxes: string[] = [];
  const suggestedQuestions: string[] = [];

  for (const axis of RISK_AXES) {
    if (!axis.triggerRe.test(trimmed)) continue;
    triggeredAxes.push(axis.name);
    if (!axis.satisfiedRe.test(trimmed)) {
      missingAxes.push(axis.name);
      suggestedQuestions.push(axis.question);
      findings.push({
        id: "AMBIGUITY_UNSPECIFIED_AXIS",
        fingerprint: makeFingerprint(["AMBIGUITY_UNSPECIFIED_AXIS", axis.name]),
        verdict: "UNVERIFIED_CLAIM",
        tier: "TIER2_HEURISTIC",
        severity: "MEDIUM",
        claim: `Specification defines constraints for '${axis.name}'`,
        evidence: `Prompt/spec triggers '${axis.name}' domain but omits explicit constraints.`,
        suggestedFix: {
          description: axis.question
        }
      });
    }
  }

  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;
  if (wordCount >= 4 && !ACCEPTANCE_RE.test(trimmed)) {
    triggeredAxes.push("Acceptance Criteria");
    missingAxes.push("Acceptance Criteria");
    const q = "What concrete observable condition or test proves this task succeeded?";
    suggestedQuestions.push(q);
    findings.push({
      id: "AMBIGUITY_NO_ACCEPTANCE_CRITERIA",
      fingerprint: makeFingerprint(["AMBIGUITY_NO_ACCEPTANCE_CRITERIA", trimmed.slice(0, 64)]),
      verdict: "UNVERIFIED_CLAIM",
      tier: "TIER2_HEURISTIC",
      severity: "MEDIUM",
      claim: "Specification includes verifiable acceptance criteria",
      evidence: "Prompt/spec lacks measurable success/failure conditions.",
      suggestedFix: { description: q }
    });
  }

  const totalChecked = Math.max(1, triggeredAxes.length);
  const clarityScore = Math.max(
    0,
    Math.round(((totalChecked - missingAxes.length) / totalChecked) * 100)
  );

  return {
    verdict: missingAxes.length > 0 ? "UNVERIFIED_CLAIM" : "VERIFIED",
    clarityScore,
    triggeredAxes,
    missingAxes,
    suggestedQuestions,
    findings
  };
}
