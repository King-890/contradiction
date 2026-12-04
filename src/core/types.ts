/**
 * Canonical types for the Contradiction adversarial verification engine.
 */

export type TypedVerdict =
  | "VERIFIED"
  | "CONTRADICTED_BY_EVIDENCE"
  | "UNVERIFIED_CLAIM"
  | "PATCH_WRONG_LAYER"
  | "HOLLOW_TEST";

export type SoundnessTier = "TIER1_SOUND" | "TIER2_HEURISTIC";
export type Severity = "BLOCKER" | "HIGH" | "MEDIUM" | "INFO";
export type ContradictionMode = "strict" | "balanced" | "advisory";

export interface SuggestedFix {
  description: string;
  patch?: string;
  command?: string;
}

export interface ContradictionFinding {
  id: string;
  fingerprint: string;
  verdict: TypedVerdict;
  tier: SoundnessTier;
  severity: Severity;
  claim: string;
  evidence: string;
  file?: string;
  line?: number;
  column?: number;
  suggestedFix?: SuggestedFix;
}

export interface WorkspaceSubpackage {
  name: string;
  relPath: string;
  stacks: string[];
  verifyCmd?: string;
}

export interface ProjectProfile {
  workspaceRoot: string;
  isGitRepo: boolean;
  stacks: string[];
  packageManagers: string[];
  manifests: string[];
  lockfiles: string[];
  instructionFiles: string[];
  workspaces: WorkspaceSubpackage[];
  verifyCommands: {
    test?: string;
    typecheck?: string;
    lint?: string;
    build?: string;
  };
  suggestedVerifyCmd?: string;
  profiledAt: number;
}

export interface InvariantRule {
  id: string;
  description: string;
  severity: Severity;
  paths?: string[];
  forbiddenRegex?: string;
  requiredRegex?: string;
  forbiddenImport?: string;
  maxFunctionLines?: number;
}

export interface ContradictionConfig {
  mode: ContradictionMode;
  enableNetworkResearch: boolean;
  mutationMaxMutants: number;
  maxStopRetries: number;
  ignorePaths: string[];
  verifyCommands?: {
    test?: string;
    typecheck?: string;
    lint?: string;
    build?: string;
  };
}

export interface SessionLedger {
  conversationId: string;
  workspaceRoot: string;
  specAnchor?: string;
  specCapturedAt?: number;
  lastGreenTreeSha?: string;
  lastGreenTimestamp?: number;
  dirtyFiles: Record<string, number>;
  verifiedFiles: Record<string, number>;
  stopRetryCount: number;
  lastVerificationCommand?: string;
  lastVerificationPassedAt?: number;
  lastVerificationError?: string;
}

export interface TelemetryRuleStats {
  triggered: number;
  notUseful: number;
  autoDemoted: boolean;
}

export interface TelemetryStore {
  rules: Record<string, TelemetryRuleStats>;
  suppressedFingerprints: Record<string, { reason: string; suppressedAt: number; ruleId?: string }>;
}

export interface AuditSummary {
  verdict: TypedVerdict;
  workspaceRoot: string;
  mode: ContradictionMode;
  findings: ContradictionFinding[];
  counts: Record<Severity, number>;
  suppressedCount: number;
  durationMs: number;
}
