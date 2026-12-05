export { auditRequirementsAmbiguity, type AmbiguityAuditResult } from "./core/ambiguity-auditor.js";
export { analyzeArchitectureGraph } from "./core/architecture-graph.js";
export { analyzeFileWithTreeSitter } from "./core/ast-engine.js";
export { auditAsyncLifecycles } from "./core/async-auditor.js";
export { auditBuildIntegrity, inspectRouteIntegrity } from "./core/build-auditor.js";
export { auditClaims } from "./core/claim-auditor.js";
export { DEFAULT_CONFIG, getPackageVersion, loadConfig, matchesGlob } from "./core/config.js";
export { auditEnvContracts } from "./core/contract-auditor.js";
export { auditSingleFileContent, contradictDiff } from "./core/diff-contradictor.js";
export { addInvariant, evaluateInvariantsOnFile, loadInvariants, removeInvariant } from "./core/invariants.js";
export { runDifferentialMutationProbe, type MutationProbeResult } from "./core/mutation-probe.js";
export { profileProject } from "./core/profiler.js";
export { scanInstructionContent, scanWorkspaceRuleSecurity } from "./core/rule-security.js";
export { buildSarifReport } from "./core/sarif.js";
export { inspectSecurityCwes } from "./core/security-cwe.js";
export { applyTelemetryFilters, loadTelemetry, recordFeedback } from "./core/telemetry.js";
export type {
  ContradictionConfig,
  ContradictionFinding,
  ContradictionMode,
  InvariantRule,
  ProjectProfile,
  Severity,
  TypedVerdict
} from "./core/types.js";
export { createContradictionMcpServer } from "./mcp/server.js";
