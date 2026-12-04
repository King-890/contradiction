import * as path from "node:path";
import { getGlobalContradictionDir, safeReadJson, safeWriteJson } from "./config.js";
import type { ContradictionFinding, TelemetryStore } from "./types.js";

const DEMOTION_MIN_TRIGGERS = 4;
const DEMOTION_DISMISS_RATIO = 0.25;

export function getTelemetryPaths(workspaceRoot?: string): {
  globalPath: string;
  projectSuppressionPath?: string;
} {
  return {
    globalPath: path.join(getGlobalContradictionDir(), "telemetry.json"),
    projectSuppressionPath: workspaceRoot
      ? path.join(workspaceRoot, ".contradiction", "suppressions.json")
      : undefined
  };
}

export function loadTelemetry(workspaceRoot?: string): TelemetryStore {
  const { globalPath, projectSuppressionPath } = getTelemetryPaths(workspaceRoot);
  const globalStore = safeReadJson<TelemetryStore>(globalPath) ?? {
    rules: {},
    suppressedFingerprints: {}
  };
  const projectSuppressions = projectSuppressionPath
    ? (safeReadJson<TelemetryStore["suppressedFingerprints"]>(projectSuppressionPath) ?? {})
    : {};

  return {
    rules: globalStore.rules ?? {},
    suppressedFingerprints: {
      ...(globalStore.suppressedFingerprints ?? {}),
      ...projectSuppressions
    }
  };
}

export function recordRuleTriggers(findings: ContradictionFinding[], workspaceRoot?: string): void {
  if (findings.length === 0) return;
  const { globalPath } = getTelemetryPaths(workspaceRoot);
  const store = safeReadJson<TelemetryStore>(globalPath) ?? {
    rules: {},
    suppressedFingerprints: {}
  };

  for (const f of findings) {
    const stat = store.rules[f.id] ?? { triggered: 0, notUseful: 0, autoDemoted: false };
    stat.triggered += 1;
    store.rules[f.id] = stat;
  }
  safeWriteJson(globalPath, store);
}

export function recordFeedback(options: {
  fingerprint?: string;
  ruleId?: string;
  reason: string;
  notUseful: boolean;
  scope?: "project" | "global";
  workspaceRoot?: string;
}): TelemetryStore {
  const { globalPath, projectSuppressionPath } = getTelemetryPaths(options.workspaceRoot);
  const store = safeReadJson<TelemetryStore>(globalPath) ?? {
    rules: {},
    suppressedFingerprints: {}
  };

  if (options.fingerprint) {
    const entry = {
      reason: options.reason,
      suppressedAt: Date.now(),
      ruleId: options.ruleId
    };
    if (options.scope === "project" && projectSuppressionPath) {
      const existingProj =
        safeReadJson<TelemetryStore["suppressedFingerprints"]>(projectSuppressionPath) ?? {};
      existingProj[options.fingerprint] = entry;
      safeWriteJson(projectSuppressionPath, existingProj);
    } else {
      store.suppressedFingerprints[options.fingerprint] = entry;
    }
  }

  if (options.ruleId && options.notUseful) {
    const stat = store.rules[options.ruleId] ?? {
      triggered: 1,
      notUseful: 0,
      autoDemoted: false
    };
    stat.notUseful += 1;
    if (stat.triggered >= DEMOTION_MIN_TRIGGERS && stat.notUseful / stat.triggered > DEMOTION_DISMISS_RATIO) {
      stat.autoDemoted = true;
    }
    store.rules[options.ruleId] = stat;
  }

  safeWriteJson(globalPath, store);
  return loadTelemetry(options.workspaceRoot);
}

export function applyTelemetryFilters(
  findings: ContradictionFinding[],
  workspaceRoot?: string
): { active: ContradictionFinding[]; suppressedCount: number } {
  const store = loadTelemetry(workspaceRoot);
  const active: ContradictionFinding[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    if (store.suppressedFingerprints[f.fingerprint]) {
      suppressedCount += 1;
      continue;
    }
    const stat = store.rules[f.id];
    // Tricorder rule: only auto-demote Tier 2 heuristic rules when dismissal rate exceeds threshold
    if (stat?.autoDemoted && f.tier === "TIER2_HEURISTIC") {
      active.push({
        ...f,
        severity: "INFO"
      });
      continue;
    }
    active.push(f);
  }
  return { active, suppressedCount };
}
