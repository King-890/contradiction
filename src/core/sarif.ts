import * as path from "node:path";
import { getPackageVersion } from "./config.js";
import type { ContradictionFinding, Severity } from "./types.js";

function mapSeverityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "BLOCKER":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "INFO":
      return "note";
  }
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          shortDescription: { text: string };
          helpUri?: string;
          properties: { verdict: string; tier: string; tags: string[] };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      partialFingerprints: { primaryLocationLineHash: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string; uriBaseId: "%SRCROOT%" };
          region: { startLine: number; startColumn?: number };
        };
      }>;
    }>;
  }>;
}

export function buildSarifReport(
  findings: ContradictionFinding[],
  workspaceRoot: string,
  version = getPackageVersion(workspaceRoot)
): SarifLog {
  const ruleMap = new Map<
    string,
    {
      id: string;
      shortDescription: { text: string };
      helpUri?: string;
      properties: { verdict: string; tier: string; tags: string[] };
    }
  >();

  for (const f of findings) {
    if (!ruleMap.has(f.id)) {
      ruleMap.set(f.id, {
        id: f.id,
        shortDescription: { text: f.claim },
        helpUri: "https://github.com/King-890/contradiction#readme",
        properties: {
          verdict: f.verdict,
          tier: f.tier,
          tags: [f.id.startsWith("SEC_") || f.id.startsWith("RULE_") ? "security" : "verification", "contradiction"]
        }
      });
    }
  }

  const results = findings.map((f) => {
    const relUri = f.file
      ? path.relative(workspaceRoot, path.resolve(workspaceRoot, f.file)).split(path.sep).join("/")
      : ".";
    const fixText = f.suggestedFix ? `\nSuggested fix: ${f.suggestedFix.description}` : "";
    return {
      ruleId: f.id,
      level: mapSeverityToSarifLevel(f.severity),
      message: {
        text: `[${f.verdict}] ${f.claim} — Evidence: ${f.evidence}${fixText}`
      },
      partialFingerprints: {
        primaryLocationLineHash: f.fingerprint
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: relUri.startsWith("..") ? f.file ?? "." : relUri,
              uriBaseId: "%SRCROOT%" as const
            },
            region: {
              startLine: Math.max(1, f.line ?? 1),
              ...(f.column ? { startColumn: Math.max(1, f.column) } : {})
            }
          }
        }
      ]
    };
  });

  return {
    $schema:
      "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Contradiction",
            version,
            informationUri: "https://github.com/King-890/contradiction",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
