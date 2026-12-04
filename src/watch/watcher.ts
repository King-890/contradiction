import * as fs from "node:fs";
import * as path from "node:path";
import { contradictDiff } from "../core/diff-contradictor.js";
import { buildSarifReport } from "../core/sarif.js";
import { applyTelemetryFilters } from "../core/telemetry.js";
import type { ContradictionFinding } from "../core/types.js";

function formatMarkdownReport(findings: ContradictionFinding[], workspaceRoot: string): string {
  const ts = new Date().toISOString();
  if (findings.length === 0) {
    return `# Contradiction Live Report\n\n- Workspace: \`${workspaceRoot}\`\n- Updated: ${ts}\n- Status: **VERIFIED (0 findings)**\n`;
  }
  const rows = findings.map(
    (f) =>
      `- **[${f.severity} | ${f.verdict}]** \`${f.id}\` (${f.file ?? "workspace"}:${f.line ?? 1}): ${f.evidence}${
        f.suggestedFix ? ` — *Fix:* ${f.suggestedFix.description}` : ""
      }`
  );
  return `# Contradiction Live Report\n\n- Workspace: \`${workspaceRoot}\`\n- Updated: ${ts}\n- Findings: **${findings.length}**\n\n${rows.join("\n")}\n`;
}

export async function runWatcherPass(workspaceRoot: string, targetFile?: string): Promise<ContradictionFinding[]> {
  const raw = await contradictDiff(
    workspaceRoot,
    targetFile ? { targetFiles: [targetFile] } : {}
  );
  const { active } = applyTelemetryFilters(raw, workspaceRoot);

  const sarifPath = path.join(workspaceRoot, ".contradiction", "diagnostics.sarif");
  const reportPath = path.join(workspaceRoot, ".contradiction", "live-report.md");
  fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
  fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(active, workspaceRoot), null, 2), "utf8");
  fs.writeFileSync(reportPath, formatMarkdownReport(active, workspaceRoot), "utf8");
  return active;
}

export function startWatchDaemon(
  workspaceRoot: string,
  onFindings?: (findings: ContradictionFinding[]) => void
): fs.FSWatcher {
  const root = path.resolve(workspaceRoot);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let pendingFile: string | undefined;

  const watcher = fs.watch(root, { recursive: true }, (_event, filename) => {
    if (!filename) return;
    const norm = filename.replace(/\\/g, "/");
    if (
      norm.includes("node_modules/") ||
      norm.startsWith(".git/") ||
      norm.startsWith(".contradiction/") ||
      norm.startsWith("dist/")
    ) {
      return;
    }
    pendingFile = norm;
    if (timer) clearTimeout(timer);
    timer = setTimeout(async () => {
      try {
        const findings = await runWatcherPass(root, pendingFile);
        onFindings?.(findings);
      } catch {
        // Keep watcher alive on transient read errors
      }
    }, 250);
  });

  return watcher;
}
