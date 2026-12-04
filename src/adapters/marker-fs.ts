import * as fs from "node:fs";
import * as path from "node:path";
import { getGlobalContradictionDir, safeReadJson, safeWriteJson } from "../core/config.js";

const BEGIN_MD = "<!-- BEGIN CONTRADICTION -->";
const END_MD = "<!-- END CONTRADICTION -->";

export function getBackupDir(): string {
  return path.join(getGlobalContradictionDir(), "backups");
}

export function backupExistingFile(filePath: string, backupDir = getBackupDir()): string | null {
  if (!fs.existsSync(filePath)) return null;
  fs.mkdirSync(backupDir, { recursive: true });
  const safeName = filePath.replace(/[:/\\]/g, "_");
  const dst = path.join(backupDir, `${Date.now()}_${safeName}`);
  fs.copyFileSync(filePath, dst);
  return dst;
}

export function upsertMarkerBlock(
  filePath: string,
  body: string,
  options: { beginMarker?: string; endMarker?: string; backupDir?: string } = {}
): void {
  const begin = options.beginMarker ?? BEGIN_MD;
  const end = options.endMarker ?? END_MD;
  const block = `${begin}\n${body.trim()}\n${end}\n`;

  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, block, "utf8");
    return;
  }

  backupExistingFile(filePath, options.backupDir);
  const existing = fs.readFileSync(filePath, "utf8");
  const startIdx = existing.indexOf(begin);
  const endIdx = existing.indexOf(end);

  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const updated =
      existing.slice(0, startIdx) + block.trimEnd() + existing.slice(endIdx + end.length);
    fs.writeFileSync(filePath, updated.endsWith("\n") ? updated : `${updated}\n`, "utf8");
  } else {
    const sep = existing.endsWith("\n") || existing.length === 0 ? "" : "\n";
    fs.writeFileSync(filePath, `${existing}${sep}\n${block}`, "utf8");
  }
}

export function removeMarkerBlock(
  filePath: string,
  options: { beginMarker?: string; endMarker?: string; backupDir?: string } = {}
): boolean {
  if (!fs.existsSync(filePath)) return false;
  const begin = options.beginMarker ?? BEGIN_MD;
  const end = options.endMarker ?? END_MD;
  const existing = fs.readFileSync(filePath, "utf8");
  const startIdx = existing.indexOf(begin);
  const endIdx = existing.indexOf(end);
  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) return false;

  backupExistingFile(filePath, options.backupDir);
  const updated = (existing.slice(0, startIdx) + existing.slice(endIdx + end.length)).trim();
  if (updated.length === 0) {
    fs.unlinkSync(filePath);
  } else {
    fs.writeFileSync(filePath, `${updated}\n`, "utf8");
  }
  return true;
}

export function mergeMcpConfigEntry(
  filePath: string,
  rootKey: "mcpServers" | "servers",
  serverName: string,
  entry: Record<string, unknown>,
  backupDir = getBackupDir()
): void {
  backupExistingFile(filePath, backupDir);
  const existing = safeReadJson<Record<string, unknown>>(filePath) ?? {};
  const map =
    typeof existing[rootKey] === "object" && existing[rootKey] !== null
      ? { ...(existing[rootKey] as Record<string, unknown>) }
      : {};
  map[serverName] = entry;
  safeWriteJson(filePath, { ...existing, [rootKey]: map });
}

export function removeMcpConfigEntry(
  filePath: string,
  rootKey: "mcpServers" | "servers",
  serverName: string,
  backupDir = getBackupDir()
): boolean {
  if (!fs.existsSync(filePath)) return false;
  const existing = safeReadJson<Record<string, unknown>>(filePath);
  if (!existing || typeof existing[rootKey] !== "object" || existing[rootKey] === null) {
    return false;
  }
  const map = { ...(existing[rootKey] as Record<string, unknown>) };
  if (!(serverName in map)) return false;

  backupExistingFile(filePath, backupDir);
  delete map[serverName];
  safeWriteJson(filePath, { ...existing, [rootKey]: map });
  return true;
}

export const CONTRADICTION_RULE_SNIPPET = `## Contradiction — Adversarial Verification Rules
- Challenge assumptions and verify referenced file paths, scripts, and symbols before implementation.
- Verify external packages and APIs via \`contradict_deep_research\` or installed type definitions before using them.
- Never mask upstream bugs with \`as any\`, empty \`catch\`, or skipped/self-mocked tests.
- Run \`contradict_verify_completion\` (or the project's test/typecheck/lint suite) after the final edit before claiming done.`;
