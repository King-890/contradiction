import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { getPluginDataDir, getWorkspaceId, safeReadJson, safeWriteJson, toPosixRel } from "./config.js";
import type { SessionLedger } from "./types.js";

function sanitizeId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64) || "default";
}

export function getLedgerPath(workspaceRoot: string, conversationId: string): string {
  const wsId = getWorkspaceId(workspaceRoot);
  const convId = sanitizeId(conversationId);
  return path.join(getPluginDataDir(), "ledgers", `${wsId}_${convId}.json`);
}

export function loadLedger(workspaceRoot: string, conversationId: string): SessionLedger {
  const filePath = getLedgerPath(workspaceRoot, conversationId);
  const existing = safeReadJson<SessionLedger>(filePath);
  if (existing) return existing;
  const normalizedRoot = /^[A-Za-z]:[\\/]/.test(workspaceRoot)
    ? path.win32.resolve(workspaceRoot)
    : path.resolve(workspaceRoot);
  return {
    conversationId,
    workspaceRoot: normalizedRoot,
    dirtyFiles: {},
    verifiedFiles: {},
    stopRetryCount: 0
  };
}

export function saveLedger(ledger: SessionLedger): void {
  const filePath = getLedgerPath(ledger.workspaceRoot, ledger.conversationId);
  safeWriteJson(filePath, ledger);
}

export function captureSpecAnchor(ledger: SessionLedger, userInput?: string): void {
  if (!userInput || userInput.trim().length === 0) return;
  if (!ledger.specAnchor) {
    ledger.specAnchor = userInput.trim().slice(0, 1500);
    ledger.specCapturedAt = Date.now();
  }
}

export function markFileDirty(ledger: SessionLedger, filePath: string, now = Date.now()): void {
  const winDriveTarget = /^([A-Za-z]):[\\/]/.exec(filePath);
  const winDriveRoot = /^([A-Za-z]):[\\/]/.exec(ledger.workspaceRoot);
  if (winDriveTarget && (!winDriveRoot || winDriveTarget[1]!.toLowerCase() !== winDriveRoot[1]!.toLowerCase())) {
    return;
  }
  const rel = toPosixRel(ledger.workspaceRoot, filePath);
  if (
    path.isAbsolute(rel) ||
    rel.startsWith("/") ||
    /^[A-Za-z]:\//.test(rel) ||
    rel.startsWith("..") ||
    rel.startsWith(".contradiction/")
  ) {
    return;
  }
  ledger.dirtyFiles[rel] = now;
  ledger.stopRetryCount = 0;
}

export function markVerificationResult(
  ledger: SessionLedger,
  command: string,
  passed: boolean,
  now = Date.now()
): void {
  ledger.lastVerificationCommand = command;
  if (!passed) {
    ledger.lastVerificationError = `Failed: ${command}`;
    return;
  }
  ledger.lastVerificationPassedAt = now;
  ledger.lastVerificationError = undefined;
  for (const [file, dirtyAt] of Object.entries(ledger.dirtyFiles)) {
    if (dirtyAt <= now) {
      ledger.verifiedFiles[file] = now;
      delete ledger.dirtyFiles[file];
    }
  }
  const treeSha = captureGitWriteTree(ledger.workspaceRoot);
  if (treeSha) {
    ledger.lastGreenTreeSha = treeSha;
    ledger.lastGreenTimestamp = now;
  }
}

export function getUnverifiedFiles(ledger: SessionLedger): string[] {
  return Object.entries(ledger.dirtyFiles)
    .filter(([file, dirtyAt]) => {
      const verifiedAt = ledger.verifiedFiles[file] ?? 0;
      return dirtyAt > verifiedAt;
    })
    .map(([file]) => file);
}

/**
 * Captures a non-destructive Git snapshot commit/tree SHA using `git stash create`
 * (covering both working tree and index without modifying HEAD or refs/stash),
 * falling back to `git write-tree` when there are no uncommitted diffs or commits.
 */
export function captureGitWriteTree(workspaceRoot: string): string | undefined {
  try {
    const stashSha = execFileSync("git", ["stash", "create"], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000
    }).trim();
    if (/^[0-9a-f]{40}$/i.test(stashSha)) return stashSha;
  } catch {
    // Fall back to write-tree below
  }
  try {
    const sha = execFileSync("git", ["write-tree"], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000
    }).trim();
    return /^[0-9a-f]{40}$/i.test(sha) ? sha : undefined;
  } catch {
    return undefined;
  }
}

export function getFilesChangedSinceLastGreen(
  workspaceRoot: string,
  ledger: SessionLedger
): string[] {
  if (!ledger.lastGreenTreeSha) return [];
  try {
    const out = execFileSync("git", ["diff", "--name-only", ledger.lastGreenTreeSha], {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}
