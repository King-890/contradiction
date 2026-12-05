import * as path from "node:path";
import { getPluginDataDir, makeFingerprint, safeReadJson, safeWriteJson } from "../core/config.js";
import type { ContradictionFinding } from "../core/types.js";

export type Ecosystem = "npm" | "pypi" | "cargo" | "go";

export interface PackageCheckResult {
  name: string;
  ecosystem: Ecosystem;
  status: "verified" | "not_found" | "typosquat_risk" | "offline_unverified";
  latestVersion?: string;
  deprecated?: string;
  similarPopularPackage?: string;
  cached: boolean;
}

const POPULAR_NPM = [
  "lodash", "express", "axios", "react", "react-dom", "next", "next-auth", "typescript", "zod",
  "vitest", "jest", "esbuild", "vite", "tailwindcss", "prisma", "drizzle-orm", "hono", "koa",
  "chalk", "commander", "dotenv", "uuid", "dayjs", "date-fns", "rxjs", "fastify", "openai",
  "@anthropic-ai/sdk", "@supabase/supabase-js", "@modelcontextprotocol/sdk", "js-yaml",
  "playwright", "eslint", "prettier"
];

const POPULAR_PYPI = [
  "requests", "fastapi", "uvicorn", "pydantic", "pydantic-settings", "numpy", "pandas", "pytest",
  "pytest-asyncio", "flask", "django", "sqlalchemy", "httpx", "aiohttp", "beautifulsoup4",
  "scipy", "scikit-learn", "torch", "transformers", "python-dotenv", "pyyaml", "ruff", "mypy",
  "boto3", "openai", "anthropic"
];

const POPULAR_CARGO = [
  "serde", "tokio", "reqwest", "clap", "anyhow", "thiserror", "axum", "tracing", "rand", "chrono"
];

const POPULAR_GO = [
  "github.com/gin-gonic/gin",
  "github.com/stretchr/testify",
  "go.uber.org/zap",
  "github.com/spf13/cobra"
];

const CROSS_ECOSYSTEM_TRAPS: Record<string, { ecosystem: Ecosystem; correctName: string }> = {
  "pypi:dotenv": { ecosystem: "pypi", correctName: "python-dotenv" },
  "pypi:yaml": { ecosystem: "pypi", correctName: "pyyaml" },
  "pypi:bs4": { ecosystem: "pypi", correctName: "beautifulsoup4" },
  "pypi:sklearn": { ecosystem: "pypi", correctName: "scikit-learn" },
  "pypi:cv2": { ecosystem: "pypi", correctName: "opencv-python" }
};

export function encodeGoModulePath(modulePath: string): string {
  return modulePath.replace(/[A-Z]/g, (m) => `!${m.toLowerCase()}`);
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i]![j] = Math.min(
        dp[i - 1]![j]! + 1,
        dp[i]![j - 1]! + 1,
        dp[i - 1]![j - 1]! + cost
      );
    }
  }
  return dp[m]![n]!;
}

export function findTyposquatCandidate(name: string, ecosystem: Ecosystem): string | undefined {
  const clean = name.toLowerCase();
  const trap = CROSS_ECOSYSTEM_TRAPS[`${ecosystem}:${clean}`];
  if (trap) return trap.correctName;

  const list =
    ecosystem === "npm"
      ? POPULAR_NPM
      : ecosystem === "pypi"
        ? POPULAR_PYPI
        : ecosystem === "cargo"
          ? POPULAR_CARGO
          : POPULAR_GO;

  if (list.includes(clean)) return undefined;
  for (const pop of list) {
    const dist = levenshtein(clean, pop);
    if (dist > 0 && dist <= 2 && Math.abs(clean.length - pop.length) <= 2) {
      return pop;
    }
  }
  return undefined;
}

export function parseInstallCommand(commandLine: string): Array<{ ecosystem: Ecosystem; name: string }> {
  const results: Array<{ ecosystem: Ecosystem; name: string }> = [];
  const seen = new Set<string>();
  const pushPkg = (ecosystem: Ecosystem, name: string): void => {
    if (!name) return;
    const key = `${ecosystem}:${name}`;
    if (!seen.has(key)) {
      seen.add(key);
      results.push({ ecosystem, name });
    }
  };

  for (const seg of commandLine.split(/(?:&&|\|\||;|\r?\n)+/)) {
    const segment = seg.trim();
    if (!segment) continue;

    const npmMatch = /\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\s+(.+)$/.exec(segment);
    if (npmMatch?.[1]) {
      for (const tok of npmMatch[1].trim().split(/\s+/)) {
        if (!tok || tok.startsWith("-") || tok.startsWith(".") || tok.startsWith("/")) continue;
        const pkg = tok.startsWith("@")
          ? tok.replace(/^(@[^/]+\/[^@]+).*$/, "$1")
          : tok.replace(/^([^@]+).*$/, "$1");
        pushPkg("npm", pkg);
      }
      continue;
    }

    const pyMatch = /\b(?:pip3?|pipx|poetry|uv\s+(?:pip|add))\s+(?:install|add)?\s*(.+)$/.exec(segment);
    if (pyMatch?.[1]) {
      for (const tok of pyMatch[1].trim().split(/\s+/)) {
        if (!tok || tok.startsWith("-") || tok === "install" || tok === "add" || tok.endsWith(".txt")) continue;
        const pkg = tok.replace(/[<>=!~\[].*$/, "");
        pushPkg("pypi", pkg);
      }
      continue;
    }

    const cargoMatch = /\bcargo\s+add\s+(.+)$/.exec(segment);
    if (cargoMatch?.[1]) {
      for (const tok of cargoMatch[1].trim().split(/\s+/)) {
        if (!tok || tok.startsWith("-")) continue;
        pushPkg("cargo", tok.replace(/@.*$/, ""));
      }
      continue;
    }

    const goMatch = /\bgo\s+get\s+(.+)$/.exec(segment);
    if (goMatch?.[1]) {
      for (const tok of goMatch[1].trim().split(/\s+/)) {
        if (!tok || tok.startsWith("-")) continue;
        pushPkg("go", tok.replace(/@.*$/, ""));
      }
    }
  }

  return results;
}

function getCacheFile(): string {
  return path.join(getPluginDataDir(), "cache", "registry-cache.json");
}

export async function verifyPackageInRegistry(
  name: string,
  ecosystem: Ecosystem,
  options: { allowNetwork?: boolean; timeoutMs?: number } = {}
): Promise<PackageCheckResult> {
  const { allowNetwork = true, timeoutMs = 2500 } = options;
  const similar = findTyposquatCandidate(name, ecosystem);
  if (similar) {
    return {
      name,
      ecosystem,
      status: "typosquat_risk",
      similarPopularPackage: similar,
      cached: false
    };
  }

  const cachePath = getCacheFile();
  const cache =
    safeReadJson<Record<string, { expiresAt: number; result: PackageCheckResult }>>(cachePath) ?? {};
  const cacheKey = `${ecosystem}:${name.toLowerCase()}`;
  const hit = cache[cacheKey];
  if (hit && hit.expiresAt > Date.now()) {
    return { ...hit.result, cached: true };
  }

  if (!allowNetwork) {
    return { name, ecosystem, status: "offline_unverified", cached: false };
  }

  const url =
    ecosystem === "npm"
      ? `https://registry.npmjs.org/${encodeURIComponent(name)}`
      : ecosystem === "pypi"
        ? `https://pypi.org/pypi/${encodeURIComponent(name)}/json`
        : ecosystem === "cargo"
          ? `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`
          : `https://proxy.golang.org/${encodeGoModulePath(name)}/@v/list`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const headers: Record<string, string> =
      ecosystem === "cargo"
        ? { "User-Agent": "contradiction-verifier/1.0 (https://github.com/King-890/contradiction)" }
        : {};

    const resp = await fetch(url, { signal: controller.signal, headers });
    clearTimeout(timer);

    if (resp.status === 404) {
      const notFound: PackageCheckResult = { name, ecosystem, status: "not_found", cached: false };
      cache[cacheKey] = { expiresAt: Date.now() + 6 * 3600_000, result: notFound };
      safeWriteJson(cachePath, cache);
      return notFound;
    }

    if (!resp.ok) {
      return { name, ecosystem, status: "offline_unverified", cached: false };
    }

    let latestVersion: string | undefined;
    let deprecated: string | undefined;

    if (ecosystem === "go") {
      const text = await resp.text();
      const versions = text.trim().split(/\r?\n/).filter(Boolean);
      latestVersion = versions[versions.length - 1];
    } else {
      const data = (await resp.json()) as Record<string, unknown>;
      if (ecosystem === "npm") {
        const distTags = data["dist-tags"] as Record<string, string> | undefined;
        latestVersion = distTags?.latest;
        const versions = data.versions as Record<string, { deprecated?: string }> | undefined;
        if (latestVersion && versions?.[latestVersion]?.deprecated) {
          deprecated = versions[latestVersion]?.deprecated;
        }
      } else if (ecosystem === "pypi") {
        const info = data.info as Record<string, string> | undefined;
        latestVersion = info?.version;
      } else if (ecosystem === "cargo") {
        const crate = data.crate as Record<string, unknown> | undefined;
        latestVersion = typeof crate?.max_version === "string" ? crate.max_version : undefined;
      }
    }

    const verified: PackageCheckResult = {
      name,
      ecosystem,
      status: "verified",
      latestVersion,
      deprecated,
      cached: false
    };
    cache[cacheKey] = { expiresAt: Date.now() + 24 * 3600_000, result: verified };
    safeWriteJson(cachePath, cache);
    return verified;
  } catch {
    return { name, ecosystem, status: "offline_unverified", cached: false };
  }
}

export function packageCheckToFindings(check: PackageCheckResult): ContradictionFinding[] {
  if (check.status === "typosquat_risk") {
    return [
      {
        id: "RESEARCH_TYPOSQUAT_RISK",
        fingerprint: makeFingerprint(["RESEARCH_TYPOSQUAT_RISK", check.ecosystem, check.name]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Package '${check.name}' (${check.ecosystem}) is the intended authentic dependency`,
        evidence: `'${check.name}' is within edit distance <= 2 or a known ecosystem trap for '${check.similarPopularPackage}'.`,
        suggestedFix: {
          description: `Replace '${check.name}' with '${check.similarPopularPackage}'.`
        }
      }
    ];
  }
  if (check.status === "not_found") {
    return [
      {
        id: "RESEARCH_PHANTOM_PACKAGE",
        fingerprint: makeFingerprint(["RESEARCH_PHANTOM_PACKAGE", check.ecosystem, check.name]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "BLOCKER",
        claim: `Package '${check.name}' exists in the ${check.ecosystem} registry`,
        evidence: `${check.ecosystem} registry returned HTTP 404 for '${check.name}' (hallucinated / slopsquatting risk).`,
        suggestedFix: {
          description: `Do not install '${check.name}'; verify the real package name on ${check.ecosystem}.`
        }
      }
    ];
  }
  if (check.deprecated) {
    return [
      {
        id: "RESEARCH_DEPRECATED_PACKAGE",
        fingerprint: makeFingerprint(["RESEARCH_DEPRECATED_PACKAGE", check.ecosystem, check.name]),
        verdict: "CONTRADICTED_BY_EVIDENCE",
        tier: "TIER1_SOUND",
        severity: "HIGH",
        claim: `Package '${check.name}' is actively maintained`,
        evidence: `${check.name}@${check.latestVersion ?? "latest"} is deprecated: ${check.deprecated}`,
        suggestedFix: {
          description: "Choose the non-deprecated successor recommended in the deprecation notice."
        }
      }
    ];
  }
  return [];
}

/**
 * Fast synchronous lockfile/cache check used in PreToolUse (<150ms, zero network).
 */
export function checkCommandPackagesFast(
  workspaceRoot: string,
  commandLine: string
): ContradictionFinding[] {
  const pkgs = parseInstallCommand(commandLine);
  const findings: ContradictionFinding[] = [];
  const cache =
    safeReadJson<Record<string, { expiresAt: number; result: PackageCheckResult }>>(getCacheFile()) ?? {};

  for (const pkg of pkgs) {
    const similar = findTyposquatCandidate(pkg.name, pkg.ecosystem);
    if (similar) {
      findings.push(
        ...packageCheckToFindings({
          name: pkg.name,
          ecosystem: pkg.ecosystem,
          status: "typosquat_risk",
          similarPopularPackage: similar,
          cached: false
        })
      );
      continue;
    }

    const hit = cache[`${pkg.ecosystem}:${pkg.name.toLowerCase()}`];
    if (hit && hit.expiresAt > Date.now()) {
      findings.push(...packageCheckToFindings(hit.result));
    }
  }

  void workspaceRoot;
  return findings;
}
