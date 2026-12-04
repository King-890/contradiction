import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkPackagesForCves } from "../../src/research/cve-checker.js";
import { inspectLocalNpmSignatures } from "../../src/research/doc-grounder.js";
import {
  encodeGoModulePath,
  findTyposquatCandidate,
  parseInstallCommand,
  verifyPackageInRegistry
} from "../../src/research/registry-checker.js";

let tempDataDir: string;

beforeEach(() => {
  tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-res-"));
  process.env.PLUGIN_DATA = tempDataDir;
  process.env.CONTRADICTION_HOME = tempDataDir;
});

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env.PLUGIN_DATA;
  delete process.env.CONTRADICTION_HOME;
  if (tempDataDir) fs.rmSync(tempDataDir, { recursive: true, force: true });
});

describe("Deep-Research Verification Modules", () => {
  it("parses npm, pip/uv, cargo add, and go get commands and flags typosquatting", () => {
    const parsed = parseInstallCommand(
      "npm install lodahs zod && pip install dotenv && cargo add serd && go get github.com/gin-gonic/gin@v1.9.1"
    );
    expect(parsed).toEqual([
      { ecosystem: "npm", name: "lodahs" },
      { ecosystem: "npm", name: "zod" },
      { ecosystem: "pypi", name: "dotenv" },
      { ecosystem: "cargo", name: "serd" },
      { ecosystem: "go", name: "github.com/gin-gonic/gin" }
    ]);

    expect(findTyposquatCandidate("lodahs", "npm")).toBe("lodash");
    expect(findTyposquatCandidate("dotenv", "pypi")).toBe("python-dotenv");
    expect(findTyposquatCandidate("serd", "cargo")).toBe("serde");
    expect(findTyposquatCandidate("lodash", "npm")).toBeUndefined();
    expect(encodeGoModulePath("github.com/Azure/azure-sdk")).toBe("github.com/!azure/azure-sdk");
  });

  it("verifies crates.io (with User-Agent), proxy.golang.org, and phantom 404 packages", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("Not Found", { status: 404 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ crate: { max_version: "1.0.210" } }), { status: 200 })
      )
      .mockResolvedValueOnce(new Response("v1.9.0\nv1.9.1\n", { status: 200 }));

    const phantom = await verifyPackageInRegistry("totally-fake-slop-pkg-9991", "npm", {
      allowNetwork: true
    });
    expect(phantom.status).toBe("not_found");

    const crateRes = await verifyPackageInRegistry("tokio-custom-test", "cargo", { allowNetwork: true });
    expect(crateRes.status).toBe("verified");
    expect(crateRes.latestVersion).toBe("1.0.210");
    expect(fetchSpy.mock.calls[1]?.[1]).toMatchObject({
      headers: expect.objectContaining({ "User-Agent": expect.stringContaining("contradiction") })
    });

    const goRes = await verifyPackageInRegistry("github.com/ExampleOrg/repo", "go", { allowNetwork: true });
    expect(goRes.status).toBe("verified");
    expect(goRes.latestVersion).toBe("v1.9.1");
    expect(String(fetchSpy.mock.calls[2]?.[0])).toContain("github.com/!example!org/repo/@v/list");

    const offlineRes = await verifyPackageInRegistry("some-uncached-pkg-xyz", "npm", {
      allowNetwork: false
    });
    expect(offlineRes.status).toBe("offline_unverified");
  });

  it("skips unversioned OSV queries to avoid historical false positives and maps versioned CVEs", async () => {
    const unversioned = await checkPackagesForCves(
      [{ name: "completely-unknown-no-local", ecosystem: "npm" }],
      { allowNetwork: true }
    );
    expect(unversioned.skippedUnversioned).toContain("completely-unknown-no-local");
    expect(unversioned.findings).toEqual([]);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          results: [{ vulns: [{ id: "GHSA-test-1234", summary: "Prototype pollution" }] }]
        }),
        { status: 200 }
      )
    );

    const res = await checkPackagesForCves(
      [{ name: "vuln-demo-pkg", ecosystem: "npm", version: "1.0.0" }],
      { allowNetwork: true }
    );
    expect(res.offline).toBe(false);
    expect(res.findings[0]?.id).toBe("RESEARCH_KNOWN_CVE");
    expect(res.findings[0]?.evidence).toContain("GHSA-test-1234");
  });

  it("inspects local .d.ts and @types exports for @modelcontextprotocol/sdk and js-yaml", () => {
    const repoRoot = path.resolve(__dirname, "..", "..");
    const sdkInfo = inspectLocalNpmSignatures(repoRoot, "@modelcontextprotocol/sdk");
    expect(sdkInfo).not.toBeNull();
    expect(sdkInfo?.typesEntry).toBeDefined();

    const yamlInfo = inspectLocalNpmSignatures(repoRoot, "js-yaml");
    expect(yamlInfo).not.toBeNull();
    expect(yamlInfo?.exportedSymbols.length).toBeGreaterThan(0);
  });
});
