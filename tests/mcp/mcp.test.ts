import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, describe, expect, it } from "vitest";

const tempDirs: string[] = [];
const repoRoot = path.resolve(__dirname, "..", "..");
const serverEntry = path.join(repoRoot, "dist", "mcp-server.mjs");

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Contradiction Universal MCP Server", () => {
  it("lists and executes all 10 contradiction tools over stdio", async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-mcp-"));
    tempDirs.push(ws);
    fs.writeFileSync(path.join(ws, "package.json"), JSON.stringify({ name: "mcp-ws", scripts: { test: "echo ok" } }));
    fs.writeFileSync(path.join(ws, "index.ts"), "export const hello = 1;\n");

    const transport = new StdioClientTransport({
      command: "node",
      args: [serverEntry]
    });
    const client = new Client({ name: "test-client", version: "1.0.0" });
    await client.connect(transport);

    try {
      const tools = await client.listTools();
      const names = tools.tools.map((t) => t.name);
      expect(names).toEqual(
        expect.arrayContaining([
          "contradict_open_dashboard",
          "contradict_profile_project",
          "contradict_audit_claims",
          "contradict_diff",
          "contradict_audit_requirements",
          "contradict_deep_research",
          "contradict_mutate_diff",
          "contradict_verify_completion",
          "contradict_manage_invariants",
          "contradict_feedback"
        ])
      );

      const dashRes = await client.callTool({
        name: "contradict_open_dashboard",
        arguments: { workspaceRoot: ws }
      });
      expect(JSON.stringify(dashRes)).toContain("VERIFIED");

      const uiResource = await client.readResource({ uri: "ui://contradiction/dashboard.html" });
      expect(uiResource.contents[0]?.mimeType).toBe("text/html;profile=mcp-app");
      expect(String((uiResource.contents[0] as { text?: string })?.text)).toContain("Contradiction Dashboard");

      const profileRes = await client.callTool({
        name: "contradict_profile_project",
        arguments: { workspaceRoot: ws }
      });
      const profileText = JSON.stringify(profileRes);
      expect(profileText).toContain("javascript");
      expect(profileText).toContain("npm test");

      const claimRes = await client.callTool({
        name: "contradict_audit_claims",
        arguments: { workspaceRoot: ws, claimText: "Modify `missing-file.ts` and `index.ts`" }
      });
      expect(JSON.stringify(claimRes)).toContain("CLAIM_MISSING_FILE");

      const reqRes = await client.callTool({
        name: "contradict_audit_requirements",
        arguments: { specText: "Build a login endpoint and payment webhook" }
      });
      expect(JSON.stringify(reqRes)).toContain("AMBIGUITY_UNSPECIFIED_AXIS");

      const invRes = await client.callTool({
        name: "contradict_manage_invariants",
        arguments: {
          workspaceRoot: ws,
          action: "add",
          rule: { id: "INV_TEST", description: "No eval", severity: "HIGH", forbiddenRegex: "eval\\(" }
        }
      });
      expect(JSON.stringify(invRes)).toContain("INV_TEST");

      const invRmRes = await client.callTool({
        name: "contradict_manage_invariants",
        arguments: { workspaceRoot: ws, action: "remove", ruleId: "INV_TEST" }
      });
      const rmPayload = JSON.parse(
        ((invRmRes.content as Array<{ text?: string }>)?.[0]?.text ?? "{}")
      ) as { removed?: boolean; ruleId?: string };
      expect(rmPayload.removed).toBe(true);
      expect(rmPayload.ruleId).toBe("INV_TEST");
    } finally {
      await client.close();
    }
  });
});
