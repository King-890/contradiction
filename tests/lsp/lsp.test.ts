import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { validateDocumentText } from "../../src/lsp/lsp-server.js";

const tempDirs: string[] = [];
const repoRoot = path.resolve(__dirname, "..", "..");
const lspEntry = path.join(repoRoot, "dist", "lsp-server.mjs");

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function encodeLspMessage(msg: unknown): Buffer {
  const json = JSON.stringify(msg);
  const body = Buffer.from(json, "utf8");
  const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
  return Buffer.concat([header, body]);
}

describe("Contradiction Live LSP Diagnostics Server", () => {
  it("computes LSP diagnostics directly for empty catch and rule backdoors", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-lsp-"));
    tempDirs.push(dir);
    fs.writeFileSync(path.join(dir, "package.json"), "{}");

    const filePath = path.join(dir, "app.ts");
    const diags = await validateDocumentText(
      pathToFileURL(filePath).href,
      "export function f() { try {} catch (e) {} }\n",
      dir
    );
    expect(diags.some((d) => d.code === "AST_EMPTY_CATCH")).toBe(true);
  });

  it("responds to stdio JSON-RPC initialize and publishes diagnostics on didOpen", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "contradiction-lsp-proc-"));
    tempDirs.push(dir);
    fs.writeFileSync(path.join(dir, "package.json"), "{}");
    const targetUri = pathToFileURL(path.join(dir, "bad.ts")).href;

    const child = spawn("node", [lspEntry, "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
    let buffer = Buffer.alloc(0);

    const received = new Promise<{ initOk: boolean; publishedCode?: string }>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("LSP test timeout")), 8000);
      let initOk = false;

      child.stdout.on("data", (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk]);
        while (true) {
          const sep = buffer.indexOf("\r\n\r\n");
          if (sep === -1) break;
          const headerStr = buffer.slice(0, sep).toString("ascii");
          const lenMatch = /Content-Length:\s*(\d+)/i.exec(headerStr);
          if (!lenMatch) break;
          const len = Number(lenMatch[1]);
          if (buffer.length < sep + 4 + len) break;
          const bodyStr = buffer.slice(sep + 4, sep + 4 + len).toString("utf8");
          buffer = buffer.slice(sep + 4 + len);

          const msg = JSON.parse(bodyStr) as {
            id?: number;
            method?: string;
            params?: { diagnostics?: Array<{ code?: string }> };
          };
          if (msg.id === 1) {
            initOk = true;
            child.stdin.write(encodeLspMessage({ jsonrpc: "2.0", method: "initialized", params: {} }));
            child.stdin.write(
              encodeLspMessage({
                jsonrpc: "2.0",
                method: "textDocument/didOpen",
                params: {
                  textDocument: {
                    uri: targetUri,
                    languageId: "typescript",
                    version: 1,
                    text: "export function demo() { try { return 1; } catch {} }\n"
                  }
                }
              })
            );
          } else if (msg.method === "textDocument/publishDiagnostics") {
            clearTimeout(timer);
            resolve({ initOk, publishedCode: msg.params?.diagnostics?.[0]?.code });
          }
        }
      });
    });

    child.stdin.write(
      encodeLspMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { processId: process.pid, rootUri: pathToFileURL(dir).href, capabilities: {} }
      })
    );

    const outcome = await received;
    child.kill();
    expect(outcome.initOk).toBe(true);
    expect(outcome.publishedCode).toBe("AST_EMPTY_CATCH");
  });
});
