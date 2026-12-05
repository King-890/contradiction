import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";

const tempDirs: string[] = [];
const repoRoot = path.resolve(__dirname, "..", "..");
const agyDispatch = path.join(repoRoot, "dist", "hooks-dispatch.mjs");
const claudeDispatch = path.join(repoRoot, "dist", "claude-dispatch.mjs");
const cursorDispatch = path.join(repoRoot, "dist", "cursor-dispatch.mjs");

function makeTempDir(prefix = "contradiction-hook-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function runHook(scriptPath: string, event: string, payload: unknown, dataDir: string): Record<string, unknown> {
  const stdout = execFileSync("node", [scriptPath, event], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, PLUGIN_DATA: dataDir, CONTRADICTION_HOME: dataDir }
  });
  return JSON.parse(stdout) as Record<string, unknown>;
}

describe("Antigravity & Claude Lifecycle Hooks", () => {
  it("runs fast-path PreToolUse secret & slopsquatting gates and PostToolUse/Stop completion gate with loop guard", () => {
    const ws = makeTempDir();
    const dataDir = makeTempDir("contradiction-data-");
    fs.writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "hook-ws", scripts: { test: "vitest run" } })
    );

    const startTime = Date.now();
    const sessionRes = runHook(
      agyDispatch,
      "SessionStart",
      { conversationId: "conv-1", workspacePaths: [ws], lastUserInput: "Build feature X" },
      dataDir
    );
    expect(Date.now() - startTime).toBeLessThan(2000);
    expect(JSON.stringify(sessionRes)).toContain("Contradiction Active");

    // PreToolUse blocks typosquatted install
    const prePkg = runHook(
      agyDispatch,
      "PreToolUse",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        toolCall: { name: "run_command", args: { CommandLine: "npm install lodahs" } }
      },
      dataDir
    );
    expect(prePkg.decision).toBe("deny");

    // PreToolUse blocks hardcoded secret write
    const preSecret = runHook(
      agyDispatch,
      "PreToolUse",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        toolCall: {
          name: "write_file",
          args: {
            Path: path.join(ws, "a.ts"),
            Content: `const k = "${"-----BEGIN RSA "}${"PRIVATE KEY-----"}";`
          }
        }
      },
      dataDir
    );
    expect(preSecret.decision).toBe("deny");

    // PostToolUse marks file dirty and Stop blocks unverified exit
    const editedFile = path.join(ws, "src.ts");
    fs.writeFileSync(editedFile, "export function f() { try {} catch {} }\n");
    runHook(
      agyDispatch,
      "PostToolUse",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        toolCall: { name: "write_file", args: { Path: editedFile } }
      },
      dataDir
    );

    const postInv = runHook(
      agyDispatch,
      "PostInvocation",
      { conversationId: "conv-1", workspacePaths: [ws] },
      dataDir
    );
    expect(JSON.stringify(postInv)).toContain("DIFF_SWALLOWED_ERROR");

    const stopBlocked = runHook(
      agyDispatch,
      "Stop",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        terminationReason: "NO_TOOL_CALL",
        continuationActive: false
      },
      dataDir
    );
    expect(stopBlocked.decision).toBe("continue");

    // Loop guard: continuationActive = true must allow stopping
    const stopAllowedLoopGuard = runHook(
      agyDispatch,
      "Stop",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        terminationReason: "NO_TOOL_CALL",
        continuationActive: true
      },
      dataDir
    );
    expect(stopAllowedLoopGuard.decision).toBeUndefined();

    // Passing verification clears dirty files
    runHook(
      agyDispatch,
      "PostToolUse",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        toolCall: { name: "run_command", args: { CommandLine: "npm test" } }
      },
      dataDir
    );
    const stopVerified = runHook(
      agyDispatch,
      "Stop",
      {
        conversationId: "conv-1",
        workspacePaths: [ws],
        terminationReason: "NO_TOOL_CALL",
        continuationActive: false
      },
      dataDir
    );
    expect(stopVerified.decision).toBeUndefined();
  });

  it("blocks Claude Code PreToolUse with exit code 2 on dangerous commands", () => {
    const ws = makeTempDir();
    let exitCode = 0;
    try {
      execFileSync("node", [claudeDispatch, "PreToolUse"], {
        input: JSON.stringify({
          session_id: "c1",
          cwd: ws,
          tool_name: "Bash",
          tool_input: { command: "rm -rf /" }
        }),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      });
    } catch (err) {
      exitCode = (err as { status?: number }).status ?? 1;
    }
    expect(exitCode).toBe(2);
  });

  it("blocks Antigravity multi_replace_file_content ReplacementChunks secrets and Cursor beforeShellExecution", () => {
    const ws = makeTempDir();
    const syntheticToken = ["ghp", "1234567890abcdef1234567890abcdef"].join("_");
    const preMulti = runHook(
      agyDispatch,
      "PreToolUse",
      {
        conversationId: "conv-multi",
        workspacePaths: [ws],
        toolCall: {
          name: "multi_replace_file_content",
          args: {
            TargetFile: "src/config.ts",
            ReplacementChunks: [{ ReplacementContent: `const k = '${syntheticToken}';` }]
          }
        }
      },
      makeTempDir()
    );
    expect(preMulti.decision).toBe("deny");

    let cursorExit = 0;
    let cursorStdout = "";
    try {
      cursorStdout = execFileSync("node", [cursorDispatch, "beforeShellExecution"], {
        input: JSON.stringify({ conversation_id: "cur-1", cwd: ws, command: "rm -rf /" }),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      });
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      cursorExit = e.status ?? 1;
      cursorStdout = String(e.stdout ?? "");
    }
    expect(cursorExit).toBe(2);
    expect(JSON.parse(cursorStdout).permission).toBe("deny");
  });
});
