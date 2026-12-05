import * as fs from "node:fs";
import { handleAntigravityHook, type AntigravityHookInput } from "./dispatch.js";

export interface CursorHookInput {
  conversation_id?: string;
  cwd?: string;
  command?: string;
  file?: string;
  file_path?: string;
}

export function runCursorHook(
  eventArg: string | undefined,
  input: CursorHookInput
): {
  exitCode: number;
  stdout: string;
} {
  const cwd = input.cwd || process.cwd();
  const convId = input.conversation_id || "cursor-session";

  if (eventArg === "beforeShellExecution") {
    const agyPayload: AntigravityHookInput = {
      conversationId: convId,
      cwd,
      toolCall: {
        name: "run_command",
        args: { CommandLine: input.command ?? "" }
      }
    };
    const res = handleAntigravityHook("PreToolUse", agyPayload);
    const permission =
      res.decision === "deny" ? "deny" : res.decision === "ask" ? "ask" : "allow";
    return {
      exitCode: permission === "deny" ? 2 : 0,
      stdout: JSON.stringify({
        permission,
        ...(res.reason ? { user_message: res.reason, agent_message: res.reason } : {})
      })
    };
  }

  if (eventArg === "afterFileEdit") {
    const targetFile = input.file || input.file_path || "";
    const agyPayload: AntigravityHookInput = {
      conversationId: convId,
      cwd,
      toolCall: targetFile
        ? {
            name: "edit_file",
            args: { file_path: targetFile }
          }
        : undefined
    };
    const res = handleAntigravityHook("PostToolUse", agyPayload);
    return { exitCode: 0, stdout: JSON.stringify(res) };
  }

  return { exitCode: 0, stdout: "{}" };
}

if (process.argv[1] && /cursor-dispatch\.(?:mjs|ts|js)$/.test(process.argv[1])) {
  const eventArg = process.argv[2];
  let raw = "";
  try {
    raw = fs.readFileSync(0, "utf8");
  } catch {
    raw = "";
  }
  const parsed: CursorHookInput = raw.trim() ? (JSON.parse(raw) as CursorHookInput) : {};
  const res = runCursorHook(eventArg, parsed);
  if (res.stdout) process.stdout.write(res.stdout);
  process.exit(res.exitCode);
}
