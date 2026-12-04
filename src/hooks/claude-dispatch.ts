import * as fs from "node:fs";
import { handleAntigravityHook, type AntigravityHookInput } from "./dispatch.js";

interface ClaudeHookInput {
  session_id?: string;
  cwd?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  stop_hook_active?: boolean;
  prompt?: string;
}

export function runClaudeHook(eventArg: string | undefined, input: ClaudeHookInput): {
  exitCode: number;
  stdout: string;
  stderr: string;
} {
  const mappedToolName =
    input.tool_name === "Bash"
      ? "run_command"
      : input.tool_name === "Write"
        ? "write_file"
        : input.tool_name === "Edit" || input.tool_name === "MultiEdit"
          ? "edit_file"
          : input.tool_name;

  const agyPayload: AntigravityHookInput = {
    conversationId: input.session_id || "claude-session",
    cwd: input.cwd || process.cwd(),
    lastUserInput: input.prompt,
    continuationActive: Boolean(input.stop_hook_active),
    terminationReason: "NO_TOOL_CALL",
    toolCall: mappedToolName
      ? {
          name: mappedToolName,
          args: input.tool_input ?? {}
        }
      : undefined
  };

  const result = handleAntigravityHook(eventArg, agyPayload);

  if (eventArg === "PreToolUse" && result.decision === "deny") {
    return {
      exitCode: 2,
      stdout: "",
      stderr: String(result.reason ?? "Blocked by Contradiction hook.")
    };
  }

  if (eventArg === "Stop" && result.decision === "continue") {
    return {
      exitCode: 2,
      stdout: "",
      stderr: String(result.reason ?? "Verification required before stopping.")
    };
  }

  return {
    exitCode: 0,
    stdout: JSON.stringify(result),
    stderr: ""
  };
}

if (process.argv[1] && /claude-dispatch\.(?:mjs|ts|js)$/.test(process.argv[1])) {
  const eventArg = process.argv[2];
  let raw = "";
  try {
    raw = fs.readFileSync(0, "utf8");
  } catch {
    raw = "";
  }
  const parsed: ClaudeHookInput = raw.trim() ? (JSON.parse(raw) as ClaudeHookInput) : {};
  const res = runClaudeHook(eventArg, parsed);
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exitCode);
}
