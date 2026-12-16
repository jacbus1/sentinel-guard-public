/**
 * Cursor hooks (Cursor 1.7+, .cursor/hooks.json). Cursor runs `sentinel agent hook cursor` and
 * sends JSON on stdin. Sentinel answers {"permission": "allow" | "deny" | "ask"} for shell commands,
 * MCP tool calls and file reads, {"continue": false} to stop a prompt, and records file edits.
 */
import type { AgentEvent, Decision } from "@sentinel-guard/core";
import { truncate } from "../sdk.js";

export interface CursorHookInput {
  hook_event_name?: string;
  conversation_id?: string;
  generation_id?: string;
  command?: string;
  cwd?: string;
  tool_name?: string;
  tool_input?: unknown;
  url?: string;
  file_path?: string;
  content?: string;
  prompt?: string;
  edits?: { old_string?: string; new_string?: string }[];
}

export const CURSOR_HOOK_EVENTS = ["beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "beforeSubmitPrompt", "afterFileEdit"] as const;

function args(v: unknown): Record<string, unknown> {
  if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>;
  if (typeof v === "string") {
    try {
      const p = JSON.parse(v) as unknown;
      if (p && typeof p === "object" && !Array.isArray(p)) return p as Record<string, unknown>;
    } catch {
      // not JSON
    }
    return { input: v };
  }
  return {};
}

export function cursorEvent(h: CursorHookInput, agentId = "cursor"): Omit<AgentEvent, "id"> | null {
  const base = { sessionId: h.conversation_id || "cursor", agentId, harness: "cursor" };
  switch (h.hook_event_name) {
    case "beforeShellExecution":
      if (!h.command) return null;
      return { ...base, kind: "tool_call", tool: { name: "Bash", args: { command: h.command, cwd: h.cwd } }, content: h.command };
    case "beforeMCPExecution":
      if (!h.tool_name) return null;
      return { ...base, kind: "tool_call", tool: { name: `mcp__${h.tool_name}`, args: args(h.tool_input) }, url: h.url };
    case "beforeReadFile":
      if (!h.file_path) return null;
      return { ...base, kind: "file_read", path: h.file_path, content: h.content ? truncate(h.content) : undefined };
    case "beforeSubmitPrompt":
      if (typeof h.prompt !== "string") return null;
      return { ...base, kind: "prompt", content: truncate(h.prompt), provenance: [{ source: "user", trust: "operator" }] };
    case "afterFileEdit":
      if (!h.file_path) return null;
      return {
        ...base,
        kind: "tool_call",
        tool: { name: "Edit", args: { file_path: h.file_path, new_string: (h.edits ?? []).map((e) => e.new_string ?? "").join("\n") } },
        path: h.file_path,
      };
    default:
      return null;
  }
}

export function cursorOutput(hookEvent: string | undefined, d: Decision): string {
  const reason = `Sentinel: ${d.reasons.join("; ") || d.action}`;
  const blocked = d.action === "deny" || d.action === "quarantine";
  switch (hookEvent) {
    case "beforeShellExecution":
    case "beforeMCPExecution": {
      const permission = blocked ? "deny" : d.action === "require_approval" || d.action === "redact" ? "ask" : "allow";
      return JSON.stringify(permission === "allow" ? { permission } : { permission, userMessage: reason, agentMessage: reason });
    }
    case "beforeReadFile":
      // Reads can only be allowed or denied; an injection that needs approval is denied here.
      return JSON.stringify({ permission: blocked || d.action === "require_approval" ? "deny" : "allow" });
    case "beforeSubmitPrompt":
      return JSON.stringify({ continue: !blocked });
    default:
      return "";
  }
}

export interface CursorHooksFile {
  version?: number;
  hooks?: Record<string, { command: string }[]>;
  [k: string]: unknown;
}

export const CURSOR_MARK = "agent hook cursor";

export function addCursorHooks(file: CursorHooksFile, command: string): CursorHooksFile {
  const out: CursorHooksFile = structuredClone(file);
  out.version ??= 1;
  out.hooks ??= {};
  for (const ev of CURSOR_HOOK_EVENTS) {
    const list = (out.hooks[ev] ??= []);
    const mine = list.find((h) => h.command.includes(CURSOR_MARK));
    if (mine) mine.command = command;
    else list.push({ command });
  }
  return out;
}

export function removeCursorHooks(file: CursorHooksFile): CursorHooksFile {
  const out: CursorHooksFile = structuredClone(file);
  for (const ev of Object.keys(out.hooks ?? {})) {
    out.hooks![ev] = out.hooks![ev]!.filter((h) => !h.command.includes(CURSOR_MARK));
    if (!out.hooks![ev]!.length) delete out.hooks![ev];
  }
  return out;
}
