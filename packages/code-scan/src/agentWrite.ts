/**
 * Checks code an agent is about to write, before it lands. Plugged into the gateway as an
 * inspector, so it works with every harness that sends tool calls: Claude Code (Write, Edit,
 * MultiEdit, NotebookEdit), MCP filesystem servers (write_file, edit_file), Anthropic's text
 * editor tool, Codex apply_patch and similar.
 */
import { ACTION_RANK, tr, type Action, type AgentEvent, type InspectorResult } from "@sentinel-guard/core";
import type { AgentWritePolicy } from "./config.js";
import { scanText } from "./scanner.js";
import type { CodeFinding } from "./types.js";

export interface WrittenCode {
  path: string;
  text: string;
}

const WRITE_TOOLS = /^(?:write|edit|multiedit|notebookedit|write_file|edit_file|create_file|create|str_replace_editor|str_replace_based_edit_tool|text_editor|apply_patch|patch|insert|replace_in_file|write_to_file|edit_notebook|update_file|save_file)$/i;

const str = (v: unknown) => (typeof v === "string" ? v : undefined);

/** Parses an apply_patch body into the lines each file gains. */
export function patchAdditions(patch: string): WrittenCode[] {
  const out: WrittenCode[] = [];
  let cur: WrittenCode | undefined;
  for (const line of patch.split(/\r?\n/)) {
    const h = /^\*\*\* (?:Add|Update) File:\s*(.+)$/.exec(line) ?? /^\+\+\+ (?:b\/)?(.+)$/.exec(line);
    if (h) {
      cur = { path: h[1]!.trim(), text: "" };
      out.push(cur);
      continue;
    }
    if (/^\*\*\* (?:Delete File|End Patch|Begin Patch)/.test(line)) {
      cur = undefined;
      continue;
    }
    if (cur && line.startsWith("+") && !line.startsWith("+++")) cur.text += `${line.slice(1)}\n`;
  }
  return out.filter((w) => w.text);
}

/** Pulls the path and new text out of a write-like tool call, or returns [] for anything else. */
export function extractWrites(event: AgentEvent): WrittenCode[] {
  if (event.kind !== "tool_call" || !event.tool || !WRITE_TOOLS.test(event.tool.name.split(/[.:/]/).pop() ?? "")) return [];
  const a = event.tool.args ?? {};
  const path = str(a.file_path) ?? str(a.path) ?? str(a.notebook_path) ?? str(a.filename) ?? str(a.target_file) ?? event.path ?? "";
  const patch = str(a.input) ?? str(a.patch) ?? (event.tool.name.toLowerCase().includes("patch") ? str(a.content) : undefined);
  if (patch && /^(?:\*\*\* Begin Patch|---|diff --git)/m.test(patch)) return patchAdditions(patch);
  const pieces: string[] = [];
  for (const k of ["content", "new_string", "file_text", "new_str", "new_source", "text", "code", "contents"]) {
    const v = str(a[k]);
    if (v) pieces.push(v);
  }
  for (const e of Array.isArray(a.edits) ? (a.edits as Record<string, unknown>[]) : []) {
    const v = str(e?.new_string) ?? str(e?.newText) ?? str(e?.new_text) ?? str(e?.replacement);
    if (v) pieces.push(v);
  }
  if (!pieces.length && event.content) pieces.push(event.content);
  return pieces.length ? [{ path, text: pieces.join("\n") }] : [];
}

/** Local env files are meant to hold secrets; exposure of those is Host Guard's job. Examples are not. */
const isEnvFile = (p: string) => {
  const name = p.split(/[\\/]/).pop()!.toLowerCase();
  return /^\.env(?:\..+)?$/.test(name) && !/\.(?:example|sample|template|dist)$/.test(name);
};

export function judge(findings: CodeFinding[], policy: AgentWritePolicy): { action: Action; worst: CodeFinding[] } {
  let action: Action = "allow";
  for (const f of findings) {
    const a = f.kind === "secret" ? policy.secrets : policy[f.severity];
    if (ACTION_RANK[a] > ACTION_RANK[action]) action = a;
  }
  return { action, worst: findings };
}

export function agentWriteInspector(policy: AgentWritePolicy): (event: AgentEvent) => InspectorResult | undefined {
  return (event) => {
    const writes = extractWrites(event);
    if (!writes.length) return undefined;
    const findings: CodeFinding[] = [];
    for (const w of writes) {
      const all = scanText(w.path || "file.txt", w.text);
      findings.push(...(isEnvFile(w.path) ? all.filter((f) => f.kind !== "secret") : all));
    }
    if (!findings.length) return undefined;
    const { action } = judge(findings, policy);
    const shown = findings.slice(0, 5).map((f) => tr("code scan: {title} ({where})", { title: f.title, where: `${f.file || tr("new code")}${f.line ? tr(", line {n}", { n: f.line }) : ""}` }));
    if (findings.length > 5) shown.push(tr("code scan: {n} more problem(s)", { n: findings.length - 5 }));
    return { action, reasons: shown, ruleIds: [...new Set(findings.map((f) => `code-scan.${f.rule}`))] };
  };
}
