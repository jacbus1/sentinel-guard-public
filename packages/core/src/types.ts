/**
 * Shared types. Every agent or harness adapter turns what it sees into an AgentEvent,
 * sends it to the gateway, and gets back a Decision.
 */

export type Trust = "operator" | "agent" | "untrusted";

export type EventKind =
  | "prompt"
  | "model_output"
  | "tool_call"
  | "tool_result"
  | "file_read"
  | "net_request";

export interface Provenance {
  /** Where this content came from, e.g. "user", "web:example.com", "email", "file:/path". */
  source: string;
  trust: Trust;
}

export interface ToolCall {
  name: string;
  args?: Record<string, unknown>;
}

export interface AgentEvent {
  id: string;
  sessionId: string;
  agentId: string;
  /** Which harness sent this, e.g. "claude-code", "mcp-proxy", "langgraph", "custom". */
  harness: string;
  kind: EventKind;
  tool?: ToolCall;
  /** Text content of the event (prompt, output, file contents, request body...). */
  content?: string;
  /** For net_request: the destination URL. */
  url?: string;
  /** For file events: the path. */
  path?: string;
  provenance?: Provenance[];
  /** ISO timestamp. Filled in by the gateway when missing. */
  ts?: string;
}

export type Action = "allow" | "redact" | "require_approval" | "deny" | "quarantine";

/** Higher number = more restrictive. The most restrictive matching outcome wins. */
export const ACTION_RANK: Record<Action, number> = {
  allow: 0,
  redact: 1,
  require_approval: 2,
  deny: 3,
  quarantine: 4,
};

export interface Decision {
  action: Action;
  reasons: string[];
  /** For "redact": the content with sensitive parts replaced. */
  rewritten?: string;
  /** For "require_approval": the id to poll or approve. */
  approvalId?: string;
  /** Ids of the policy rules that matched. */
  ruleIds: string[];
}

export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export interface Alert {
  severity: Severity;
  title: string;
  body?: string;
  /** Module or component that raised it, e.g. "core", "host-guard". */
  source: string;
  /** Alerts with the same key inside the dedupe window are merged into one. */
  dedupeKey?: string;
  ts?: string;
}

export type Capability = "observe" | "advise" | "enforce";

/** Contract every adapter implements. Adapters live in @sentinel-guard/agent-guard (phase 4). */
export interface Adapter {
  harness: string;
  capabilities: Capability[];
  start(gateway: { evaluate(event: AgentEvent): Promise<Decision> }): Promise<void>;
  stop(): Promise<void>;
}
