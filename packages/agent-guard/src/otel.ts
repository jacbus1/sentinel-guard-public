// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Exports every gateway decision as an OpenTelemetry span over OTLP/HTTP (JSON), using the
 * GenAI semantic conventions where they fit (gen_ai.operation.name, gen_ai.tool.name,
 * gen_ai.agent.id, gen_ai.conversation.id). Works with an OTel collector, Arize Phoenix,
 * Langfuse (/api/public/otel) and anything else that takes OTLP traces.
 *
 * No prompt, file or tool content is exported: only what happened, the decision and the reasons
 * (which the gateway has already passed through secret redaction).
 */
import { createHash, randomBytes } from "node:crypto";
import { ACTION_RANK, redactText, type AgentEvent, type Decision } from "@sentinel-guard/core";
import type { TelemetryConfig } from "./config.js";
import type { Fetch } from "./classifiers.js";

type Attr = { key: string; value: { stringValue: string } | { intValue: string } | { boolValue: boolean } | { arrayValue: { values: { stringValue: string }[] } } };

const s = (key: string, v: string | undefined): Attr[] => (v ? [{ key, value: { stringValue: v } }] : []);

function operation(e: AgentEvent): string {
  switch (e.kind) {
    case "tool_call":
    case "tool_result":
      return "execute_tool";
    case "prompt":
    case "model_output":
      return "chat";
    default:
      return e.kind;
  }
}

export interface Span {
  traceId: string;
  spanId: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Attr[];
  status: { code: number; message?: string };
}

/** One trace per agent session, so a session's steps line up in Langfuse or Phoenix. */
export function traceIdFor(sessionId: string): string {
  return createHash("sha256").update(`sentinel:${sessionId}`).digest("hex").slice(0, 32);
}

export function toSpan(e: AgentEvent, d: Decision, now = Date.now()): Span {
  const t = e.ts ? Date.parse(e.ts) : now;
  const start = BigInt(Number.isFinite(t) ? t : now) * 1_000_000n;
  const end = BigInt(now) * 1_000_000n;
  const op = operation(e);
  const blocked = ACTION_RANK[d.action] >= ACTION_RANK.require_approval;
  let host: string | undefined;
  try {
    host = e.url ? new URL(e.url).hostname : undefined;
  } catch {
    host = undefined;
  }
  return {
    traceId: traceIdFor(e.sessionId),
    spanId: randomBytes(8).toString("hex"),
    name: `${op}${e.tool ? ` ${e.tool.name}` : ""}`.slice(0, 200),
    kind: 1,
    startTimeUnixNano: String(start > end ? end : start),
    endTimeUnixNano: String(end),
    attributes: [
      ...s("gen_ai.operation.name", op),
      ...s("gen_ai.tool.name", e.tool?.name),
      ...s("gen_ai.agent.id", e.agentId),
      ...s("gen_ai.conversation.id", e.sessionId),
      ...s("sentinel.harness", e.harness),
      ...s("sentinel.event.kind", e.kind),
      ...s("sentinel.event.id", e.id),
      ...s("sentinel.decision", d.action),
      ...s("server.address", host),
      ...s("file.path", e.path ? redactText(e.path) : undefined),
      ...(d.ruleIds.length ? [{ key: "sentinel.rule_ids", value: { arrayValue: { values: d.ruleIds.map((r) => ({ stringValue: r })) } } }] : []),
      ...s("sentinel.reasons", d.reasons.length ? redactText(d.reasons.join("; ")).slice(0, 2000) : undefined),
      ...s("sentinel.approval_id", d.approvalId),
    ],
    status: blocked ? { code: 2, message: `${d.action}: ${redactText(d.reasons[0] ?? "")}`.slice(0, 300) } : { code: 1 },
  };
}

export function otlpBody(spans: Span[], serviceName: string, version: string): unknown {
  return {
    resourceSpans: [
      {
        resource: { attributes: [...s("service.name", serviceName), ...s("service.version", version)] },
        scopeSpans: [{ scope: { name: "sentinel-guard.agent-guard", version }, spans }],
      },
    ],
  };
}

export class TraceExporter {
  private queue: Span[] = [];
  private timer?: NodeJS.Timeout;
  private sending = false;
  failures = 0;
  sent = 0;

  constructor(
    private cfg: TelemetryConfig,
    private version: string,
    private f: Fetch = fetch,
    private intervalMs = 5000,
  ) {}

  start(): void {
    this.timer = setInterval(() => void this.flush(), this.intervalMs);
    this.timer.unref?.();
  }

  add(e: AgentEvent, d: Decision): void {
    if (ACTION_RANK[d.action] < ACTION_RANK[this.cfg.min_action]) return;
    this.queue.push(toSpan(e, d));
    if (this.queue.length > 10_000) this.queue.splice(0, this.queue.length - 10_000);
    if (this.queue.length >= 200) void this.flush();
  }

  async flush(): Promise<void> {
    if (this.sending || !this.queue.length) return;
    this.sending = true;
    const batch = this.queue.splice(0, 500);
    try {
      const res = await this.f(`${this.cfg.endpoint}/v1/traces`, {
        method: "POST", redirect: "error",
        headers: { "content-type": "application/json", ...this.cfg.headers },
        body: JSON.stringify(otlpBody(batch, this.cfg.service_name, this.version)),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      this.sent += batch.length;
      this.failures = 0;
    } catch {
      this.failures++;
      // Put the batch back once; a collector that stays down only costs memory up to the cap.
      if (this.failures < 5) this.queue.unshift(...batch);
    } finally {
      this.sending = false;
    }
  }

  async stop(): Promise<void> {
    clearInterval(this.timer);
    await this.flush();
  }
}
