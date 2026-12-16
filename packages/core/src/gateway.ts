// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * The gateway ties the pieces together: it keeps session state, asks the policy engine for a
 * decision, writes every event and decision to the audit log, raises alerts, holds approvals
 * and honours the kill switch. It fails closed: if anything throws, the answer is "deny".
 */
import { tr } from "./i18n.js";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { AuditLog } from "./audit.js";
import type { Notifier } from "./notifier/notifier.js";
import { PolicyEngine, newSession, type SessionState } from "./policy.js";
import { redactValue } from "./redact.js";
import { ACTION_RANK, type Action, type AgentEvent, type Alert, type Decision, type EventKind, type Severity } from "./types.js";

const KINDS: EventKind[] = ["prompt", "model_output", "tool_call", "tool_result", "file_read", "net_request"];
const MAX_SESSIONS = 10_000;

export interface Approval {
  id: string;
  status: "pending" | "approved" | "denied";
  createdAt: string;
  decidedAt?: string;
  event: Pick<AgentEvent, "id" | "sessionId" | "agentId" | "harness" | "kind" | "tool" | "url" | "path">;
  reasons: string[];
}

export interface KillState {
  engaged: boolean;
  reason?: string;
  at?: string;
}

export class ValidationError extends Error {}

export function validateEvent(input: unknown): AgentEvent {
  if (!input || typeof input !== "object") throw new ValidationError("event must be a JSON object");
  const e = input as Record<string, unknown>;
  const str = (k: string, required = true) => {
    const v = e[k];
    if (v === undefined && !required) return undefined;
    if (typeof v !== "string" || v.length === 0 || v.length > 512) throw new ValidationError(`${k} must be a non-empty string (max 512 chars)`);
    return v;
  };
  const kind = str("kind") as EventKind;
  if (!KINDS.includes(kind)) throw new ValidationError(`kind must be one of ${KINDS.join(", ")}`);
  const out: AgentEvent = {
    id: (str("id", false) as string | undefined) ?? randomUUID(),
    sessionId: str("sessionId")!,
    agentId: str("agentId")!,
    harness: str("harness")!,
    kind,
  };
  if (e.tool !== undefined) {
    const t = e.tool as Record<string, unknown>;
    if (!t || typeof t.name !== "string" || !t.name) throw new ValidationError("tool.name must be a string");
    if (t.args !== undefined && (typeof t.args !== "object" || t.args === null)) throw new ValidationError("tool.args must be an object");
    out.tool = { name: t.name, args: t.args as Record<string, unknown> | undefined };
  }
  if (e.content !== undefined) {
    if (typeof e.content !== "string") throw new ValidationError("content must be a string");
    out.content = e.content;
  }
  for (const k of ["url", "path", "ts"] as const) {
    if (e[k] !== undefined) {
      if (typeof e[k] !== "string") throw new ValidationError(`${k} must be a string`);
      out[k] = e[k] as string;
    }
  }
  if (e.provenance !== undefined) {
    if (!Array.isArray(e.provenance)) throw new ValidationError("provenance must be an array");
    out.provenance = e.provenance.map((p) => {
      const x = p as Record<string, unknown>;
      if (typeof x?.source !== "string" || !["operator", "agent", "untrusted"].includes(String(x.trust))) {
        throw new ValidationError("provenance entries need source and trust (operator | agent | untrusted)");
      }
      return { source: x.source, trust: x.trust as "operator" | "agent" | "untrusted" };
    });
  }
  return out;
}

const ALERT_FOR: Partial<Record<Action, Severity>> = {
  quarantine: "critical",
  deny: "high",
  require_approval: "high",
  redact: "low",
};

/** What an inspector adds to a decision. The most restrictive action wins, as with policy rules. */
export interface InspectorResult {
  action: Action;
  reasons: string[];
  ruleIds: string[];
  /** For "redact": the event content with sensitive parts replaced. */
  rewritten?: string;
  /** Marks the session as having read untrusted content (feeds the taint rule for later events). */
  taint?: boolean;
}

/**
 * Modules can look at every event after the policy engine, e.g. Code Scan checks code an agent is
 * about to write. Inspectors must be fast and synchronous. A throwing inspector fails closed.
 * When an earlier step already redacted the content, the inspector sees the redacted content.
 */
export type Inspector = (event: AgentEvent) => InspectorResult | null | undefined;

/**
 * Slower checks that call out to another service (a prompt-injection classifier, Presidio, OPA).
 * They run after the synchronous inspectors, only through evaluateAsync (the HTTP API uses it),
 * and are skipped when the event is already denied.
 */
export type AsyncInspector = (event: AgentEvent) => Promise<InspectorResult | null | undefined>;

export interface AsyncInspectorOptions {
  /** Give up after this long. Default 3000 ms. */
  timeoutMs?: number;
  /** What a timeout or error means: "deny" (fail closed, the default) or "allow". */
  onError?: "deny" | "allow";
}

/** Called after every decision is recorded, e.g. to export traces. Errors are ignored. */
export type DecisionListener = (event: AgentEvent, decision: Decision) => void;

function applyResult(decision: Decision, r: InspectorResult): Decision {
  let d = decision;
  if (ACTION_RANK[r.action] > ACTION_RANK[d.action]) {
    d = { ...d, action: r.action, rewritten: r.action === "redact" ? r.rewritten : undefined };
  } else if (r.action === "redact" && d.action === "redact" && r.rewritten !== undefined) {
    d = { ...d, rewritten: r.rewritten };
  }
  return { ...d, reasons: [...d.reasons, ...r.reasons], ruleIds: [...d.ruleIds, ...r.ruleIds] };
}

function seen(event: AgentEvent, decision: Decision): AgentEvent {
  return decision.action === "redact" && decision.rewritten !== undefined ? { ...event, content: decision.rewritten } : event;
}

export interface GatewayOptions {
  engine: PolicyEngine;
  audit: AuditLog;
  notifier?: Notifier;
  dataDir: string;
}

export class Gateway {
  readonly engine: PolicyEngine;
  readonly audit: AuditLog;
  readonly notifier?: Notifier;
  private sessions = new Map<string, SessionState>();
  private approvals = new Map<string, Approval>();
  private killFile: string;
  private kill: KillState;
  private inspectors = new Map<string, Inspector>();
  private asyncInspectors = new Map<string, { fn: AsyncInspector; timeoutMs: number; onError: "deny" | "allow" }>();
  private listeners = new Set<DecisionListener>();

  constructor(o: GatewayOptions) {
    this.engine = o.engine;
    this.audit = o.audit;
    this.notifier = o.notifier;
    mkdirSync(o.dataDir, { recursive: true, mode: 0o700 });
    this.killFile = join(o.dataDir, "killswitch.json");
    this.kill = existsSync(this.killFile) ? (JSON.parse(readFileSync(this.killFile, "utf8")) as KillState) : { engaged: false };
  }

  get killState(): KillState {
    return { ...this.kill };
  }

  get sessionCount(): number {
    return this.sessions.size;
  }

  setKill(engaged: boolean, reason = "", by = "admin"): KillState {
    this.kill = { engaged, reason: reason || undefined, at: new Date().toISOString() };
    writeFileSync(this.killFile, JSON.stringify(this.kill, null, 2), { mode: 0o600 });
    this.audit.append("kill_switch", { ...this.kill, by });
    void this.alert({
      severity: "critical",
      title: engaged ? tr("Kill switch engaged: all agent actions are blocked") : tr("Kill switch released"),
      body: reason || undefined,
      source: "core",
    });
    return this.killState;
  }

  /** Adds an inspector under a name (a second call with the same name replaces it). Returns a remover. */
  addInspector(name: string, fn: Inspector): () => void {
    this.inspectors.set(name, fn);
    return () => {
      if (this.inspectors.get(name) === fn) this.inspectors.delete(name);
    };
  }

  /** Adds a slow inspector that calls another service. Returns a remover. */
  addAsyncInspector(name: string, fn: AsyncInspector, o: AsyncInspectorOptions = {}): () => void {
    const entry = { fn, timeoutMs: o.timeoutMs ?? 3000, onError: o.onError ?? "deny" };
    this.asyncInspectors.set(name, entry);
    return () => {
      if (this.asyncInspectors.get(name) === entry) this.asyncInspectors.delete(name);
    };
  }

  /** Listens to every recorded decision. Returns a remover. */
  onDecision(fn: DecisionListener): () => void {
    this.listeners.add(fn);
    return () => void this.listeners.delete(fn);
  }

  private runInspectors(event: AgentEvent, decision: Decision, s?: SessionState): Decision {
    for (const [name, fn] of this.inspectors) {
      let r: InspectorResult | null | undefined;
      try {
        r = fn(seen(event, decision));
      } catch (err) {
        r = { action: "deny", reasons: [`${name} inspector failed, failing closed: ${(err as Error).message}`], ruleIds: ["builtin.fail-closed"] };
      }
      if (r?.taint && s) s.tainted = true;
      if (!r || (r.action === "allow" && !r.reasons.length)) continue;
      decision = applyResult(decision, r);
    }
    return decision;
  }

  private async runAsyncInspectors(event: AgentEvent, decision: Decision): Promise<Decision> {
    for (const [name, x] of this.asyncInspectors) {
      if (ACTION_RANK[decision.action] >= ACTION_RANK.deny) break;
      let r: InspectorResult | null | undefined;
      let timer: NodeJS.Timeout | undefined;
      try {
        r = await Promise.race([
          x.fn(seen(event, decision)),
          new Promise<never>((_, rej) => {
            timer = setTimeout(() => rej(new Error(`no answer within ${x.timeoutMs} ms`)), x.timeoutMs);
          }),
        ]);
      } catch (err) {
        const msg = (err as Error).message;
        r =
          x.onError === "deny"
            ? { action: "deny", reasons: [`${name} check failed, failing closed: ${msg}`], ruleIds: ["builtin.fail-closed"] }
            : { action: "allow", reasons: [`${name} check failed and was skipped: ${msg}`], ruleIds: [`${name}.unavailable`] };
      } finally {
        clearTimeout(timer);
      }
      if (r?.taint) {
        const st = this.sessions.get(event.sessionId);
        if (st) st.tainted = true;
      }
      if (!r || (r.action === "allow" && !r.reasons.length)) continue;
      decision = applyResult(decision, r);
    }
    return decision;
  }

  private session(id: string): SessionState {
    let s = this.sessions.get(id);
    if (s) {
      this.sessions.delete(id); // keep Map order = recency
      this.sessions.set(id, s);
      return s;
    }
    s = newSession();
    this.sessions.set(id, s);
    if (this.sessions.size > MAX_SESSIONS) this.sessions.delete(this.sessions.keys().next().value!);
    return s;
  }

  /** Decides synchronously. Async inspectors are not run here: the HTTP API uses evaluateAsync. */
  evaluate(raw: AgentEvent): Decision {
    const { event, decision } = this.decide(raw);
    return this.finish(event, decision);
  }

  /** Like evaluate, plus the async inspectors (external classifiers and policy services). */
  async evaluateAsync(raw: AgentEvent): Promise<Decision> {
    let { event, decision, checked } = this.decide(raw);
    if (checked && this.asyncInspectors.size) {
      try {
        decision = await this.runAsyncInspectors(event, decision);
      } catch (err) {
        decision = { action: "deny", reasons: [`internal error, failing closed: ${(err as Error).message}`], ruleIds: ["builtin.fail-closed"] };
      }
    }
    return this.finish(event, decision);
  }

  private decide(raw: AgentEvent): { event: AgentEvent; decision: Decision; checked: boolean } {
    const event: AgentEvent = { ...raw, ts: raw.ts ?? new Date().toISOString() };
    try {
      if (this.kill.engaged) {
        return {
          event,
          checked: false,
          decision: { action: "deny", reasons: [`kill switch engaged${this.kill.reason ? `: ${this.kill.reason}` : ""}`], ruleIds: ["builtin.kill-switch"] },
        };
      }
      const s = this.session(event.sessionId);
      this.engine.observe(event, s);
      let decision = this.engine.evaluate(event, s);
      if (this.inspectors.size) decision = this.runInspectors(event, decision, s);
      return { event, decision, checked: true };
    } catch (err) {
      return {
        event,
        checked: false,
        decision: { action: "deny", reasons: [`internal error, failing closed: ${(err as Error).message}`], ruleIds: ["builtin.fail-closed"] },
      };
    }
  }

  private finish(event: AgentEvent, decision: Decision): Decision {
    try {
      if (decision.action === "require_approval") {
        const id = randomUUID();
        const { sessionId, agentId, harness, kind, tool, url, path } = event;
        this.approvals.set(id, {
          id,
          status: "pending",
          createdAt: new Date().toISOString(),
          event: redactValue({ id: event.id, sessionId, agentId, harness, kind, tool, url, path }),
          reasons: decision.reasons,
        });
        decision = { ...decision, approvalId: id };
      }
    } catch (err) {
      decision = { action: "deny", reasons: [`internal error, failing closed: ${(err as Error).message}`], ruleIds: ["builtin.fail-closed"] };
    }
    try {
      // Keep the decision trail without retaining prompts, tool arguments or rewritten text.
      this.audit.append("decision", {
        event: { id: event.id, kind: event.kind, tool: event.tool?.name },
        decision: { action: decision.action, ruleIds: decision.ruleIds, approvalId: decision.approvalId },
      });
    } catch (err) {
      // If we cannot record it, we do not allow it.
      decision = { action: "deny", reasons: [`audit log unavailable, failing closed: ${(err as Error).message}`], ruleIds: ["builtin.fail-closed"] };
    }
    const sev = ALERT_FOR[decision.action];
    if (sev && !decision.ruleIds.includes("builtin.kill-switch")) {
      void this.alert({
        severity: sev,
        title: tr("{action}: {what} by {agent} ({harness})", { action: actionLabel(decision.action), what: event.tool?.name ?? event.kind, agent: event.agentId, harness: event.harness }),
        body: decision.reasons.join("\n") + (decision.approvalId ? `\n${tr("Approval id: {id}", { id: decision.approvalId })}` : ""),
        source: "agent-gateway",
        dedupeKey: `${event.agentId}|${decision.action}|${decision.ruleIds.join(",")}`,
      });
    }
    for (const fn of this.listeners) {
      try {
        fn(event, decision);
      } catch {
        // A listener (e.g. trace export) never changes or blocks a decision.
      }
    }
    return decision;
  }

  async alert(a: Alert): Promise<void> {
    this.audit.append("alert", { severity: a.severity, source: a.source });
    if (!this.notifier) return;
    try {
      await this.notifier.notify(a);
    } catch (err) {
      this.audit.append("alert_error", { error: (err as Error).message });
    }
  }

  listApprovals(status?: Approval["status"]): Approval[] {
    return [...this.approvals.values()].filter((a) => !status || a.status === status);
  }

  getApproval(id: string): Approval | undefined {
    return this.approvals.get(id);
  }

  decideApproval(id: string, approve: boolean, by = "admin"): Approval | undefined {
    const a = this.approvals.get(id);
    if (!a || a.status !== "pending") return a;
    a.status = approve ? "approved" : "denied";
    a.decidedAt = new Date().toISOString();
    this.audit.append("approval", { id, status: a.status, by });
    return a;
  }
}

const ACTION_WORD: Record<string, string> = { allow: "allowed", redact: "redacted", require_approval: "needs approval", deny: "denied", quarantine: "quarantined" };

/** "denied", "needs approval"… in the chosen language. */
export function actionLabel(a: string): string {
  const w = ACTION_WORD[a];
  return w ? tr(w) : a;
}
