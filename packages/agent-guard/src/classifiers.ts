// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Adapters for outside checks, run as async gateway inspectors:
 *
 *  - prompt_guard: a text-classification model behind HTTP (Meta Prompt Guard 2, PIGuard, or any
 *    Hugging Face classifier served with text-embeddings-inference or a small FastAPI app).
 *    Request {"inputs": text}; answer [{label, score}] or [[{label, score}]] or {label, score}.
 *  - presidio: Microsoft Presidio Analyzer (POST /analyze). Matches are masked.
 *  - webhook: any guardrail service (LlamaFirewall, NeMo Guardrails, your own) that takes
 *    {"event": ...} and answers {"action": "allow"|"redact"|"require_approval"|"deny", "reasons": [...]}.
 *  - opa: Open Policy Agent (POST /v1/data/<path> with {"input": event}). The result may be a
 *    boolean (true = allow) or {"allow": bool} or {"action": ..., "reasons": [...]}.
 *  - cedar: a Cedar authorizer with the cedar-agent API (POST /v1/is_authorized), principal
 *    Agent::"<agentId>", action Action::"<kind>", resource Tool::"<tool>" or Host::"<host>".
 *
 * Only what each check needs is sent. OPA and Cedar get no prompt or file content unless
 * send_content is on. Keep these services on this machine or your own network.
 */
import { tr, type Action, type AgentEvent, type AsyncInspector, type InspectorResult } from "@sentinel-guard/core";
import { appliesTo, type ClassifierConfig } from "./config.js";
import { maskSpans } from "./pii.js";

export type Fetch = typeof fetch;

const ACTIONS: Action[] = ["allow", "redact", "require_approval", "deny", "quarantine"];
const CHUNK = 2000;
const MAX_CHUNKS = 8;

async function post(f: Fetch, url: string, body: unknown, headers: Record<string, string>, timeoutMs: number): Promise<unknown> {
  const res = await f(url, {
    method: "POST", redirect: "error",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/** Event without its bulky or private parts, for policy services. */
export function eventForPolicy(e: AgentEvent, withContent: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = { id: e.id, sessionId: e.sessionId, agentId: e.agentId, harness: e.harness, kind: e.kind };
  if (e.tool) out.tool = withContent ? e.tool : { name: e.tool.name };
  if (e.url) out.url = e.url;
  if (e.path) out.path = e.path;
  if (e.provenance) out.provenance = e.provenance;
  if (withContent && e.content) out.content = e.content;
  try {
    if (e.url) out.host = new URL(e.url).hostname;
  } catch {
    // not a URL
  }
  return out;
}

function textFor(e: AgentEvent): string {
  return [e.content ?? "", e.tool?.args && e.kind !== "tool_result" ? JSON.stringify(e.tool.args) : ""].filter(Boolean).join("\n");
}

/** Reads the common shapes of a text-classification answer into label/score pairs. */
export function readLabels(answer: unknown): { label: string; score: number }[] {
  const flat: unknown[] = [];
  const walk = (v: unknown) => (Array.isArray(v) ? v.forEach(walk) : flat.push(v));
  walk(answer);
  const out: { label: string; score: number }[] = [];
  for (const x of flat) {
    const o = x as Record<string, unknown>;
    if (o && typeof o.label === "string" && typeof o.score === "number") out.push({ label: o.label, score: o.score });
    // {"labels": [...], "scores": [...]} style
    if (o && Array.isArray(o.labels) && Array.isArray(o.scores)) {
      o.labels.forEach((l, i) => typeof l === "string" && typeof (o.scores as unknown[])[i] === "number" && out.push({ label: l, score: (o.scores as number[])[i]! }));
    }
  }
  return out;
}

export function promptGuardInspector(c: ClassifierConfig, f: Fetch = fetch): AsyncInspector {
  const bad = new Set(c.malicious_labels.map((l) => l.toUpperCase()));
  return async (e) => {
    if (!appliesTo(c.kinds, e)) return null;
    const text = textFor(e);
    if (!text.trim()) return null;
    let worst = { label: "", score: 0 };
    for (let i = 0; i < Math.min(MAX_CHUNKS, Math.ceil(text.length / CHUNK)); i++) {
      const labels = readLabels(await post(f, c.url, { inputs: text.slice(i * CHUNK, (i + 1) * CHUNK) }, c.headers, c.timeout_ms));
      for (const l of labels) if (bad.has(l.label.toUpperCase()) && l.score > worst.score) worst = l;
      if (worst.score >= c.threshold) break;
    }
    if (worst.score < c.threshold) return null;
    return {
      action: c.action,
      taint: true,
      reasons: [tr("{name} classifier flagged a prompt attack ({label} {score})", { name: c.name, label: worst.label, score: worst.score.toFixed(2) })],
      ruleIds: [`agent-guard.${c.name}`],
    };
  };
}

export function presidioInspector(c: ClassifierConfig, action: () => Action, f: Fetch = fetch): AsyncInspector {
  return async (e) => {
    if (!appliesTo(c.kinds, e)) return null;
    const act = action();
    if (act === "allow") return null;
    const content = e.content ?? "";
    const args = e.tool?.args && e.kind === "tool_call" ? JSON.stringify(e.tool.args) : "";
    const ask = async (text: string) => {
      if (!text.trim()) return [];
      const body: Record<string, unknown> = { text: text.slice(0, 100_000), language: c.language, score_threshold: Math.min(c.threshold, 1) };
      if (c.entities.length) body.entities = c.entities;
      const res = await post(f, `${c.url}/analyze`, body, c.headers, c.timeout_ms);
      return (Array.isArray(res) ? res : []).filter(
        (x): x is { entity_type: string; start: number; end: number; score: number } =>
          !!x && typeof x.entity_type === "string" && typeof x.start === "number" && typeof x.end === "number",
      );
    };
    const [inContent, inArgs] = await Promise.all([ask(content), ask(args)]);
    if (!inContent.length && !inArgs.length) return null;
    const kinds = [...new Set([...inContent, ...inArgs].map((x) => x.entity_type))].join(", ");
    const r: InspectorResult = { action: act, reasons: [tr("{name} found personal data ({kinds})", { name: c.name, kinds })], ruleIds: [`agent-guard.${c.name}`] };
    if (act === "redact") {
      if (inArgs.length) return { ...r, action: "require_approval", reasons: [tr("{name} found personal data in tool arguments ({kinds}); it needs approval", { name: c.name, kinds })] };
      r.rewritten = maskSpans(content, inContent.map((x) => ({ start: x.start, end: x.end, label: `[${x.entity_type}]` })));
    }
    return r;
  };
}

function readDecision(name: string, v: unknown): InspectorResult | null {
  if (typeof v === "boolean") {
    return v ? null : { action: "deny", reasons: [tr("{name} policy denied it", { name })], ruleIds: [`agent-guard.${name}`] };
  }
  const o = (v ?? {}) as Record<string, unknown>;
  const reasons = Array.isArray(o.reasons) ? o.reasons.filter((x): x is string => typeof x === "string") : typeof o.reason === "string" ? [o.reason] : [];
  const tag = (r: string[]) => r.map((x) => `${name}: ${x}`);
  if (typeof o.action === "string") {
    if (!ACTIONS.includes(o.action as Action)) throw new Error(`unknown action "${o.action}"`);
    if (o.action === "allow") return null;
    return {
      action: o.action as Action,
      reasons: reasons.length ? tag(reasons) : [tr("{name} policy says {action}", { name, action: o.action })],
      ruleIds: [`agent-guard.${name}`],
      rewritten: typeof o.rewritten === "string" ? o.rewritten : undefined,
    };
  }
  if (typeof o.allow === "boolean") {
    return o.allow ? null : { action: "deny", reasons: reasons.length ? tag(reasons) : [tr("{name} policy denied it", { name })], ruleIds: [`agent-guard.${name}`] };
  }
  if (typeof o.decision === "string") {
    const d = o.decision.toLowerCase();
    if (d === "allow") return null;
    if (d === "deny") return { action: "deny", reasons: reasons.length ? tag(reasons) : [tr("{name} policy denied it", { name })], ruleIds: [`agent-guard.${name}`] };
  }
  throw new Error("answer has no action, allow or decision field");
}

export function webhookInspector(c: ClassifierConfig, f: Fetch = fetch): AsyncInspector {
  return async (e) => {
    if (!appliesTo(c.kinds, e)) return null;
    return readDecision(c.name, await post(f, c.url, { event: eventForPolicy(e, c.send_content) }, c.headers, c.timeout_ms));
  };
}

export function opaInspector(c: ClassifierConfig, f: Fetch = fetch): AsyncInspector {
  return async (e) => {
    if (!appliesTo(c.kinds, e)) return null;
    const res = (await post(f, `${c.url}/v1/data/${c.path}`, { input: eventForPolicy(e, c.send_content) }, c.headers, c.timeout_ms)) as { result?: unknown };
    // An undefined result means the rule didn't produce a value: treat it as "no opinion".
    if (res.result === undefined) return null;
    return readDecision(c.name, res.result);
  };
}

export function cedarRequest(e: AgentEvent): Record<string, unknown> {
  const q = (s: string) => JSON.stringify(s);
  const p = eventForPolicy(e, false);
  const resource = e.tool ? `Tool::${q(e.tool.name)}` : p.host ? `Host::${q(String(p.host))}` : e.path ? `File::${q(e.path)}` : `Kind::${q(e.kind)}`;
  return {
    principal: `Agent::${q(e.agentId)}`,
    action: `Action::${q(e.kind)}`,
    resource,
    context: { harness: e.harness, sessionId: e.sessionId, ...(p.host ? { host: p.host } : {}), ...(e.path ? { path: e.path } : {}) },
  };
}

export function cedarInspector(c: ClassifierConfig, f: Fetch = fetch): AsyncInspector {
  return async (e) => {
    if (!appliesTo(c.kinds, e)) return null;
    const res = (await post(f, c.url, cedarRequest(e), c.headers, c.timeout_ms)) as Record<string, unknown>;
    const d = String(res.decision ?? "").toLowerCase();
    if (d === "allow") return null;
    if (d !== "deny") throw new Error("answer has no Allow or Deny decision");
    const why = (res.diagnostics as { reason?: unknown } | undefined)?.reason;
    const policies = Array.isArray(why) ? tr(" (policies: {list})", { list: why.join(", ") }) : "";
    return { action: "deny", reasons: [tr("{name} policy denied it{policies}", { name: c.name, policies })], ruleIds: [`agent-guard.${c.name}`] };
  };
}

export function buildClassifier(c: ClassifierConfig, piiAction: () => Action, f: Fetch = fetch): AsyncInspector {
  switch (c.type) {
    case "prompt_guard":
      return promptGuardInspector(c, f);
    case "presidio":
      return presidioInspector(c, piiAction, f);
    case "webhook":
      return webhookInspector(c, f);
    case "opa":
      return opaInspector(c, f);
    case "cedar":
      return cedarInspector(c, f);
  }
}
