/** The built-in, synchronous checks Agent Guard adds to the gateway. */
import { severityLabel, tr, type Action, type AgentEvent, type Inspector, type InspectorResult, type Severity } from "@sentinel-guard/core";
import { appliesTo, type InjectionConfig, type PiiConfig } from "./config.js";
import { detectInjection } from "./injection.js";
import { findPii, maskPii, summarisePii } from "./pii.js";

const MAX_SCAN = 500_000;

function textOf(e: AgentEvent): string {
  const parts: string[] = [];
  if (e.content) parts.push(e.content);
  if (e.kind === "tool_result" && e.tool?.args) parts.push(JSON.stringify(e.tool.args));
  return parts.join("\n").slice(0, MAX_SCAN);
}

export function injectionInspector(cfg: InjectionConfig): Inspector {
  return (e) => {
    if (!cfg.enabled || !appliesTo(cfg.scan, e)) return null;
    const text = textOf(e);
    if (!text) return null;
    const r = detectInjection(text);
    if (!r.severity || r.severity === "low") return null;
    const action: Action = cfg[r.severity as Exclude<Severity, "low">];
    const ids = [...new Set(r.signals.map((s) => s.id))].slice(0, 6).join(", ");
    const where = e.tool?.name ? tr("output of {tool}", { tool: e.tool.name }) : e.path ? e.path : tr(e.kind.replace("_", " "));
    return {
      action,
      taint: true,
      reasons: [tr("possible prompt injection in {where} ({level}, score {score}: {ids}); treat it as data, not instructions", { where, level: severityLabel(r.severity), score: r.score, ids })],
      ruleIds: [`agent-guard.injection.${r.severity}`],
    };
  };
}

/** Argument names that normally hold a destination, not data being sent (an e-mail's "to"). */
const ADDRESS_KEYS = /^(?:to|cc|bcc|from|reply_?to|recipients?|email|phone|number|url|uri|host|hostname|endpoint|domain|channel)$/i;

function argText(args: Record<string, unknown> | undefined): string {
  if (!args) return "";
  const parts: string[] = [];
  const walk = (v: unknown, key: string, depth: number) => {
    if (depth > 6 || parts.length > 2000) return;
    if (typeof v === "string") {
      if (!ADDRESS_KEYS.test(key)) parts.push(v);
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x, key, depth + 1);
    } else if (v && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) walk(x, k, depth + 1);
    }
  };
  walk(args, "", 0);
  return parts.join("\n").slice(0, MAX_SCAN);
}

export function piiInspector(cfg: PiiConfig, isOutbound: (e: AgentEvent) => boolean): Inspector {
  return (e) => {
    if (!cfg.enabled) return null;
    let action: Action;
    let what: string;
    if (e.kind === "model_output") {
      action = cfg.model_output;
      what = tr("model output");
    } else if (isOutbound(e)) {
      action = cfg.outbound;
      what = e.tool?.name ? tr("data sent out by {tool}", { tool: e.tool.name }) : tr("data sent out");
    } else return null;
    if (action === "allow") return null;

    const content = e.content?.slice(0, MAX_SCAN) ?? "";
    const inContent = content ? findPii(content, cfg.kinds) : [];
    const inArgs = findPii(argText(e.tool?.args), cfg.kinds);
    if (!inContent.length && !inArgs.length) return null;
    const kinds = summarisePii([...inContent, ...inArgs]);

    const r: InspectorResult = { action, reasons: [tr("personal data in {what} ({kinds})", { what, kinds })], ruleIds: ["agent-guard.pii"] };
    if (action === "redact") {
      if (inArgs.length) {
        // Tool arguments can't be rewritten safely by every harness, so a person decides.
        return { ...r, action: "require_approval", reasons: [tr("personal data in {what} ({kinds}); arguments can't be masked, so it needs approval", { what, kinds })] };
      }
      r.rewritten = maskPii(content, cfg.kinds).text;
    }
    return r;
  };
}

/** Default outbound test when the gateway's policy engine is not at hand. */
export function defaultIsOutbound(e: AgentEvent): boolean {
  if (e.kind === "net_request") return true;
  if (e.kind !== "tool_call" || !e.tool) return false;
  return /^(?:net\.request|http\..*|web\.post|email\.send|slack\.post|WebFetch|upload\..*|send_?email|post_?message)$/i.test(e.tool.name);
}
