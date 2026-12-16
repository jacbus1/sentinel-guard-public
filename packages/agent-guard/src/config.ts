// Modified for the public source edition, 2026-12-16. See NOTICE.
import { checkEndpoint } from "@sentinel-guard/core";
import type { Action, EventKind } from "@sentinel-guard/core";
import { DEFAULT_PII_KINDS, PII_KINDS, type PiiKind } from "./pii.js";

const ACTIONS: Action[] = ["allow", "redact", "require_approval", "deny", "quarantine"];
const KINDS: EventKind[] = ["prompt", "model_output", "tool_call", "tool_result", "file_read", "net_request"];
/** "untrusted_prompt" means a prompt whose provenance includes untrusted content. */
export type ScanKind = EventKind | "untrusted_prompt";
const SCAN_KINDS: ScanKind[] = [...KINDS, "untrusted_prompt"];

export interface InjectionConfig {
  enabled: boolean;
  scan: ScanKind[];
  medium: Action;
  high: Action;
  critical: Action;
}

export interface PiiConfig {
  enabled: boolean;
  kinds: PiiKind[];
  /** What to do when an agent sends personal data out (network requests, e-mail, uploads). */
  outbound: Action;
  /** What to do when personal data shows up in model output. */
  model_output: Action;
}

export type ClassifierType = "prompt_guard" | "presidio" | "webhook" | "opa" | "cedar";

export interface ClassifierConfig {
  type: ClassifierType;
  name: string;
  url: string;
  timeout_ms: number;
  on_error: "deny" | "allow";
  kinds: ScanKind[];
  headers: Record<string, string>;
  /** prompt_guard: score at or above this counts as an attack. */
  threshold: number;
  /** prompt_guard: labels that mean "attack". */
  malicious_labels: string[];
  /** prompt_guard: what an attack leads to. */
  action: Action;
  /** presidio: language and entity filter. */
  language: string;
  entities: string[];
  /** opa: the rule path, e.g. sentinel/decision. */
  path: string;
  /** opa, webhook: send event content (prompts, file text) to the service. */
  send_content: boolean;
}

export interface TelemetryConfig {
  enabled: boolean;
  /** OTLP/HTTP base URL, e.g. http://127.0.0.1:4318 (collector, Arize Phoenix) or Langfuse's /api/public/otel. */
  endpoint: string;
  headers: Record<string, string>;
  service_name: string;
  /** Only export decisions at or above this action. "allow" exports everything. */
  min_action: Action;
}

export interface AgentGuardConfig {
  injection: InjectionConfig;
  pii: PiiConfig;
  classifiers: ClassifierConfig[];
  telemetry: TelemetryConfig;
  /** How long the MCP proxy and SDK wait for a human to approve before giving up (denied). */
  approval_wait_seconds: number;
}

const DEFAULT_KINDS: Record<ClassifierType, ScanKind[]> = {
  prompt_guard: ["tool_result", "file_read", "untrusted_prompt"],
  presidio: ["net_request", "tool_call"],
  webhook: ["prompt", "tool_call", "tool_result"],
  opa: ["tool_call", "net_request"],
  cedar: ["tool_call", "net_request"],
};

export function parseAgentGuardConfig(raw: unknown, env: NodeJS.ProcessEnv = process.env): AgentGuardConfig {
  const r = (raw ?? {}) as Record<string, any>;
  const where = "agent_guard";
  const act = (v: unknown, d: Action, at: string): Action => {
    if (v === undefined) return d;
    if (!ACTIONS.includes(v as Action)) throw new Error(`${where}.${at}: "${String(v)}" is not one of ${ACTIONS.join(", ")}`);
    return v as Action;
  };
  const kinds = (v: unknown, d: ScanKind[], at: string): ScanKind[] => {
    if (v === undefined) return d;
    if (!Array.isArray(v)) throw new Error(`${where}.${at} must be a list`);
    for (const k of v) if (!SCAN_KINDS.includes(k)) throw new Error(`${where}.${at}: "${String(k)}" is not one of ${SCAN_KINDS.join(", ")}`);
    return v as ScanKind[];
  };
  const headers = (v: unknown, at: string): Record<string, string> => {
    if (v === undefined) return {};
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where}.${at} must be a map`);
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).filter(([, x]) => typeof x === "string" && x) as [string, string][]);
  };

  const inj = (r.injection ?? {}) as Record<string, unknown>;
  const pii = (r.pii ?? {}) as Record<string, unknown>;
  const piiKinds = pii.kinds === undefined ? DEFAULT_PII_KINDS : (pii.kinds as unknown[]);
  if (!Array.isArray(piiKinds)) throw new Error(`${where}.pii.kinds must be a list`);
  for (const k of piiKinds) if (!PII_KINDS.includes(k as PiiKind)) throw new Error(`${where}.pii.kinds: "${String(k)}" is not one of ${PII_KINDS.join(", ")}`);

  const classifiers: ClassifierConfig[] = (Array.isArray(r.classifiers) ? r.classifiers : []).map((c: Record<string, any>, i: number) => {
    const at = `classifiers[${i}]`;
    const type = c?.type as ClassifierType;
    if (!(type in DEFAULT_KINDS)) throw new Error(`${where}.${at}.type must be one of ${Object.keys(DEFAULT_KINDS).join(", ")}`);
    if (typeof c.url !== "string" || !/^https?:\/\//.test(c.url)) throw new Error(`${where}.${at}.url must be an http(s) URL`);
    checkEndpoint(c.url);
    const onError = c.on_error ?? (type === "prompt_guard" || type === "presidio" ? "allow" : "deny");
    if (onError !== "allow" && onError !== "deny") throw new Error(`${where}.${at}.on_error must be allow or deny`);
    return {
      type,
      name: typeof c.name === "string" && c.name ? c.name : `${type}${i ? `-${i}` : ""}`,
      url: c.url.replace(/\/+$/, ""),
      timeout_ms: typeof c.timeout_ms === "number" && c.timeout_ms > 0 ? Math.min(c.timeout_ms, 30_000) : 3000,
      on_error: onError,
      kinds: kinds(c.kinds, DEFAULT_KINDS[type], `${at}.kinds`),
      headers: headers(c.headers, `${at}.headers`),
      threshold: typeof c.threshold === "number" ? c.threshold : type === "presidio" ? 0.5 : 0.8,
      malicious_labels: Array.isArray(c.malicious_labels)
        ? c.malicious_labels.map(String)
        : ["MALICIOUS", "INJECTION", "JAILBREAK", "LABEL_1", "UNSAFE", "ATTACK"],
      action: act(c.action, "require_approval", `${at}.action`),
      language: typeof c.language === "string" ? c.language : "en",
      entities: Array.isArray(c.entities) ? c.entities.map(String) : [],
      path: typeof c.path === "string" && c.path ? c.path.replace(/^\/+|\/+$/g, "") : "sentinel/decision",
      send_content: typeof c.send_content === "boolean" ? c.send_content : type === "webhook",
    };
  });

  const t = (r.telemetry ?? {}) as Record<string, any>;
  let endpoint = typeof t.endpoint === "string" ? t.endpoint.replace(/\/+$/, "") : "";
  let tHeaders = headers(t.headers, "telemetry.headers");
  if (t.preset === "langfuse") {
    endpoint ||= `${(env.LANGFUSE_HOST ?? "https://cloud.langfuse.com").replace(/\/+$/, "")}/api/public/otel`;
    const pk = env.LANGFUSE_PUBLIC_KEY;
    const sk = env.LANGFUSE_SECRET_KEY;
    if (pk && sk && !tHeaders.Authorization) tHeaders = { ...tHeaders, Authorization: `Basic ${Buffer.from(`${pk}:${sk}`).toString("base64")}` };
  } else if (t.preset === "phoenix") {
    endpoint ||= "http://127.0.0.1:6006";
  } else if (t.preset !== undefined) {
    throw new Error(`${where}.telemetry.preset must be langfuse or phoenix`);
  }
  if (endpoint && !/^https?:\/\//.test(endpoint)) throw new Error(`${where}.telemetry.endpoint must be an http(s) URL`);
  if (endpoint) checkEndpoint(endpoint);

  return {
    injection: {
      enabled: inj.enabled !== false,
      scan: kinds(inj.scan, ["tool_result", "file_read", "untrusted_prompt"], "injection.scan"),
      medium: act(inj.medium, "allow", "injection.medium"),
      high: act(inj.high, "require_approval", "injection.high"),
      critical: act(inj.critical, "deny", "injection.critical"),
    },
    pii: {
      enabled: pii.enabled !== false,
      kinds: piiKinds as PiiKind[],
      outbound: act(pii.outbound, "redact", "pii.outbound"),
      model_output: act(pii.model_output, "allow", "pii.model_output"),
    },
    classifiers,
    telemetry: {
      enabled: t.enabled !== false && !!endpoint,
      endpoint,
      headers: tHeaders,
      service_name: typeof t.service_name === "string" && t.service_name ? t.service_name : "sentinel-guard",
      min_action: act(t.min_action, "allow", "telemetry.min_action"),
    },
    approval_wait_seconds: typeof r.approval_wait_seconds === "number" && r.approval_wait_seconds >= 0 ? r.approval_wait_seconds : 120,
  };
}

/** Does this check apply to this event? */
export function appliesTo(kinds: ScanKind[], e: { kind: EventKind; provenance?: { trust: string }[] }): boolean {
  if (kinds.includes(e.kind)) return true;
  return e.kind === "prompt" && kinds.includes("untrusted_prompt") && !!e.provenance?.some((p) => p.trust === "untrusted");
}
