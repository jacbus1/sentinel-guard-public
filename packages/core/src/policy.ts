/**
 * Policy engine. Turns an AgentEvent plus session state into a Decision.
 * Every check proposes an outcome; the most restrictive one wins.
 *
 * Built-in protections (on by default):
 *  - kill switch: everything is denied while it is engaged (handled by the gateway)
 *  - high-risk tools are denied unless an agent role allows them
 *  - protected paths (.env, SSH keys, cloud credentials) need approval to read and are denied for writes
 *  - "three conditions" taint rule: a session that read untrusted content AND touched private data
 *    needs approval before anything leaves (network, email, outbound tools)
 *  - secrets never leave: outbound events that carry secrets are denied; model output is redacted
 */
import { tr } from "./i18n.js";
import { existsSync, readFileSync } from "node:fs";
import { parse } from "yaml";
import { matchDomain, matchName, matchPath, normalizePath } from "./glob.js";
import { findSecrets, redactText } from "./redact.js";
import { ACTION_RANK, type Action, type AgentEvent, type Decision } from "./types.js";

export interface AgentRole {
  allow_tools?: string[];
  deny_tools?: string[];
  require_approval?: string[];
  network?: { allow_domains?: string[] };
  files?: { write_paths?: string[] };
}

export type WhenValue = string | number | boolean | Array<string | number | boolean>;

export interface PolicyRule {
  id: string;
  description?: string;
  when: Record<string, WhenValue>;
  action: Action;
}

export interface Policy {
  version: number;
  defaults: { unknown_tools: Action };
  high_risk_tools: string[];
  egress_tools: string[];
  private_data_tools: string[];
  untrusted_source_tools: string[];
  file_write_tools: string[];
  protected_paths: string[];
  taint: { enabled: boolean; action: Action };
  secrets: { block_egress: boolean; redact_output: boolean };
  agents: Record<string, AgentRole>;
  rules: PolicyRule[];
}

export const DEFAULT_POLICY: Policy = {
  version: 1,
  defaults: { unknown_tools: "allow" },
  high_risk_tools: ["shell.exec", "Bash", "files.delete", "db.write", "payments.*", "email.send"],
  egress_tools: ["net.request", "http.*", "web.post", "email.send", "slack.post", "WebFetch", "upload.*"],
  private_data_tools: ["files.read", "Read", "db.query", "email.read", "secrets.*"],
  untrusted_source_tools: ["web.fetch", "WebFetch", "WebSearch", "email.read", "browser.*"],
  file_write_tools: ["files.write", "Write", "Edit", "MultiEdit", "NotebookEdit"],
  protected_paths: [
    "**/.env",
    "**/.env.*",
    "**/.ssh/**",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/.aws/credentials",
    "**/.config/gcloud/**",
    "**/.kube/config",
    "**/.npmrc",
    "**/.netrc",
  ],
  taint: { enabled: true, action: "require_approval" },
  secrets: { block_egress: true, redact_output: true },
  agents: {},
  rules: [],
};

export function loadPolicy(file?: string): Policy {
  if (!file || !existsSync(file)) return structuredClone(DEFAULT_POLICY);
  return mergePolicy((parse(readFileSync(file, "utf8")) ?? {}) as Partial<Policy>);
}

export function mergePolicy(p: Partial<Policy>): Policy {
  const d = structuredClone(DEFAULT_POLICY);
  const out: Policy = {
    ...d,
    ...p,
    defaults: { ...d.defaults, ...(p.defaults ?? {}) },
    taint: { ...d.taint, ...(p.taint ?? {}) },
    secrets: { ...d.secrets, ...(p.secrets ?? {}) },
    agents: p.agents ?? {},
    rules: p.rules ?? [],
  };
  validatePolicy(out);
  return out;
}

const ACTIONS = new Set(Object.keys(ACTION_RANK));

export const WHEN_KEYS = new Set([
  "event.kind",
  "event.harness",
  "agent.id",
  "event.tool",
  "event.path",
  "event.host",
  "event.outbound",
  "session.tainted",
  "session.private_access",
  "content.has_secret",
  "content.matches",
]);

export function validatePolicy(p: Policy): void {
  const bad = (msg: string) => {
    throw new Error(`Invalid policy: ${msg}`);
  };
  if (!ACTIONS.has(p.defaults.unknown_tools)) bad(`defaults.unknown_tools must be one of ${[...ACTIONS].join(", ")}`);
  if (!ACTIONS.has(p.taint.action)) bad("taint.action is not a valid action");
  const ids = new Set<string>();
  for (const r of p.rules) {
    if (!r.id) bad("every rule needs an id");
    if (ids.has(r.id)) bad(`duplicate rule id ${r.id}`);
    ids.add(r.id);
    if (!ACTIONS.has(r.action)) bad(`rule ${r.id} has unknown action ${String(r.action)}`);
    if (!r.when || typeof r.when !== "object") bad(`rule ${r.id} needs a "when" block`);
    for (const k of Object.keys(r.when)) {
      if (!WHEN_KEYS.has(k)) bad(`rule ${r.id} uses unknown condition "${k}" (known: ${[...WHEN_KEYS].join(", ")})`);
    }
  }
}

/** Per-session facts the taint rule needs. Kept by the gateway, one per sessionId. */
export interface SessionState {
  tainted: boolean;
  privateAccess: boolean;
  events: number;
}

export function newSession(): SessionState {
  return { tainted: false, privateAccess: false, events: 0 };
}

interface Candidate {
  action: Action;
  reason: string;
  ruleId: string;
  rewritten?: string;
}

function eventText(e: AgentEvent): string {
  const parts: string[] = [];
  if (e.content) parts.push(e.content);
  if (e.tool?.args) parts.push(JSON.stringify(e.tool.args));
  if (e.url) parts.push(e.url);
  return parts.join("\n");
}

function argString(e: AgentEvent, ...keys: string[]): string | undefined {
  const a = e.tool?.args;
  if (!a) return undefined;
  for (const k of keys) {
    const v = a[k];
    if (typeof v === "string" && v) return v;
  }
  return undefined;
}

export function eventPath(e: AgentEvent): string | undefined {
  return e.path ?? argString(e, "path", "file_path", "filePath", "filename", "notebook_path");
}

export function eventUrl(e: AgentEvent): string | undefined {
  return e.url ?? argString(e, "url", "uri", "endpoint");
}

function hostOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url).hostname;
  } catch {
    return undefined;
  }
}

export class PolicyEngine {
  constructor(public policy: Policy = structuredClone(DEFAULT_POLICY)) {}

  role(agentId: string): AgentRole {
    return this.policy.agents[agentId] ?? this.policy.agents["*"] ?? {};
  }

  isOutbound(e: AgentEvent): boolean {
    if (e.kind === "net_request") return true;
    return e.kind === "tool_call" && !!e.tool && matchName(e.tool.name, this.policy.egress_tools);
  }

  /** Updates session facts from this event. Call before evaluate(). */
  observe(e: AgentEvent, s: SessionState): void {
    s.events++;
    const p = this.policy;
    if (e.provenance?.some((x) => x.trust === "untrusted")) s.tainted = true;
    if (e.kind === "tool_result" && e.tool && matchName(e.tool.name, p.untrusted_source_tools)) s.tainted = true;
    if (e.kind === "file_read") s.privateAccess = true;
    if (e.tool && (e.kind === "tool_call" || e.kind === "tool_result") && matchName(e.tool.name, p.private_data_tools)) {
      s.privateAccess = true;
    }
  }

  evaluate(e: AgentEvent, s: SessionState): Decision {
    const p = this.policy;
    const c: Candidate[] = [];
    const role = this.role(e.agentId);
    const tool = e.tool?.name;
    const path = eventPath(e);
    const url = eventUrl(e);
    const host = hostOf(url);
    const outbound = this.isOutbound(e);
    const isWrite = !!tool && matchName(tool, p.file_write_tools);

    // 1. Tool permissions by agent role.
    if (e.kind === "tool_call" && tool) {
      if (matchName(tool, role.deny_tools)) {
        c.push({ action: "deny", reason: tr("tool {tool} is denied for agent {agent}", { tool, agent: e.agentId }), ruleId: "role.deny_tools" });
      } else if (role.allow_tools && !matchName(tool, role.allow_tools)) {
        c.push({ action: "deny", reason: tr("tool {tool} is not in the allow list for agent {agent}", { tool, agent: e.agentId }), ruleId: "role.allow_tools" });
      } else if (
        matchName(tool, p.high_risk_tools) &&
        !matchName(tool, role.allow_tools) &&
        !matchName(tool, role.require_approval)
      ) {
        c.push({ action: "deny", reason: tr("{tool} is a high-risk tool and agent {agent} is not allowed to use it", { tool, agent: e.agentId }), ruleId: "builtin.high-risk" });
      } else if (!role.allow_tools && p.defaults.unknown_tools !== "allow") {
        c.push({ action: p.defaults.unknown_tools, reason: tr("default for tools without a role: {action}", { action: p.defaults.unknown_tools }), ruleId: "defaults.unknown_tools" });
      }
      if (matchName(tool, role.require_approval)) {
        c.push({ action: "require_approval", reason: tr("agent {agent} needs approval for {tool}", { tool, agent: e.agentId }), ruleId: "role.require_approval" });
      }
    }

    // 2. Paths: traversal, protected files, write allow list.
    if (path) {
      const np = normalizePath(path);
      if (np.split("/").includes("..")) {
        c.push({ action: "deny", reason: tr("path traversal in {path}", { path }), ruleId: "builtin.path-traversal" });
      }
      if (matchPath(np, p.protected_paths)) {
        c.push(
          isWrite
            ? { action: "deny", reason: tr("writing a protected file: {path}", { path }), ruleId: "builtin.protected-path" }
            : { action: "require_approval", reason: tr("reading a protected file: {path}", { path }), ruleId: "builtin.protected-path" },
        );
      }
      if (isWrite && role.files?.write_paths && !matchPath(np, role.files.write_paths)) {
        c.push({ action: "deny", reason: tr("agent {agent} may not write outside {paths}", { agent: e.agentId, paths: role.files.write_paths.join(", ") }), ruleId: "role.write_paths" });
      }
    }

    // 3. Network allow list.
    if (outbound && role.network?.allow_domains) {
      if (!host) {
        c.push({ action: "deny", reason: tr("outbound request without a readable destination"), ruleId: "role.network" });
      } else if (!matchDomain(host, role.network.allow_domains)) {
        c.push({ action: "deny", reason: tr("{host} is not in the network allow list for agent {agent}", { host, agent: e.agentId }), ruleId: "role.network" });
      }
    }

    // 4. Secrets.
    const text = eventText(e);
    const secrets = text ? findSecrets(text) : [];
    if (secrets.length) {
      const kinds = [...new Set(secrets.map((f) => f.id))].join(", ");
      if (outbound && p.secrets.block_egress) {
        c.push({ action: "deny", reason: tr("outbound data contains secrets ({kinds})", { kinds }), ruleId: "builtin.secret-egress" });
      } else if (e.kind === "model_output" && p.secrets.redact_output && e.content) {
        c.push({ action: "redact", reason: tr("model output contains secrets ({kinds})", { kinds }), ruleId: "builtin.secret-redact", rewritten: redactText(e.content) });
      }
    }

    // 5. The three-conditions taint rule.
    if (p.taint.enabled && outbound && s.tainted && s.privateAccess) {
      c.push({
        action: p.taint.action,
        reason: tr("session read untrusted content and private data, so sending data out needs approval"),
        ruleId: "builtin.taint-egress",
      });
    }

    // 6. Custom rules.
    for (const r of p.rules) {
      if (this.matches(r.when, e, s, { tool, path, host, text, secrets: secrets.length > 0 })) {
        c.push({ action: r.action, reason: r.description ?? tr("rule {id}", { id: r.id }), ruleId: r.id });
      }
    }

    if (c.length === 0) return { action: "allow", reasons: [], ruleIds: [] };
    const top = Math.max(...c.map((x) => ACTION_RANK[x.action]));
    const winners = c.filter((x) => ACTION_RANK[x.action] === top);
    const d: Decision = {
      action: winners[0]!.action,
      reasons: winners.map((x) => x.reason),
      ruleIds: winners.map((x) => x.ruleId),
    };
    const rw = winners.find((x) => x.rewritten !== undefined);
    if (rw) d.rewritten = rw.rewritten;
    return d;
  }

  private matches(
    when: Record<string, WhenValue>,
    e: AgentEvent,
    s: SessionState,
    x: { tool?: string; path?: string; host?: string; text: string; secrets: boolean },
  ): boolean {
    for (const [key, want] of Object.entries(when)) {
      const opts = (Array.isArray(want) ? want : [want]).map(String);
      let ok: boolean;
      switch (key) {
        case "event.kind":
          ok = opts.includes(e.kind);
          break;
        case "event.harness":
          ok = matchName(e.harness, opts);
          break;
        case "agent.id":
          ok = matchName(e.agentId, opts);
          break;
        case "event.tool":
          ok = !!x.tool && matchName(x.tool, opts);
          break;
        case "event.path":
          ok = !!x.path && matchPath(x.path, opts);
          break;
        case "event.host":
          ok = !!x.host && matchDomain(x.host, opts);
          break;
        case "event.outbound":
          ok = opts.includes(String(this.isOutbound(e)));
          break;
        case "session.tainted":
          ok = opts.includes(String(s.tainted));
          break;
        case "session.private_access":
          ok = opts.includes(String(s.privateAccess));
          break;
        case "content.has_secret":
          ok = opts.includes(String(x.secrets));
          break;
        case "content.matches":
          ok = opts.some((o) => {
            try {
              return new RegExp(o, "i").test(x.text);
            } catch {
              return false;
            }
          });
          break;
        default:
          // Unknown keys never match, so a typo can't silently widen a rule.
          ok = false;
      }
      if (!ok) return false;
    }
    return true;
  }
}
