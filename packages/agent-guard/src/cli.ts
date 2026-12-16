import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { GatewayClient, severityLabel, tr, type Capability, type SentinelConfig } from "@sentinel-guard/core";
import "./i18n/zh-Hant.js";
import { addClaudeHooks, claudeCodeEvent, claudeCodeOutput, removeClaudeHooks, type HookSettings } from "./adapters/claudeCode.js";
import { addCursorHooks, cursorEvent, cursorOutput, removeCursorHooks, type CursorHooksFile } from "./adapters/cursor.js";
import { McpProxy, unwrapMcpConfig, wrapMcpConfig, type McpConfigFile } from "./adapters/mcpProxy.js";
import { parseAgentGuardConfig } from "./config.js";
import { detectInjection } from "./injection.js";
import { findPii, summarisePii } from "./pii.js";
import { AgentGuard } from "./sdk.js";

export const commands = ["agent"];
export const booleanFlags = ["user", "dry-run", "json"];

import { help } from "./help.js";
export { help };

export interface CliContext {
  config?: SentinelConfig;
  args: string[];
  flags: Record<string, string | boolean>;
  multi: (name: string) => string[];
  rest?: string[];
  configFile?: string;
  /** For tests. */
  stdin?: () => Promise<string>;
  out?: (s: string) => void;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

export function gatewayUrl(cfg?: SentinelConfig): string {
  if (process.env.SENTINEL_URL) return process.env.SENTINEL_URL;
  if (!cfg) return "http://127.0.0.1:8787";
  const h = cfg.server.host;
  const host = h === "0.0.0.0" || h === "::" || !h ? "127.0.0.1" : h.includes(":") ? `[${h}]` : h;
  return `http://${host}:${cfg.server.port}`;
}

export function adapterToken(cfg?: SentinelConfig): string {
  return process.env.SENTINEL_ADAPTER_TOKEN ?? cfg?.server.adapters.find((a) => a.token)?.token ?? "";
}

function mode(flags: CliContext["flags"]): Capability {
  const m = typeof flags.mode === "string" ? flags.mode : "enforce";
  if (m !== "enforce" && m !== "advise" && m !== "observe") throw new Error(tr("--mode must be enforce, advise or observe"));
  return m;
}

function q(s: string): string {
  return `"${s.replace(/\\/g, "/")}"`;
}

/** The command a harness runs to call us back. */
export function hookCommand(harness: string, configFile: string, m: Capability): string {
  const bin = realpathSync(process.argv[1]!);
  return `${q(process.execPath)} ${q(bin)} agent hook ${harness} --config ${q(configFile)}${m === "enforce" ? "" : ` --mode ${m}`}`;
}

function readJson<T>(file: string, empty: T): T {
  if (!existsSync(file)) return empty;
  const text = readFileSync(file, "utf8");
  if (!text.trim()) return empty;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(tr("{file} is not plain JSON (comments?). Edit it by hand; see the Agent Guard README.", { file }));
  }
}

function writeJson(file: string, value: unknown): void {
  mkdirSync(dirname(file), { recursive: true });
  if (existsSync(file)) copyFileSync(file, `${file}.sentinel-backup`);
  writeFileSync(file, JSON.stringify(value, null, 2) + "\n");
}

function settingsFile(harness: string, flags: CliContext["flags"]): string {
  const base = flags.user === true ? homedir() : resolve(typeof flags.project === "string" ? flags.project : ".");
  if (harness === "claude-code") return join(base, ".claude", "settings.json");
  if (harness === "cursor") return join(base, ".cursor", "hooks.json");
  throw new Error(tr("Unknown harness \"{harness}\". Use claude-code or cursor (other agents: wrap-mcp, the SDK or the HTTP API).", { harness }));
}

export async function cli(ctx: CliContext): Promise<number> {
  const [, sub, arg] = ctx.args;
  const print = ctx.out ?? ((s: string) => console.log(s));
  const cfgFile = ctx.configFile ?? resolve("sentinel.yaml");

  switch (sub) {
    case "hook": {
      // Runs inside the agent for every hook event: keep it quiet and quick, never crash the agent.
      const raw = await (ctx.stdin ?? readStdin)();
      let input: Record<string, unknown>;
      try {
        input = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return 0;
      }
      const agentId = typeof ctx.flags.agent === "string" ? ctx.flags.agent : undefined;
      const event = arg === "claude-code" ? claudeCodeEvent(input, agentId) : arg === "cursor" ? cursorEvent(input, agentId) : null;
      if (!event) {
        if (arg !== "claude-code" && arg !== "cursor") process.stderr.write(`sentinel: unknown harness ${arg}\n`);
        return 0;
      }
      const client = new GatewayClient({ url: gatewayUrl(ctx.config), token: adapterToken(ctx.config), mode: mode(ctx.flags), timeoutMs: 20_000 });
      const d = await client.evaluate({ id: randomUUID(), ...event });
      const hookEvent = String(input.hook_event_name ?? "");
      const out = arg === "claude-code" ? claudeCodeOutput(hookEvent, d) : cursorOutput(hookEvent, d);
      if (out) print(out);
      return 0;
    }

    case "install":
    case "uninstall": {
      if (!arg) throw new Error(tr("Usage: sentinel agent {sub} claude-code|cursor [--project <dir> | --user]", { sub }));
      const file = settingsFile(arg, ctx.flags);
      if (sub === "install") {
        if (!existsSync(cfgFile)) throw new Error(tr("No Sentinel config at {file}. Run sentinel init first, or pass --config.", { file: cfgFile }));
        const m = mode(ctx.flags);
        const cmd = hookCommand(arg, cfgFile, m);
        const next = arg === "claude-code" ? addClaudeHooks(readJson<HookSettings>(file, {}), cmd) : addCursorHooks(readJson<CursorHooksFile>(file, {}), cmd);
        writeJson(file, next);
        print(tr("Sentinel hooks added to {file}", { file }));
        print(
          m === "enforce"
            ? tr("Mode: enforce. Keep `sentinel start` running: if the gateway is down, tool calls are blocked.")
            : tr("Mode: {mode}. If the gateway is down, the agent carries on unchecked.", { mode: m }),
        );
        print(tr("Restart the agent (or open /hooks in Claude Code) to load them."));
      } else {
        if (!existsSync(file)) {
          print(tr("Nothing to remove: {file} does not exist.", { file }));
          return 0;
        }
        const next = arg === "claude-code" ? removeClaudeHooks(readJson<HookSettings>(file, {})) : removeCursorHooks(readJson<CursorHooksFile>(file, {}));
        writeJson(file, next);
        print(tr("Sentinel hooks removed from {file}", { file }));
      }
      return 0;
    }

    case "wrap-mcp":
    case "unwrap-mcp": {
      if (!arg) throw new Error(tr("Usage: sentinel agent {sub} <mcp config file>", { sub }));
      const file = resolve(arg);
      if (!existsSync(file)) throw new Error(tr("{file} not found", { file }));
      const cfg = readJson<McpConfigFile>(file, {});
      if (sub === "wrap-mcp") {
        if (!existsSync(cfgFile)) throw new Error(tr("No Sentinel config at {file}. Run sentinel init first, or pass --config.", { file: cfgFile }));
        const r = wrapMcpConfig(cfg, { node: process.execPath, bin: realpathSync(process.argv[1]!), config: cfgFile }, ctx.multi("server"));
        if (ctx.flags["dry-run"] === true) print(JSON.stringify(r.config, null, 2));
        else if (r.wrapped.length) writeJson(file, r.config);
        print(tr("Protected: {list}", { list: r.wrapped.join(", ") || tr("none") }));
        if (r.skipped.length) print(tr("Skipped: {list}", { list: r.skipped.join("; ") }));
        if (r.wrapped.length && ctx.flags["dry-run"] !== true) print(tr("Backup: {file}. Restart the agent to use it.", { file: `${file}.sentinel-backup` }));
      } else {
        const r = unwrapMcpConfig(cfg);
        if (r.restored.length) writeJson(file, r.config);
        print(tr("Restored: {list}", { list: r.restored.join(", ") || tr("none") }));
      }
      return 0;
    }

    case "mcp-proxy": {
      const name = typeof ctx.flags.name === "string" ? ctx.flags.name : "";
      if (!name || !/^[A-Za-z0-9_.-]{1,64}$/.test(name)) throw new Error(tr("--name <server> is required (letters, digits, . _ -)"));
      const command = ctx.rest ?? [];
      if (!command.length) throw new Error(tr("Put the MCP server command after --, e.g. {example}", { example: "sentinel agent mcp-proxy --name fs -- npx -y @modelcontextprotocol/server-filesystem ." }));
      const ag = parseAgentGuardConfig(ctx.config?.sections.agent_guard);
      const guard = new AgentGuard({
        url: gatewayUrl(ctx.config),
        token: adapterToken(ctx.config),
        agentId: typeof ctx.flags.agent === "string" ? ctx.flags.agent : `mcp-${name}`,
        harness: "mcp-proxy",
        mode: mode(ctx.flags),
        approvalWaitSeconds: ag.approval_wait_seconds,
      });
      const proxy = new McpProxy({ server: name, guard, command });
      for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => proxy.stop());
      return proxy.run();
    }

    case "check": {
      const text = arg && arg !== "-" ? readFileSync(resolve(arg), "utf8") : await (ctx.stdin ?? readStdin)();
      const ag = parseAgentGuardConfig(ctx.config?.sections.agent_guard);
      const inj = detectInjection(text);
      const pii = findPii(text, ag.pii.kinds);
      if (ctx.flags.json === true) {
        print(JSON.stringify({ injection: inj, pii: pii.map((p) => ({ kind: p.kind, start: p.start, end: p.end })) }, null, 2));
      } else {
        print(
          inj.severity
            ? `${tr("Prompt injection: {level} (score {score})", { level: severityLabel(inj.severity), score: inj.score })}\n${inj.signals.map((s) => `  - ${s.id}${s.excerpt ? `: ${s.excerpt}` : ""}`).join("\n")}`
            : tr("Prompt injection: none found"),
        );
        print(pii.length ? tr("Personal data: {kinds}", { kinds: summarisePii(pii) }) : tr("Personal data: none found"));
      }
      return inj.severity === "high" || inj.severity === "critical" ? 3 : 0;
    }

    case "status": {
      const ag = parseAgentGuardConfig(ctx.config?.sections.agent_guard);
      print(`${tr("Gateway        ")}${gatewayUrl(ctx.config)}${adapterToken(ctx.config) ? "" : tr(" (no adapter token found)")}`);
      print(`${tr("Module         ")}${ctx.config?.modules.agent_guard ? tr("on") : tr("off (set modules.agent_guard: true)")}`);
      print(`${tr("Injection      ")}${ag.injection.enabled ? tr("on: medium {medium}, high {high}, critical {critical}", { medium: ag.injection.medium, high: ag.injection.high, critical: ag.injection.critical }) : tr("off")}`);
      print(`${tr("Personal data  ")}${ag.pii.enabled ? tr("on ({kinds}): outbound {outbound}, model output {model}", { kinds: ag.pii.kinds.join(", "), outbound: ag.pii.outbound, model: ag.pii.model_output }) : tr("off")}`);
      print(`${tr("Classifiers    ")}${ag.classifiers.map((c) => `${c.name} (${c.type})`).join(", ") || tr("none")}`);
      print(`${tr("Traces         ")}${ag.telemetry.enabled ? ag.telemetry.endpoint : tr("off")}`);
      return 0;
    }

    default:
      print(tr(help));
      return sub ? 1 : 0;
  }
}
