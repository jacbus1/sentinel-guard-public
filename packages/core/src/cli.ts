// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * sentinel: command line for the Sentinel gateway.
 * Run `sentinel help` for usage.
 */
import { randomBytes } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { verifyAuditFile, AuditLog } from "./audit.js";
import { loadConfig, loadEnvFile, type SentinelConfig } from "./config.js";
import { Gateway, validateEvent } from "./gateway.js";
import { buildChannels } from "./notifier/channels.js";
import { Notifier, formatAlert } from "./notifier/notifier.js";
import { PolicyEngine, loadPolicy, newSession } from "./policy.js";
import { createApiServer } from "./server.js";
import { ENV_EXAMPLE, POLICY_TEMPLATE, configTemplate, envTemplate } from "./templates.js";
import type { Severity } from "./types.js";
import { VERSION } from "./version.js";
import { HELP, NEXT_STEPS } from "./help.js";
import { getLang, parseLang, setLang, tr } from "./i18n.js";
import "./i18n/zh-Hant.js";



interface Args {
  _: string[];
  flags: Record<string, string | boolean>;
  /** Arguments after a bare "--". */
  rest?: string[];
}

export function parseArgs(argv: string[]): Args {
  const out: Args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") {
      // Everything after "--" belongs to another program (e.g. the MCP server the proxy starts).
      out.rest = argv.slice(i + 1);
      break;
    }
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=", 2) as [string, string | undefined];
      if (v !== undefined) out.flags[k] = v;
      else if (argv[i + 1] !== undefined && !argv[i + 1]!.startsWith("--")) out.flags[k] = argv[++i]!;
      else out.flags[k] = true;
    } else out._.push(a);
  }
  return out;
}

const BOOL_FLAGS = new Set(["all", "host-guard", "code-scan", "agent-guard", "force"]);

function str(f: Args["flags"], k: string): string | undefined {
  const v = f[k];
  return typeof v === "string" ? v : undefined;
}

function token(): string {
  return randomBytes(32).toString("base64url");
}

function writeIfMissing(file: string, content: string, force: boolean, mode?: number): "written" | "kept" {
  if (existsSync(file) && !force) return "kept";
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  writeFileSync(file, content, { mode: mode ?? 0o600, flag: force ? "w" : "wx" });
  if (mode && process.platform !== "win32") chmodSync(file, mode);
  return "written";
}

function cmdInit(a: Args): number {
  // Flags like --all may swallow the next word as a value; treat them as booleans.
  for (const k of BOOL_FLAGS) if (a.flags[k] !== undefined && a.flags[k] !== true) a.flags[k] = true;
  const dir = resolve(str(a.flags, "dir") ?? process.env.SENTINEL_DIR ?? ".");
  const force = a.flags.force === true;
  const any = a.flags["host-guard"] || a.flags["code-scan"] || a.flags["agent-guard"];
  const all = a.flags.all === true || !any;
  const modules = {
    host_guard: all || a.flags["host-guard"] === true,
    code_scan: all || a.flags["code-scan"] === true,
    agent_guard: all || a.flags["agent-guard"] === true,
  };
  const results: [string, string][] = [
    ["sentinel.yaml", writeIfMissing(join(dir, "sentinel.yaml"), configTemplate(modules, getLang()), force)],
    ["policies/default.yaml", writeIfMissing(join(dir, "policies", "default.yaml"), POLICY_TEMPLATE, force)],
    [".env", writeIfMissing(join(dir, ".env"), envTemplate(token(), token()), false, 0o600)],
    [".env.example", writeIfMissing(join(dir, ".env.example"), ENV_EXAMPLE, force)],
  ];
  const gi = join(dir, ".gitignore");
  if (existsSync(gi)) {
    const cur = readFileSync(gi, "utf8");
    const need = [".env", "sentinel-data/"].filter((l) => !cur.split(/\r?\n/).includes(l));
    if (need.length) {
      appendFileSync(gi, `${cur.endsWith("\n") ? "" : "\n"}# Sentinel\n${need.join("\n")}\n`);
      results.push([".gitignore", tr("added {items}", { items: need.join(", ") })]);
    }
  }
  console.log(tr("Sentinel initialised in {dir}", { dir }));
  for (const [f, r] of results) console.log(`  ${f.padEnd(22)} ${r === "written" || r === "kept" ? tr(r) : r}`);
  const on = Object.entries(modules).filter(([, v]) => v).map(([k]) => k.replace("_", "-"));
  console.log("\n" + tr("Modules on: {list}", { list: on.join(", ") || tr("none (core only)") }));
  console.log("\n" + tr(NEXT_STEPS));
  return 0;
}

/** --config, then $SENTINEL_CONFIG, then ./sentinel.yaml, then ./sentinel/sentinel.yaml (the repo's setup folder). */
export function configPath(a: Args): string {
  const explicit = str(a.flags, "config") ?? process.env.SENTINEL_CONFIG;
  if (explicit) return resolve(explicit);
  if (!existsSync("sentinel.yaml") && existsSync(join("sentinel", "sentinel.yaml"))) return resolve("sentinel", "sentinel.yaml");
  return resolve("sentinel.yaml");
}

function load(a: Args): SentinelConfig {
  const cfgFile = configPath(a);
  const envFile = resolve(str(a.flags, "env-file") ?? join(dirname(cfgFile), ".env"));
  loadEnvFile(envFile);
  const cfg = loadConfig(cfgFile);
  setLang(cfg.language);
  return cfg;
}

const MODULE_PACKAGES: Record<keyof SentinelConfig["modules"], string> = {
  host_guard: "@sentinel-guard/host-guard",
  code_scan: "@sentinel-guard/code-scan",
  agent_guard: "@sentinel-guard/agent-guard",
};

interface ModuleHandle {
  stop?: () => Promise<void>;
}

async function startModules(cfg: SentinelConfig, gateway: Gateway): Promise<ModuleHandle[]> {
  const handles: ModuleHandle[] = [];
  for (const [key, pkg] of Object.entries(MODULE_PACKAGES) as [keyof SentinelConfig["modules"], string][]) {
    if (!cfg.modules[key]) continue;
    try {
      const mod = (await import(pkg)) as { start?: (ctx: unknown) => Promise<ModuleHandle> };
      if (typeof mod.start !== "function") throw new Error("Module unavailable");
      handles.push(await mod.start({ config: cfg, gateway }));
      console.log(`  ${key.padEnd(12)} ${tr("running")}`);
    } catch {
      for (const h of handles.reverse()) await h.stop?.().catch(() => undefined);
      throw new Error(tr("Module failed to start: {pkg}", { pkg }));
    }
  }
  return handles;
}

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

async function cmdStart(a: Args): Promise<number> {
  const container = process.env.SENTINEL_CONTAINER === "1";
  const cfg = load(a);
  const bind = str(a.flags, "host") ?? cfg.server.host;
  const host = bind === "localhost" ? "127.0.0.1" : bind;
  const port = Number(str(a.flags, "port") ?? cfg.server.port);
  if (!cfg.server.admin_token) throw new Error(tr("No admin token. Set SENTINEL_ADMIN_TOKEN (sentinel init writes one to .env)."));
  if (!cfg.server.adapters.some((x) => x.token)) throw new Error(tr("No adapter token. Set SENTINEL_ADAPTER_TOKEN (sentinel init writes one to .env)."));

  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid port");
  const tokens = [cfg.server.admin_token, ...cfg.server.adapters.map(a => a.token)];
  if (tokens.some(t => typeof t !== "string" || t.length < 32 || /\s/.test(t)) || new Set(tokens).size !== tokens.length)
    throw new Error(tr("Use unique tokens of at least 32 characters."));
  if (!LOOPBACK.has(host) && !(host === "0.0.0.0" && container))
    throw new Error(tr("Use a loopback address for the gateway."));
  const audit = new AuditLog(join(cfg.data_dir, "audit.jsonl"));
  const channels = buildChannels(cfg.notify);
  const notifier = new Notifier(channels, cfg.notify, {
    onDelivery: (alert, results) => audit.append("alert_delivery", { severity: alert.severity, results: results.map(({ channel, ok }) => ({ channel, ok })) }),
  });
  const engine = new PolicyEngine(loadPolicy(cfg.policy_file));
  const gateway = new Gateway({ engine, audit, notifier, dataDir: cfg.data_dir });
  const server = createApiServer({ gateway, adminToken: cfg.server.admin_token, adapters: cfg.server.adapters, modules: cfg.modules });

  const handles = await startModules(cfg, gateway);
  notifier.startTimers();
  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(port, host, () => res());
  });
  audit.append("start", { version: VERSION, host, port, modules: cfg.modules, channels: channels.map((c) => c.name) });
  console.log(tr("Sentinel {version} gateway listening on {url}", { version: VERSION, url: `http://${host.includes(":") ? `[${host}]` : host}:${port}` }));
  if (!LOOPBACK.has(host)) console.warn("  " + tr("Warning: listening on {host}, not just this machine. Keep it behind a firewall or VPN.", { host }));
  console.log(`  ${tr("policy").padEnd(12)} ${cfg.policy_file}`);
  console.log(`  ${tr("audit log").padEnd(12)} ${audit.file}`);
  console.log(`  ${tr("alerts via").padEnd(12)} ${channels.map((c) => c.name).join(", ") || tr("none configured (add Telegram or email to .env)")}`);
  if (gateway.killState.engaged) console.log("  " + tr("KILL SWITCH IS ENGAGED: every agent action is denied"));

  const shutdown = async () => {
    for (const h of handles) await h.stop?.().catch(() => undefined);
    await notifier.stop();
    audit.append("stop", {});
    server.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
  return -1; // keep running
}

async function adminCall(a: Args, method: string, path: string, body?: unknown): Promise<unknown> {
  const cfg = load(a);
  if (!cfg.server.admin_token) throw new Error(tr("SENTINEL_ADMIN_TOKEN is not set"));
  const host = cfg.server.host === "localhost" || cfg.server.host === "0.0.0.0" ? "127.0.0.1" : cfg.server.host;
  if (!LOOPBACK.has(host)) throw new Error(tr("Use a loopback address for the gateway."));
  const res = await fetch(`http://${host.includes(":") ? `[${host}]` : host}:${cfg.server.port}${path}`, {
    method, redirect: "error",
    headers: { authorization: `Bearer ${cfg.server.admin_token}`, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  }).catch((e: Error) => {
    throw new Error(tr("Could not reach the gateway ({error}). Is `sentinel start` running?", { error: e.message }));
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(tr("Gateway answered {status}: {error}", { status: res.status, error: (json as { error?: string }).error ?? "" }));
  return json;
}

async function cmdNotifyTest(a: Args): Promise<number> {
  const cfg = load(a);
  const channels = buildChannels(cfg.notify);
  if (channels.length === 0) {
    console.error(tr("No alert channels configured. Fill in Telegram, email, webhook or WhatsApp settings in .env."));
    return 1;
  }
  const sev = (str(a.flags, "severity") ?? "high") as Severity;
  const msg = formatAlert({ severity: sev, title: tr("Test alert from Sentinel"), body: tr("If you can read this, alerts reach you."), source: "cli", ts: new Date().toISOString() });
  let failed = 0;
  for (const c of channels) {
    try {
      await c.send(msg);
      console.log(`  ${c.name.padEnd(10)} ${tr("sent")}`);
    } catch (e) {
      failed++;
      console.log(`  ${c.name.padEnd(10)} ${tr("FAILED: {error}", { error: (e as Error).message })}`);
    }
  }
  return failed ? 1 : 0;
}

function cmdPolicyCheck(a: Args): number {
  const file = a._[2];
  if (!file) throw new Error(tr("Usage: {usage}", { usage: "sentinel policy check <event.json>" }));
  let policyFile = str(a.flags, "policy");
  if (!policyFile && existsSync(configPath(a))) policyFile = load(a).policy_file;
  const engine = new PolicyEngine(loadPolicy(policyFile));
  const raw = JSON.parse(readFileSync(resolve(file), "utf8")) as unknown;
  const events = (Array.isArray(raw) ? raw : [raw]).map(validateEvent);
  const s = newSession();
  for (const e of events) {
    engine.observe(e, s);
    const d = engine.evaluate(e, s);
    console.log(JSON.stringify({ event: e.id, kind: e.kind, tool: e.tool?.name, ...d }, null, 2));
  }
  return 0;
}

export async function main(argv: string[]): Promise<number> {
  const a = parseArgs(argv);
  const [cmd, sub] = a._;
  const chosen = str(a.flags, "lang") ?? process.env.SENTINEL_LANG;
  if (chosen) setLang(parseLang(chosen, "--lang"), true);
  else if (cmd === undefined || cmd === "help" || cmd === "--help" || cmd === "init") {
    // Show help in the configured language when a config is around.
    try {
      if (existsSync(configPath(a))) setLang(loadConfig(configPath(a)).language);
    } catch {
      /* a broken config is reported by the commands that need it */
    }
  }
  switch (cmd) {
    case undefined:
    case "help":
    case "--help":
      console.log(await fullHelp());
      return 0;
    case "version":
      console.log(VERSION);
      return 0;
    case "init":
      return cmdInit(a);
    case "start":
      return cmdStart(a);
    case "status":
      console.log(JSON.stringify(await adminCall(a, "GET", "/v1/status"), null, 2));
      return 0;
    case "kill": {
      if (sub !== "on" && sub !== "off") throw new Error(tr("Usage: {usage}", { usage: "sentinel kill on|off [--reason text]" }));
      console.log(JSON.stringify(await adminCall(a, "POST", "/v1/kill", { engaged: sub === "on", reason: str(a.flags, "reason") ?? "" }), null, 2));
      return 0;
    }
    case "approvals": {
      const id = a._[2];
      if (sub === "approve" || sub === "deny") {
        if (!id) throw new Error(tr("Usage: {usage}", { usage: `sentinel approvals ${sub} <id>` }));
        console.log(JSON.stringify(await adminCall(a, "POST", `/v1/approvals/${encodeURIComponent(id)}`, { approve: sub === "approve" }), null, 2));
      } else {
        console.log(JSON.stringify(await adminCall(a, "GET", "/v1/approvals?status=pending"), null, 2));
      }
      return 0;
    }
    case "audit": {
      if (sub !== "verify") throw new Error(tr("Usage: {usage}", { usage: "sentinel audit verify [--file audit.jsonl]" }));
      const file = str(a.flags, "file") ?? join(load(a).data_dir, "audit.jsonl");
      const r = verifyAuditFile(resolve(file));
      if (r.ok) console.log(tr("OK: {n} record(s), hash chain intact ({file})", { n: r.records, file }));
      else console.error(tr("BROKEN at line {line}: {error} ({n} good record(s) before it)", { line: r.brokenAt, error: r.error, n: r.records }));
      return r.ok ? 0 : 2;
    }
    case "notify":
      if (sub !== "test") throw new Error(tr("Usage: {usage}", { usage: "sentinel notify test [--severity high]" }));
      return cmdNotifyTest(a);
    case "policy":
      if (sub !== "check") throw new Error(tr("Usage: {usage}", { usage: "sentinel policy check <event.json>" }));
      return cmdPolicyCheck(a);
    default: {
      for (const pkg of Object.values(MODULE_PACKAGES)) {
        const mod = await loadModule(pkg);
        if (mod?.commands?.includes(cmd) && mod.cli) {
          // A boolean flag may have swallowed the next word (e.g. "--json ."): give it back.
          for (const k of mod.booleanFlags ?? []) {
            const v = a.flags[k];
            if (typeof v === "string") {
              a.flags[k] = true;
              a._.push(v);
            }
          }
          const config = existsSync(configPath(a)) ? load(a) : undefined;
          const multi = (name: string) => {
            const out: string[] = [];
            for (let i = 0; i < argv.length; i++) {
              if (argv[i] === "--") break;
              if (argv[i] === `--${name}` && argv[i + 1] !== undefined) out.push(argv[++i]!);
              else if (argv[i]!.startsWith(`--${name}=`)) out.push(argv[i]!.slice(name.length + 3));
            }
            return out;
          };
          return mod.cli({ config, args: a._, flags: a.flags, multi, rest: a.rest ?? [], configFile: configPath(a) });
        }
      }
      console.error(tr("Unknown command: {cmd}", { cmd }) + "\n");
      console.log(tr(HELP, { version: VERSION }));
      return 1;
    }
  }
}

interface ModuleCli {
  commands?: string[];
  /** Flags that never take a value. */
  booleanFlags?: string[];
  help?: string;
  cli?: (ctx: { config?: SentinelConfig; args: string[]; flags: Args["flags"]; multi: (n: string) => string[]; rest: string[]; configFile: string }) => Promise<number>;
}

async function loadModule(pkg: string): Promise<ModuleCli | undefined> {
  try {
    return (await import(pkg)) as ModuleCli;
  } catch {
    return undefined;
  }
}

async function fullHelp(): Promise<string> {
  const parts = [tr(HELP, { version: VERSION })];
  for (const pkg of Object.values(MODULE_PACKAGES)) {
    const mod = await loadModule(pkg);
    if (mod?.help) parts.push(tr(mod.help));
  }
  return parts.join("\n");
}
