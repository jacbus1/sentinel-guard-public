/** Host Guard commands, reached through the main `sentinel` command. */
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { plural, severityLabel, tr, type SentinelConfig, type Severity } from "@sentinel-guard/core";
import { AssetRegistry, verificationSteps } from "./assets.js";
import { Blocker } from "./blocker.js";
import { parseHostGuardConfig } from "./config.js";
import { FileIntegrity } from "./fim.js";
import { scanLocal } from "./localScan.js";
import { Detector, parseLine } from "./logs.js";
import type { Finding } from "./types.js";
import { checkWebsite } from "./website.js";
import "./i18n/zh-Hant.js";

export const commands = ["scan", "assets", "site", "logs", "blocks", "fim"];
export const booleanFlags = ["json"];

export { help } from "./help.js";

const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function formatFindings(findings: Finding[]): string {
  if (!findings.length) return tr("No problems found.");
  return [...findings]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
    .map((f) => `[${severityLabel(f.severity)}] ${f.title}\n    ${f.detail ? `${f.detail}\n    ` : ""}${tr("Fix: {fix}", { fix: f.fix ?? "-" })}\n    ${tr("Where: {target}", { target: f.target })}`)
    .join("\n\n");
}

export interface CliContext {
  config?: SentinelConfig;
  args: string[];
  flags: Record<string, string | boolean>;
  /** Every value given for a repeated flag, e.g. --project a --project b. */
  multi: (name: string) => string[];
}

export async function cli(ctx: CliContext): Promise<number> {
  const [cmd, sub, arg] = ctx.args;
  const cfg = parseHostGuardConfig(ctx.config?.sections.host_guard, ctx.config?.baseDir ?? process.cwd());
  const dataDir = join(ctx.config?.data_dir ?? resolve("sentinel-data"), "host-guard");

  switch (cmd) {
    case "scan": {
      const extra = ctx.multi("project").map((p) => resolve(p));
      const r = await scanLocal({ projects: [...cfg.projects, ...extra], allowed_exposed_ports: cfg.allowed_exposed_ports, probe: cfg.probe_local_services });
      if (ctx.flags.json === true) console.log(JSON.stringify(r, null, 2));
      else {
        console.log(tr("Listening ports: {list}", { list: r.ports.map((p) => `${p.address}:${p.port}${p.process ? ` (${p.process})` : ""}`).join(", ") || tr("none found") }));
        if (r.docker === undefined) console.log(tr("Docker: not running or not installed"));
        console.log("");
        console.log(formatFindings(r.findings));
      }
      return r.findings.some((f) => f.severity === "critical" || f.severity === "high") ? 3 : 0;
    }
    case "assets": {
      const reg = new AssetRegistry(join(dataDir, "assets.json"));
      if (sub === "add" && arg) {
        const a = reg.add(arg);
        console.log(a.verified ? tr("Added {url} (this machine, verified).", { url: a.url }) : `${tr("Added {url} (id {id}).", { url: a.url, id: a.id })}\n${verificationSteps(a)}`);
        return 0;
      }
      if (sub === "verify" && arg) {
        const r = await reg.verify(arg);
        console.log(r.message);
        if (!r.ok && r.asset) console.log(verificationSteps(r.asset));
        return r.ok ? 0 : 1;
      }
      if (sub === "remove" && arg) {
        console.log(reg.remove(arg) ? tr("Removed.") : tr("No such asset."));
        return 0;
      }
      const list = reg.list();
      if (!list.length) console.log(tr("No websites registered. Add one: sentinel assets add https://example.com"));
      for (const a of list) console.log(`${a.id}  ${a.url}  ${a.verified ? tr("verified ({method})", { method: a.method }) : tr("not verified")}`);
      return 0;
    }
    case "site": {
      if (sub !== "check" || !arg) throw new Error(tr("Usage: sentinel site check <id|url>"));
      const reg = new AssetRegistry(join(dataDir, "assets.json"));
      const a = reg.get(arg) ?? reg.get(new URL(/^https?:/.test(arg) ? arg : `https://${arg}`).origin);
      if (!a) throw new Error(tr("Add the site first: sentinel assets add {site}", { site: arg }));
      if (!a.verified) {
        console.log(`${tr("{url} is not verified yet.", { url: a.url })}\n${verificationSteps(a)}`);
        return 1;
      }
      const r = await checkWebsite(a);
      console.log(`${a.url}: ${r.up ? tr("up (HTTP {status}, {ms} ms)", { status: r.status, ms: r.ms }) : tr("DOWN")}\n`);
      console.log(formatFindings(r.findings));
      return 0;
    }
    case "logs": {
      if (sub !== "check" || !arg) throw new Error(tr("Usage: sentinel logs check <file>"));
      const file = resolve(arg);
      if (!existsSync(file)) throw new Error(tr("No such file: {file}", { file }));
      const det = new Detector(cfg.detection);
      let n = 0;
      const perRule = new Map<string, number>();
      for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
        const e = parseLine(line, file);
        if (!e) continue;
        for (const d of det.inspect(e)) {
          n++;
          perRule.set(d.rule, (perRule.get(d.rule) ?? 0) + 1);
          if (n <= 50) console.log(`[${severityLabel(d.severity)}] ${d.title}${d.block ? tr(" (would block)") : ""}\n    ${d.detail}`);
        }
      }
      console.log(`\n${tr("{n} detection(s)", { n })}${n > 50 ? tr(" (first 50 shown)") : ""}. ${[...perRule].map(([k, v]) => `${k}: ${v}`).join(", ")}`);
      return 0;
    }
    case "blocks": {
      const b = new Blocker(join(dataDir, "blocks.json"), cfg.blocking);
      if (sub === "unblock" && arg) {
        console.log((await b.unblock(arg)) ? tr("Unblocked {ip}.", { ip: arg }) : tr("Could not unblock {ip} (not blocked, or the firewall command failed).", { ip: arg }));
        return 0;
      }
      const list = b.list();
      console.log(tr("Blocking mode: {mode} (backend {backend})", { mode: b.mode, backend: b.backend }));
      if (!list.length) console.log(tr("No active blocks."));
      for (const e of list) console.log(`${e.ip}  ${tr("until {time}", { time: e.expiresAt })}  ${e.applied ? "" : tr("(dry run) ")}${e.reason}`);
      return 0;
    }
    case "fim": {
      if (!cfg.integrity.paths.length) throw new Error(tr("Add files or folders to host_guard.integrity.paths in sentinel.yaml first."));
      const fim = new FileIntegrity(join(dataDir, "integrity.json"), cfg.integrity.paths);
      if (sub === "baseline") {
        console.log(tr("Recorded {n} file(s).", { n: fim.baseline() }));
        return 0;
      }
      const changes = fim.check();
      console.log(changes.length ? changes.map((c) => `${tr(c.change)}: ${c.path}`).join("\n") : tr("No changes."));
      return changes.length ? 3 : 0;
    }
  }
  throw new Error(tr("Unknown Host Guard command: {cmd}", { cmd }));
}
