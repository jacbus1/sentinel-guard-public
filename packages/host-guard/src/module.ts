/**
 * Host Guard as a Sentinel module: started by `sentinel start` when modules.host_guard is on.
 * Runs the localhost scan, website checks, log detection with IP blocking and file integrity
 * checks on their schedules, and reports through the core's alerts and audit log.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tr, type Alert, type Gateway, type SentinelConfig, type Severity } from "@sentinel-guard/core";
import { AssetRegistry } from "./assets.js";
import { Blocker } from "./blocker.js";
import { parseHostGuardConfig, type HostGuardConfig } from "./config.js";
import { FileIntegrity } from "./fim.js";
import { scanLocal } from "./localScan.js";
import { Detector, FileTailer, parseLine, type Detection } from "./logs.js";
import type { Finding } from "./types.js";
import { checkWebsite } from "./website.js";

export interface ModuleContext {
  config: SentinelConfig;
  gateway: Pick<Gateway, "alert" | "audit">;
}

interface Known {
  scope: string;
  severity: Severity;
  title: string;
  firstSeen: string;
  lastSeen: string;
}

/** Remembers findings so each problem alerts once when found and once when fixed. */
export class FindingTracker {
  private known: Record<string, Known> = {};

  constructor(private file: string) {
    if (existsSync(file)) this.known = JSON.parse(readFileSync(file, "utf8")) as Record<string, Known>;
  }

  update(scope: string, findings: Finding[]): { added: Finding[]; fixed: Known[] } {
    const now = new Date().toISOString();
    const added: Finding[] = [];
    const ids = new Set(findings.map((f) => f.id));
    for (const f of findings) {
      const k = this.known[f.id];
      if (k) k.lastSeen = now;
      else {
        this.known[f.id] = { scope, severity: f.severity, title: f.title, firstSeen: now, lastSeen: now };
        added.push(f);
      }
    }
    const fixed: Known[] = [];
    for (const [id, k] of Object.entries(this.known)) {
      if (k.scope === scope && !ids.has(id)) {
        fixed.push(k);
        delete this.known[id];
      }
    }
    mkdirSync(join(this.file, ".."), { recursive: true });
    writeFileSync(this.file, JSON.stringify(this.known, null, 2), { mode: 0o600 });
    return { added, fixed };
  }

  all(): Record<string, Known> {
    return { ...this.known };
  }
}

function findingAlert(f: Finding): Alert {
  return {
    severity: f.severity,
    title: f.title,
    body: [f.detail, f.fix ? tr("Fix: {fix}", { fix: f.fix }) : undefined, `${tr("Where: {target}", { target: f.target })}`].filter(Boolean).join("\n"),
    source: "host-guard",
    dedupeKey: `finding|${f.id}`,
  };
}

export async function start(ctx: ModuleContext): Promise<{ stop(): Promise<void> }> {
  const cfg: HostGuardConfig = parseHostGuardConfig(ctx.config.sections.host_guard, ctx.config.baseDir);
  const dir = join(ctx.config.data_dir, "host-guard");
  mkdirSync(dir, { recursive: true });
  const g = ctx.gateway;
  const tracker = new FindingTracker(join(dir, "findings.json"));
  const blocker = new Blocker(join(dir, "blocks.json"), cfg.blocking);
  const detector = new Detector(cfg.detection);
  const timers: NodeJS.Timeout[] = [];
  const tailers: FileTailer[] = [];
  const every = (minutes: number, fn: () => Promise<void>, firstDelayMs: number) => {
    const wrapped = () => void fn().catch((e: Error) => g.audit.append("host_guard_error", { error: e.message }));
    const first = setTimeout(wrapped, firstDelayMs);
    first.unref();
    const t = setInterval(wrapped, minutes * 60_000);
    t.unref();
    timers.push(first, t);
  };
  const report = async (scope: string, findings: Finding[]) => {
    const { added, fixed } = tracker.update(scope, findings);
    for (const f of added) await g.alert(findingAlert(f));
    for (const k of fixed) await g.alert({ severity: "low", title: tr("Fixed: {title}", { title: k.title }), source: "host-guard" });
  };

  // 1. Localhost scan.
  every(
    cfg.scan_interval_minutes,
    async () => {
      const r = await scanLocal({ projects: cfg.projects, allowed_exposed_ports: cfg.allowed_exposed_ports, probe: cfg.probe_local_services });
      writeFileSync(join(dir, "last-scan.json"), JSON.stringify(r, null, 2), { mode: 0o600 });
      g.audit.append("host_guard_scan", { ports: r.ports.length, findings: r.findings.length });
      await report("local", r.findings);
    },
    3000,
  );

  // 2. Verified websites.
  every(
    cfg.websites_interval_minutes,
    async () => {
      const fresh = new AssetRegistry(join(dir, "assets.json")); // pick up assets added from the CLI
      for (const a of fresh.list().filter((x) => x.verified)) {
        const r = await checkWebsite(a).catch((e: Error) => ({ url: a.url, up: false, findings: [] as Finding[], error: e.message }));
        await report(`site:${a.url}`, r.findings);
      }
    },
    10_000,
  );

  // 3. Logs -> detections -> blocking.
  const onDetection = async (d: Detection) => {
    let outcome = "";
    if (d.block && d.ip) {
      const b = await blocker.block(d.ip, `${d.rule}: ${d.title}`);
      outcome =
        b.status === "blocked"
          ? tr("Blocked {ip} until {time}.", { ip: d.ip, time: b.entry!.expiresAt })
          : b.status === "would_block"
            ? tr("Dry run: would block {ip} (set host_guard.blocking.mode: enforce to block).", { ip: d.ip })
            : b.status === "already"
              ? tr("{ip} is already blocked.", { ip: d.ip })
              : b.status === "off"
                ? ""
                : tr("Not blocked: {reason}.", { reason: tr(b.detail ?? "") });
    }
    g.audit.append("host_guard_detection", { ...d, outcome });
    await g.alert({
      severity: d.severity,
      title: d.title,
      body: [d.detail, outcome].filter(Boolean).join("\n"),
      source: "host-guard",
      dedupeKey: `detect|${d.rule}|${d.ip ?? ""}`,
    });
  };
  for (const l of cfg.logs) {
    const t = new FileTailer(l.path, (line) => {
      const e = parseLine(line, l.path);
      if (!e) return;
      for (const d of detector.inspect(e)) void onDetection(d);
    }, { fromStart: l.from_start });
    t.start();
    tailers.push(t);
  }
  if (blocker.mode !== "off") {
    await blocker.sweep();
    blocker.startSweeper(60_000, (ips) => g.audit.append("host_guard_unblock", { ips }));
  }

  // 4. File integrity.
  if (cfg.integrity.paths.length) {
    const fim = new FileIntegrity(join(dir, "integrity.json"), cfg.integrity.paths);
    every(
      cfg.integrity.interval_minutes,
      async () => {
        const changes = fim.check();
        if (!changes.length) return;
        g.audit.append("host_guard_integrity", { changes });
        await g.alert({
          severity: "high",
          title: tr("{n} watched file(s) changed", { n: changes.length }),
          body: changes.slice(0, 20).map((c) => `${tr(c.change)}: ${c.path}`).join("\n") + (changes.length > 20 ? `\n${tr("...and {n} more", { n: changes.length - 20 })}` : ""),
          source: "host-guard",
        });
      },
      5000,
    );
  }

  console.log(
    `               ${tr("localhost scan every {min} min, {logs} log file(s), blocking {mode}", { min: cfg.scan_interval_minutes, logs: cfg.logs.length, mode: blocker.mode })}${cfg.integrity.paths.length ? tr(", {n} watched path(s)", { n: cfg.integrity.paths.length }) : ""}`,
  );

  return {
    async stop() {
      for (const t of timers) clearTimeout(t);
      for (const t of tailers) t.stop();
      blocker.stop();
    },
  };
}
