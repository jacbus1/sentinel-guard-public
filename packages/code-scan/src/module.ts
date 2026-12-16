/**
 * Code Scan as a Sentinel module: checks code agents write (through the gateway) and scans the
 * configured projects on a schedule, alerting once per new problem and once when it is fixed.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SEVERITY_RANK, severityLabel, tr, type Gateway, type SentinelConfig, type Severity } from "@sentinel-guard/core";
import { agentWriteInspector } from "./agentWrite.js";
import { parseCodeScanConfig, type CodeScanConfig } from "./config.js";
import { scanProject, type ScanOptions } from "./scan.js";
import type { CodeFinding } from "./types.js";

export interface ModuleContext {
  config: SentinelConfig;
  gateway: Pick<Gateway, "alert" | "audit"> & Partial<Pick<Gateway, "addInspector">>;
  /** For tests: replaces the network and external tools. */
  scanOptions?: ScanOptions;
}

interface Known {
  project: string;
  severity: Severity;
  title: string;
  firstSeen: string;
}

export class CodeFindingTracker {
  private known: Record<string, Known> = {};
  constructor(private file: string) {
    if (existsSync(file)) this.known = JSON.parse(readFileSync(file, "utf8")) as Record<string, Known>;
  }
  update(project: string, findings: CodeFinding[]): { added: CodeFinding[]; fixed: Known[] } {
    const now = new Date().toISOString();
    const ids = new Set(findings.map((f) => f.id));
    const added = findings.filter((f) => !this.known[f.id]);
    for (const f of added) this.known[f.id] = { project, severity: f.severity, title: f.title, firstSeen: now };
    const fixed: Known[] = [];
    for (const [id, k] of Object.entries(this.known)) {
      if (k.project === project && !ids.has(id)) {
        fixed.push(k);
        delete this.known[id];
      }
    }
    mkdirSync(join(this.file, ".."), { recursive: true });
    writeFileSync(this.file, JSON.stringify(this.known, null, 2), { mode: 0o600 });
    return { added, fixed };
  }
}

export function summarise(findings: CodeFinding[], max = 8): string {
  const lines = findings
    .slice(0, max)
    .map((f) => `[${severityLabel(f.severity)}] ${f.title} (${f.file}${f.line ? `:${f.line}` : ""})`);
  if (findings.length > max) lines.push(tr("...and {n} more. Run: sentinel code scan <folder>", { n: findings.length - max }));
  return lines.join("\n");
}

export async function scanAndReport(project: string, cfg: CodeScanConfig, tracker: CodeFindingTracker, ctx: ModuleContext, dataDir: string): Promise<void> {
  const r = await scanProject(project, {
    dependencies: cfg.dependencies,
    models: cfg.models,
    external: cfg.external_tools !== "off",
    semgrepConfig: cfg.semgrep_config,
    ignore: cfg.ignore,
    ...ctx.scanOptions,
  });
  writeFileSync(join(dataDir, `last-scan-${r.name.replace(/[^\w.-]/g, "_")}.json`), JSON.stringify({ ...r, packages: r.packages.length, at: new Date().toISOString() }, null, 2), { mode: 0o600 });
  const { added, fixed } = tracker.update(project, r.findings);
  ctx.gateway.audit.append("code_scan", { project, counts: r.counts, scanners: r.scanners, added: added.length, fixed: fixed.length, errors: r.errors });
  if (added.length) {
    const worst = added.reduce<Severity>((w, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[w] ? f.severity : w), "low");
    await ctx.gateway.alert({
      severity: worst,
      title: tr("Code Scan: {n} new problem(s) in {project}", { n: added.length, project: r.name }),
      body: summarise(added),
      source: "code-scan",
      dedupeKey: `code-scan|${project}|${added.map((f) => f.id).join(",").slice(0, 200)}`,
    });
  }
  if (fixed.length) {
    await ctx.gateway.alert({ severity: "low", title: tr("Code Scan: {n} problem(s) fixed in {project}", { n: fixed.length, project: r.name }), body: fixed.slice(0, 8).map((k) => tr("Fixed: {title}", { title: k.title })).join("\n"), source: "code-scan" });
  }
}

export async function start(ctx: ModuleContext): Promise<{ stop(): Promise<void> }> {
  const cfg = parseCodeScanConfig(ctx.config.sections.code_scan, ctx.config.baseDir);
  const dataDir = join(ctx.config.data_dir, "code-scan");
  mkdirSync(dataDir, { recursive: true });
  const tracker = new CodeFindingTracker(join(dataDir, "known-findings.json"));
  const cleanups: (() => void)[] = [];

  if (cfg.agent_writes.enabled && ctx.gateway.addInspector) {
    cleanups.push(ctx.gateway.addInspector("code-scan", agentWriteInspector(cfg.agent_writes)));
  }

  let running = false;
  const runAll = async () => {
    if (running) return;
    running = true;
    try {
      for (const p of cfg.projects) {
        try {
          await scanAndReport(p, cfg, tracker, ctx, dataDir);
        } catch (err) {
          ctx.gateway.audit.append("code_scan_error", { project: p, error: (err as Error).message });
        }
      }
    } finally {
      running = false;
    }
  };
  if (cfg.projects.length) {
    const first = setTimeout(() => void runAll(), 60_000);
    const every = setInterval(() => void runAll(), cfg.interval_hours * 3_600_000);
    first.unref?.();
    every.unref?.();
    cleanups.push(() => {
      clearTimeout(first);
      clearInterval(every);
    });
  }
  return {
    async stop() {
      for (const c of cleanups) c();
    },
  };
}
