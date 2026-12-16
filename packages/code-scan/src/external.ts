// Modified for the public source edition, 2026-12-16. See NOTICE.
import { childEnvironment } from "@sentinel-guard/core";
/**
 * Optional scanners. When one of these is installed, Code Scan runs it too and merges what it
 * finds: Gitleaks and TruffleHog (secrets), Semgrep (code), OSV-Scanner and Trivy
 * (dependencies, misconfigurations), ModelScan and ModelAudit (model files), Syft (SBOM).
 * All are run without a shell, with their own network use left to their defaults.
 */
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { tr, type Severity } from "@sentinel-guard/core";
import { severityOf, type OsvVuln } from "./deps.js";
import { codeFindingId, type CodeFinding } from "./types.js";

export const TOOLS = ["gitleaks", "trufflehog", "semgrep", "osv-scanner", "trivy", "modelscan", "modelaudit", "syft"] as const;
export type Tool = (typeof TOOLS)[number];

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

export type Runner = (cmd: string, args: string[], timeoutMs: number) => Promise<RunResult>;

export const defaultRunner: Runner = (cmd, args, timeoutMs) =>
  new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 256 * 1024 * 1024, windowsHide: true, env: { ...childEnvironment(), SEMGREP_SEND_METRICS: "off" } }, (err, stdout, stderr) => {
      // err.code is "ENOENT" when the program is missing, or the exit code when it ran and failed.
      const c = (err as { code?: unknown } | null)?.code;
      const code = !err ? 0 : c === "ENOENT" ? null : typeof c === "number" ? c : 1;
      resolve({ code, stdout: stdout?.toString() ?? "", stderr: stderr?.toString() ?? "" });
    });
  });

/** Which optional tools are installed. */
export async function detectTools(run: Runner = defaultRunner): Promise<Partial<Record<Tool, string>>> {
  const out: Partial<Record<Tool, string>> = {};
  await Promise.all(
    TOOLS.map(async (t) => {
      const r = await run(t, t === "gitleaks" || t === "syft" ? ["version"] : ["--version"], 20_000);
      if (r.code === null) return;
      const v = (r.stdout + r.stderr).match(/\d+\.\d+(?:\.\d+)?/)?.[0];
      if (r.code === 0 || v) out[t] = v ?? "installed";
    }),
  );
  return out;
}

const relPath = (root: string, p: string) => (isAbsolute(p) ? relative(root, p) : p).split(sep).join("/").replace(/^\.\//, "");

const SEV: Record<string, Severity> = {
  CRITICAL: "critical", HIGH: "high", ERROR: "high", MEDIUM: "medium", MODERATE: "medium", WARNING: "medium", LOW: "low", INFO: "low", UNKNOWN: "medium",
};
const sev = (s: unknown, d: Severity = "medium"): Severity => SEV[String(s ?? "").toUpperCase()] ?? d;

// ---------- parsers (exported for tests)

export function parseGitleaks(json: string, root: string): CodeFinding[] {
  const arr = JSON.parse(json || "[]") as { RuleID?: string; Description?: string; File?: string; StartLine?: number }[];
  return arr.map((x) => {
    const file = relPath(root, x.File ?? "");
    return {
      id: codeFindingId(`gitleaks.${x.RuleID}`, file, x.StartLine ?? ""),
      kind: "secret",
      rule: `gitleaks.${x.RuleID}`,
      severity: "critical",
      title: tr("Secret in code: {kind}", { kind: x.Description ?? x.RuleID }),
      file,
      line: x.StartLine,
      fix: tr("Remove it, rotate the key now, and load it from an environment variable or secret store."),
      source: "gitleaks",
    } satisfies CodeFinding;
  });
}

export function parseTrufflehog(ndjson: string, root: string): CodeFinding[] {
  const out: CodeFinding[] = [];
  for (const line of ndjson.split(/\r?\n/)) {
    if (!line.trim().startsWith("{")) continue;
    let x: { DetectorName?: string; Verified?: boolean; SourceMetadata?: { Data?: { Filesystem?: { file?: string; line?: number } } } };
    try {
      x = JSON.parse(line);
    } catch {
      continue;
    }
    if (!x.DetectorName) continue;
    const fs = x.SourceMetadata?.Data?.Filesystem;
    const file = relPath(root, fs?.file ?? "");
    out.push({
      id: codeFindingId(`trufflehog.${x.DetectorName}`, file, fs?.line ?? ""),
      kind: "secret",
      rule: `trufflehog.${x.DetectorName}`,
      severity: x.Verified ? "critical" : "high",
      title: x.Verified ? tr("Live (verified) {kind} secret in code", { kind: x.DetectorName }) : tr("{kind} secret in code", { kind: x.DetectorName }),
      file,
      line: fs?.line,
      fix: x.Verified ? tr("This key works right now: revoke it immediately, then remove it from the code.") : tr("Check whether it is real; if so, revoke it and remove it from the code."),
      source: "trufflehog",
    });
  }
  return out;
}

export function parseSemgrep(json: string, root: string): CodeFinding[] {
  const j = JSON.parse(json || "{}") as { results?: { check_id: string; path: string; start?: { line?: number }; extra?: { severity?: string; message?: string; lines?: string } }[] };
  return (j.results ?? []).map((r) => {
    const file = relPath(root, r.path);
    const rule = r.check_id.split(".").pop() ?? r.check_id;
    return {
      id: codeFindingId(`semgrep.${r.check_id}`, file, r.start?.line ?? ""),
      kind: "code",
      rule: `semgrep.${rule}`,
      severity: sev(r.extra?.severity),
      title: (r.extra?.message ?? rule).split("\n")[0]!.slice(0, 200),
      file,
      line: r.start?.line,
      fix: tr("See the Semgrep rule for the safe pattern."),
      source: "semgrep",
    } satisfies CodeFinding;
  });
}

export function parseOsvScanner(json: string, root: string): CodeFinding[] {
  const j = JSON.parse(json || "{}") as {
    results?: { source?: { path?: string }; packages?: { package: { name: string; version: string; ecosystem: string }; vulnerabilities?: OsvVuln[] }[] }[];
  };
  const out: CodeFinding[] = [];
  for (const r of j.results ?? []) {
    const file = relPath(root, r.source?.path ?? "");
    for (const p of r.packages ?? []) {
      for (const v of p.vulnerabilities ?? []) {
        const fixed = new Set<string>();
        for (const a of v.affected ?? []) for (const rg of a.ranges ?? []) for (const e of rg.events ?? []) if (e.fixed) fixed.add(e.fixed);
        out.push({
          id: codeFindingId(v.id, file, `${p.package.name}@${p.package.version}`),
          kind: "dependency",
          rule: v.id,
          severity: severityOf(v),
          title: `${p.package.name} ${p.package.version}: ${v.summary ?? tr("known vulnerability")} (${v.id})`,
          file,
          fix: fixed.size ? tr("Upgrade {pkg} to {versions} or later.", { pkg: p.package.name, versions: [...fixed].join(tr(" or ")) }) : tr("Check {url} for a fix.", { url: `https://osv.dev/vulnerability/${v.id}` }),
          source: "osv-scanner",
        });
      }
    }
  }
  return out;
}

export function parseTrivy(json: string, root: string): CodeFinding[] {
  type R = {
    Target: string;
    Vulnerabilities?: { VulnerabilityID: string; PkgName: string; InstalledVersion: string; FixedVersion?: string; Severity?: string; Title?: string }[];
    Misconfigurations?: { ID: string; Title?: string; Severity?: string; Resolution?: string; CauseMetadata?: { StartLine?: number } }[];
    Secrets?: { RuleID: string; Title?: string; Severity?: string; StartLine?: number }[];
  };
  const j = JSON.parse(json || "{}") as { Results?: R[] };
  const out: CodeFinding[] = [];
  for (const r of j.Results ?? []) {
    const file = relPath(root, r.Target);
    for (const v of r.Vulnerabilities ?? []) {
      out.push({
        id: codeFindingId(v.VulnerabilityID, file, `${v.PkgName}@${v.InstalledVersion}`),
        kind: "dependency",
        rule: v.VulnerabilityID,
        severity: sev(v.Severity),
        title: `${v.PkgName} ${v.InstalledVersion}: ${v.Title ?? tr("known vulnerability")} (${v.VulnerabilityID})`,
        file,
        fix: v.FixedVersion ? tr("Upgrade {pkg} to {version}.", { pkg: v.PkgName, version: v.FixedVersion }) : tr("No fixed version yet; check the advisory for workarounds."),
        source: "trivy",
      });
    }
    for (const m of r.Misconfigurations ?? []) {
      out.push({
        id: codeFindingId(`trivy.${m.ID}`, file, m.CauseMetadata?.StartLine ?? ""),
        kind: "config",
        rule: `trivy.${m.ID}`,
        severity: sev(m.Severity),
        title: m.Title ?? m.ID,
        file,
        line: m.CauseMetadata?.StartLine,
        fix: m.Resolution,
        source: "trivy",
      });
    }
    for (const s of r.Secrets ?? []) {
      out.push({
        id: codeFindingId(`trivy.${s.RuleID}`, file, s.StartLine ?? ""),
        kind: "secret",
        rule: `trivy.${s.RuleID}`,
        severity: sev(s.Severity, "high"),
        title: tr("Secret in code: {kind}", { kind: s.Title ?? s.RuleID }),
        file,
        line: s.StartLine,
        fix: tr("Remove it, rotate it, and load it from an environment variable or secret store."),
        source: "trivy",
      });
    }
  }
  return out;
}

export function parseModelscan(json: string, root: string): CodeFinding[] {
  const j = JSON.parse(json || "{}") as { issues?: { description?: string; operator?: string; module?: string; source?: string; severity?: string }[] };
  return (j.issues ?? []).map((i) => {
    const file = relPath(root, (i.source ?? "").split(":")[0]!);
    const ref = [i.module, i.operator].filter(Boolean).join(".");
    return {
      id: codeFindingId("modelscan", file, ref),
      kind: "model",
      rule: "modelscan.unsafe-operator",
      severity: sev(i.severity, "high"),
      title: ref ? tr("Model file uses an unsafe operation: {ref}", { ref }) : tr("Model file uses an unsafe operation"),
      file,
      fix: tr("Do not load this model; get it as .safetensors from a source you trust."),
      source: "modelscan",
    } satisfies CodeFinding;
  });
}

export function parseModelaudit(json: string, root: string): CodeFinding[] {
  const j = JSON.parse(json || "{}") as { issues?: { message?: string; severity?: string; location?: string }[] };
  return (j.issues ?? [])
    .filter((i) => !/^(?:info|debug)$/i.test(i.severity ?? ""))
    .map((i) => {
      const file = relPath(root, (i.location ?? "").split(/\s|:/)[0]!);
      const s = String(i.severity ?? "").toLowerCase();
      return {
        id: codeFindingId("modelaudit", file, (i.message ?? "").slice(0, 80)),
        kind: "model",
        rule: "modelaudit.issue",
        severity: s === "critical" || s === "error" ? "critical" : s === "warning" ? "medium" : sev(s),
        title: tr("Model file: {issue}", { issue: (i.message ?? "issue").slice(0, 200) }),
        file,
        fix: tr("Do not load this model until the issue is understood."),
        source: "modelaudit",
      } satisfies CodeFinding;
    });
}

// ---------- running

export interface ExternalOptions {
  tools: Partial<Record<Tool, string>>;
  run?: Runner;
  semgrepConfig?: string;
  /** Skip dependency tools (osv-scanner, trivy vuln) when dependency checks are off. */
  dependencies?: boolean;
  timeoutMs?: number;
}

export async function runExternal(root: string, o: ExternalOptions): Promise<{ findings: CodeFinding[]; ran: string[]; errors: string[] }> {
  const run = o.run ?? defaultRunner;
  const t = o.timeoutMs ?? 10 * 60_000;
  const findings: CodeFinding[] = [];
  const ran: string[] = [];
  const errors: string[] = [];
  const tmp = mkdtempSync(join(tmpdir(), "sentinel-cs-"));
  const attempt = async (tool: Tool, fn: () => Promise<CodeFinding[]>) => {
    if (!o.tools[tool]) return;
    try {
      findings.push(...(await fn()));
      ran.push(tool);
    } catch (err) {
      errors.push(`${tool}: ${(err as Error).message.split("\n")[0]}`);
    }
  };
  try {
    await attempt("gitleaks", async () => {
      const report = join(tmp, "gitleaks.json");
      const r = await run("gitleaks", ["detect", "--no-git", "--source", root, "--report-format", "json", "--report-path", report, "--exit-code", "0", "--no-banner", "--redact"], t);
      if (r.code !== 0) throw new Error(r.stderr.trim() || `exit ${r.code}`);
      return parseGitleaks(readFileSync(report, "utf8"), root);
    });
    await attempt("trufflehog", async () => {
      const r = await run("trufflehog", ["filesystem", root, "--json", "--no-update"], t);
      if (r.code !== 0 && r.code !== 183) throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`);
      return parseTrufflehog(r.stdout, root);
    });
    await attempt("semgrep", async () => {
      const r = await run("semgrep", ["scan", "--config", o.semgrepConfig ?? "p/default", "--json", "--quiet", "--metrics", "off", root], t);
      if (r.code !== 0 && r.code !== 1) throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`);
      return parseSemgrep(r.stdout, root);
    });
    if (o.dependencies !== false) {
      await attempt("osv-scanner", async () => {
        let r = await run("osv-scanner", ["scan", "source", "-r", "--format", "json", root], t);
        if (r.code !== 0 && r.code !== 1) r = await run("osv-scanner", ["--format", "json", "-r", root], t);
        if (r.code !== 0 && r.code !== 1) throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`);
        return parseOsvScanner(r.stdout, root);
      });
    }
    await attempt("trivy", async () => {
      const scanners = o.dependencies === false ? "misconfig,secret" : "vuln,misconfig,secret";
      const r = await run("trivy", ["fs", "--scanners", scanners, "--format", "json", "--quiet", root], t);
      if (r.code !== 0) throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`);
      return parseTrivy(r.stdout, root);
    });
    await attempt("modelscan", async () => {
      const report = join(tmp, "modelscan.json");
      const r = await run("modelscan", ["--path", root, "--reporting-format", "json", "--output-file", report], t);
      if (r.code === null) throw new Error("not found");
      try {
        return parseModelscan(readFileSync(report, "utf8"), root);
      } catch {
        throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`);
      }
    });
    await attempt("modelaudit", async () => {
      const r = await run("modelaudit", ["scan", root, "--format", "json"], t);
      if (r.code === null) throw new Error("not found");
      return parseModelaudit(r.stdout, root);
    });
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  return { findings, ran, errors };
}

/** Runs Syft for a CycloneDX SBOM when it is installed. */
export async function syftSbom(root: string, run: Runner = defaultRunner): Promise<string | undefined> {
  const r = await run("syft", ["scan", `dir:${root}`, "-o", "cyclonedx-json", "-q"], 10 * 60_000);
  return r.code === 0 && r.stdout.trim().startsWith("{") ? r.stdout : undefined;
}
