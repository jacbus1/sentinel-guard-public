// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Runs every scanner on a folder and merges the results. */
import { basename } from "node:path";
import { SEVERITY_RANK, type Severity } from "@sentinel-guard/core";
import { checkPackages, collectPackages, type FetchLike, type Pkg } from "./deps.js";
import { detectTools, runExternal, type Runner, type Tool } from "./external.js";
import { scanModels } from "./models.js";
import { readIgnore, scanFolder } from "./scanner.js";
import type { CodeFinding } from "./types.js";

export interface ScanOptions {
  dependencies?: boolean;
  models?: boolean;
  external?: boolean;
  semgrepConfig?: string;
  ignore?: string[];
  fetch?: FetchLike;
  run?: Runner;
  /** Already-detected tools (skips detection). */
  tools?: Partial<Record<Tool, string>>;
}

export interface ScanReport {
  root: string;
  name: string;
  findings: CodeFinding[];
  packages: Pkg[];
  lockfiles: string[];
  modelFiles: string[];
  scanners: string[];
  errors: string[];
  counts: Record<Severity, number>;
}

/** Keeps one finding per problem when several scanners report the same secret on the same line. */
export function dedupe(findings: CodeFinding[]): CodeFinding[] {
  const out = new Map<string, CodeFinding>();
  for (const f of findings) {
    const key = f.kind === "secret" && f.line ? `secret|${f.file}|${f.line}` : f.kind === "dependency" ? `dep|${f.file}|${f.title.split(":")[0]}|${f.rule}` : f.id;
    const prev = out.get(key);
    if (!prev || SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev.severity]) out.set(key, f);
  }
  return [...out.values()];
}

export function countBySeverity(findings: CodeFinding[]): Record<Severity, number> {
  const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}

export const sortFindings = (f: CodeFinding[]) =>
  [...f].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0));

export async function scanProject(root: string, o: ScanOptions = {}): Promise<ScanReport> {
  const ignore = readIgnore(root, o.ignore);
  const findings: CodeFinding[] = [...scanFolder(root, ignore)];
  const scanners = ["builtin"];
  const errors: string[] = [];

  const { packages, lockfiles, errors: lockErrors } = collectPackages(root, ignore);
  errors.push(...lockErrors);

  let modelFiles: string[] = [];
  if (o.models !== false) {
    const m = scanModels(root, ignore);
    findings.push(...m.findings);
    modelFiles = m.files;
  }

  let ranOsvScanner = false;
  if (o.external === true) {
    const tools = o.tools ?? (await detectTools(o.run));
    const ext = await runExternal(root, { tools, run: o.run, semgrepConfig: o.semgrepConfig, dependencies: o.dependencies });
    findings.push(...ext.findings);
    scanners.push(...ext.ran);
    errors.push(...ext.errors);
    ranOsvScanner = ext.ran.includes("osv-scanner");
  }

  if (o.dependencies === true && packages.length && !ranOsvScanner) {
    try {
      findings.push(...(await checkPackages(packages, { fetch: o.fetch })));
      scanners.push("osv");
    } catch (err) {
      errors.push(`osv: ${(err as Error).message}`);
    }
  }

  const merged = sortFindings(dedupe(findings));
  return { root, name: basename(root), findings: merged, packages, lockfiles, modelFiles, scanners, errors, counts: countBySeverity(merged) };
}

export function failing(findings: CodeFinding[], failOn: Severity): boolean {
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
}
