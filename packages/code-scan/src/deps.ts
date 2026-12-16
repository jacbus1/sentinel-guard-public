/**
 * Vulnerable dependencies: reads lock files and asks the free OSV database (osv.dev) about each
 * exact package version. Only package names, versions and ecosystems are sent, never code.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { tr, type Severity } from "@sentinel-guard/core";
import { listFiles } from "./scanner.js";
import { codeFindingId, type CodeFinding } from "./types.js";

export type Ecosystem = "npm" | "PyPI" | "Go" | "crates.io" | "RubyGems" | "Packagist";

export interface Pkg {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  /** Lock file it came from, relative to the scanned folder. */
  file: string;
}

const LOCKFILES: Record<string, (text: string, file: string) => Pkg[]> = {
  "package-lock.json": parsePackageLock,
  "npm-shrinkwrap.json": parsePackageLock,
  "yarn.lock": parseYarnLock,
  "pnpm-lock.yaml": parsePnpmLock,
  "requirements.txt": parseRequirements,
  "poetry.lock": (t, f) => parseTomlPackages(t, f, "PyPI"),
  "uv.lock": (t, f) => parseTomlPackages(t, f, "PyPI"),
  "Pipfile.lock": parsePipfileLock,
  "Cargo.lock": (t, f) => parseTomlPackages(t, f, "crates.io"),
  "go.sum": parseGoSum,
  "Gemfile.lock": parseGemfileLock,
  "composer.lock": parseComposerLock,
};

function parserFor(name: string): ((text: string, file: string) => Pkg[]) | undefined {
  if (/^requirements[\w.-]*\.txt$/i.test(name)) return parseRequirements;
  return LOCKFILES[name];
}

export function parsePackageLock(text: string, file: string): Pkg[] {
  const j = JSON.parse(text) as { packages?: Record<string, { version?: string; link?: boolean }>; dependencies?: Record<string, unknown> };
  const out: Pkg[] = [];
  if (j.packages) {
    for (const [key, v] of Object.entries(j.packages)) {
      if (!key || v.link || !v.version) continue;
      const i = key.lastIndexOf("node_modules/");
      if (i < 0) continue;
      out.push({ name: key.slice(i + "node_modules/".length), version: v.version, ecosystem: "npm", file });
    }
  } else if (j.dependencies) {
    const walk = (deps: Record<string, unknown>) => {
      for (const [name, raw] of Object.entries(deps)) {
        const v = raw as { version?: string; dependencies?: Record<string, unknown> };
        if (v.version && !v.version.includes(":")) out.push({ name, version: v.version, ecosystem: "npm", file });
        if (v.dependencies) walk(v.dependencies);
      }
    };
    walk(j.dependencies);
  }
  return out;
}

export function parseYarnLock(text: string, file: string): Pkg[] {
  const out: Pkg[] = [];
  let name: string | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith(" ") && line.trim().endsWith(":") && !line.startsWith("#")) {
      const first = line.split(",")[0]!.replace(/^"|":?$|:$/g, "").trim();
      const at = first.indexOf("@", 1);
      name = at > 0 ? first.slice(0, at) : undefined;
      if (name === "__metadata") name = undefined;
      continue;
    }
    const m = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
    if (m && name) {
      out.push({ name, version: m[1]!, ecosystem: "npm", file });
      name = undefined;
    }
  }
  return out;
}

export function parsePnpmLock(text: string, file: string): Pkg[] {
  const out: Pkg[] = [];
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) inPackages = line.startsWith("packages:");
    if (!inPackages) continue;
    const m = /^ {2}'?\/?((?:@[^/@\s]+\/)?[^@\s/'][^@\s']*)@(\d[^(:'\s]*)/.exec(line);
    if (m) out.push({ name: m[1]!, version: m[2]!, ecosystem: "npm", file });
  }
  return out;
}

export function parseRequirements(text: string, file: string): Pkg[] {
  const out: Pkg[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.split("#")[0]!.trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!-]+)/.exec(line);
    if (m) out.push({ name: m[1]!.toLowerCase(), version: m[2]!, ecosystem: "PyPI", file });
  }
  return out;
}

export function parseTomlPackages(text: string, file: string, ecosystem: Ecosystem): Pkg[] {
  const out: Pkg[] = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    // Cargo: skip crates that live in the workspace (no source).
    if (ecosystem === "crates.io" && !/^source\s*=/m.test(block)) continue;
    if (name && version) out.push({ name, version, ecosystem, file });
  }
  return out;
}

export function parsePipfileLock(text: string, file: string): Pkg[] {
  const j = JSON.parse(text) as Record<string, Record<string, { version?: string }>>;
  const out: Pkg[] = [];
  for (const section of ["default", "develop"]) {
    for (const [name, v] of Object.entries(j[section] ?? {})) {
      const version = v.version?.replace(/^==/, "");
      if (version) out.push({ name: name.toLowerCase(), version, ecosystem: "PyPI", file });
    }
  }
  return out;
}

export function parseGoSum(text: string, file: string): Pkg[] {
  const seen = new Set<string>();
  const out: Pkg[] = [];
  for (const line of text.split(/\r?\n/)) {
    const [name, ver] = line.trim().split(/\s+/);
    if (!name || !ver) continue;
    const version = ver.replace(/\/go\.mod$/, "").replace(/^v/, "").replace(/\+incompatible$/, "");
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name, version, ecosystem: "Go", file });
  }
  return out;
}

export function parseGemfileLock(text: string, file: string): Pkg[] {
  const out: Pkg[] = [];
  let inSpecs = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) inSpecs = false;
    if (/^ {2}specs:/.test(line)) {
      inSpecs = true;
      continue;
    }
    const m = inSpecs ? /^ {4}([A-Za-z0-9_.-]+) \(([^)-][^)]*?)(?:-[a-z0-9_-]+)?\)$/.exec(line) : null;
    if (m) out.push({ name: m[1]!, version: m[2]!, ecosystem: "RubyGems", file });
  }
  return out;
}

export function parseComposerLock(text: string, file: string): Pkg[] {
  const j = JSON.parse(text) as { packages?: { name: string; version: string }[]; "packages-dev"?: { name: string; version: string }[] };
  return [...(j.packages ?? []), ...(j["packages-dev"] ?? [])]
    .filter((p) => p.name && p.version && !p.version.startsWith("dev-"))
    .map((p) => ({ name: p.name, version: p.version.replace(/^v/, ""), ecosystem: "Packagist" as const, file }));
}

/** Finds lock files under root and reads the exact package versions in them. */
export function collectPackages(root: string, ignore: RegExp[] = []): { packages: Pkg[]; lockfiles: string[]; errors: string[] } {
  const packages: Pkg[] = [];
  const lockfiles: string[] = [];
  const errors: string[] = [];
  // listFiles skips lock files for the text scan, so look for them with a separate walk.
  for (const rel of listFiles(root, ignore, 50_000, true)) {
    const parse = parserFor(rel.split("/").pop()!);
    if (!parse) continue;
    try {
      packages.push(...parse(readFileSync(join(root, rel), "utf8"), rel));
      lockfiles.push(rel);
    } catch (err) {
      errors.push(`${rel}: ${(err as Error).message}`);
    }
  }
  return { packages, lockfiles, errors };
}

// ---- CVSS v3 base score, so advisories without a severity label still get one.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
} as const;

export function cvss3Score(vector: string): number | undefined {
  const m = Object.fromEntries(vector.split("/").slice(1).map((p) => p.split(":") as [string, string]));
  if (!/^CVSS:3/.test(vector) || !m.AV || !m.AC || !m.PR || !m.UI || !m.S || !m.C || !m.I || !m.A) return undefined;
  const changed = m.S === "C";
  const pr = m.PR === "N" ? 0.85 : m.PR === "L" ? (changed ? 0.68 : 0.62) : m.PR === "H" ? (changed ? 0.5 : 0.27) : NaN;
  const c = W.C[m.C as "H"], i = W.C[m.I as "H"], a = W.C[m.A as "H"];
  const av = W.AV[m.AV as "N"], ac = W.AC[m.AC as "L"], ui = W.UI[m.UI as "N"];
  if ([pr, c, i, a, av, ac, ui].some((x) => x === undefined || Number.isNaN(x))) return undefined;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploit = 8.22 * av * ac * pr * ui;
  const raw = changed ? Math.min(1.08 * (impact + exploit), 10) : Math.min(impact + exploit, 10);
  return Math.ceil(raw * 10 - 1e-9) / 10;
}

function scoreToSeverity(s: number): Severity {
  return s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : "low";
}

export interface OsvVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { events?: Record<string, string>[] }[]; database_specific?: { severity?: string } }[];
}

export function severityOf(v: OsvVuln): Severity {
  if (v.id.startsWith("MAL-")) return "critical"; // known malicious package
  const label = (v.database_specific?.severity ?? v.affected?.find((a) => a.database_specific?.severity)?.database_specific?.severity ?? "").toUpperCase();
  if (label === "CRITICAL") return "critical";
  if (label === "HIGH") return "high";
  if (label === "MODERATE" || label === "MEDIUM") return "medium";
  if (label === "LOW") return "low";
  for (const s of v.severity ?? []) {
    const n = s.type.startsWith("CVSS_V3") ? cvss3Score(s.score) : undefined;
    if (n !== undefined) return scoreToSeverity(n);
  }
  return "medium";
}

function fixedVersions(v: OsvVuln, pkg: Pkg): string[] {
  const out = new Set<string>();
  for (const a of v.affected ?? []) {
    if (a.package?.name && a.package.name.toLowerCase() !== pkg.name.toLowerCase()) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) out.add(e.fixed);
  }
  return [...out];
}

export type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

export interface OsvOptions {
  fetch?: FetchLike;
  api?: string;
  /** Most advisories to look up in detail per scan. */
  maxDetails?: number;
}

/** Asks OSV about every package and returns one finding per vulnerable package version and advisory. */
export async function checkPackages(pkgs: Pkg[], o: OsvOptions = {}): Promise<CodeFinding[]> {
  const f = o.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const api = (o.api ?? "https://api.osv.dev").replace(/\/$/, "");
  const unique = new Map<string, Pkg>();
  for (const p of pkgs) unique.set(`${p.ecosystem}|${p.name}|${p.version}|${p.file}`, p);
  const list = [...unique.values()];
  const hits: { pkg: Pkg; ids: string[] }[] = [];
  for (let i = 0; i < list.length; i += 1000) {
    const chunk = list.slice(i, i + 1000);
    const res = await f(`${api}/v1/querybatch`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`OSV query failed (HTTP ${res.status})`);
    const body = (await res.json()) as { results?: { vulns?: { id: string }[] }[] };
    (body.results ?? []).forEach((r, j) => {
      if (r.vulns?.length) hits.push({ pkg: chunk[j]!, ids: r.vulns.map((v) => v.id) });
    });
  }
  const ids = [...new Set(hits.flatMap((h) => h.ids))];
  const max = o.maxDetails ?? 200;
  const details = new Map<string, OsvVuln>();
  const queue = ids.slice(0, max);
  await Promise.all(
    Array.from({ length: Math.min(8, queue.length) }, async () => {
      for (let id = queue.shift(); id; id = queue.shift()) {
        try {
          const r = await f(`${api}/v1/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(20_000) });
          if (r.ok) details.set(id, (await r.json()) as OsvVuln);
        } catch {
          /* keep the id without details */
        }
      }
    }),
  );
  const out: CodeFinding[] = [];
  for (const h of hits) {
    for (const id of h.ids) {
      const v = details.get(id) ?? { id };
      const fixed = fixedVersions(v, h.pkg);
      const cve = v.aliases?.find((a) => a.startsWith("CVE-"));
      out.push({
        id: codeFindingId(id, h.pkg.file, `${h.pkg.name}@${h.pkg.version}`),
        kind: "dependency",
        rule: id,
        severity: severityOf(v),
        title: `${h.pkg.name} ${h.pkg.version}: ${v.summary ?? tr("known vulnerability")} (${id}${cve && cve !== id ? `, ${cve}` : ""})`,
        file: h.pkg.file,
        fix: id.startsWith("MAL-")
          ? tr("Remove {pkg} now: it is a known malicious package. Check the machine for compromise and rotate secrets it could reach.", { pkg: h.pkg.name })
          : fixed.length
            ? tr("Upgrade {pkg} to {versions} or later.", { pkg: h.pkg.name, versions: fixed.join(tr(" or ")) })
            : tr("No fixed version is listed yet; check {url} for workarounds.", { url: `https://osv.dev/vulnerability/${id}` }),
        source: "osv",
      });
    }
  }
  return out;
}
