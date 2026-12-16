// Modified for the public source edition, 2026-12-16. See NOTICE.
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { BlockerConfig } from "./blocker.js";
import type { DetectorOptions } from "./logs.js";

export interface HostGuardConfig {
  scan_interval_minutes: number;
  allowed_exposed_ports: number[];
  probe_local_services: boolean;
  projects: string[];
  websites_interval_minutes: number;
  logs: { path: string; from_start?: boolean }[];
  detection: DetectorOptions;
  blocking: BlockerConfig;
  integrity: { interval_minutes: number; paths: string[] };
}

export function expandPath(p: string, baseDir: string): string {
  const home = p === "~" || p.startsWith("~/") || p.startsWith("~\\") ? join(homedir(), p.slice(1)) : p;
  return isAbsolute(home) ? home : resolve(baseDir, home);
}

export function parseHostGuardConfig(raw: unknown, baseDir: string): HostGuardConfig {
  const r = (raw ?? {}) as Record<string, any>;
  const num = (v: unknown, d: number) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : d);
  const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : []);
  const logs: { path: string; from_start: boolean }[] = [];
  for (const l of Array.isArray(r.logs) ? (r.logs as unknown[]) : []) {
    const entry = typeof l === "string" ? { path: l } : (l as { path?: unknown; from_start?: unknown });
    if (typeof entry?.path === "string" && entry.path) logs.push({ path: expandPath(entry.path, baseDir), from_start: !!(entry as { from_start?: unknown }).from_start });
  }
  return {
    scan_interval_minutes: num(r.scan_interval_minutes, 60),
    allowed_exposed_ports: Array.isArray(r.allowed_exposed_ports) ? r.allowed_exposed_ports.map(Number).filter(Number.isInteger) : [],
    probe_local_services: r.probe_local_services === true,
    projects: list(r.projects).map((p) => expandPath(p, baseDir)),
    websites_interval_minutes: num(r.websites_interval_minutes, 15),
    logs,
    detection: (r.detection ?? {}) as DetectorOptions,
    blocking: { mode: "dry_run", ...(r.blocking ?? {}) } as BlockerConfig,
    integrity: {
      interval_minutes: num(r.integrity?.interval_minutes, 15),
      paths: list(r.integrity?.paths).map((p) => expandPath(p, baseDir)),
    },
  };
}
