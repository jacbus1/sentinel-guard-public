// Modified for the public source edition, 2026-12-16. See NOTICE.
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { Action, Severity } from "@sentinel-guard/core";

export interface AgentWritePolicy {
  enabled: boolean;
  secrets: Action;
  critical: Action;
  high: Action;
  medium: Action;
  low: Action;
}

export interface CodeScanConfig {
  /** Folders scanned on a schedule while `sentinel start` runs. */
  projects: string[];
  interval_hours: number;
  /** Check lock files against the OSV database (sends package names and versions to osv.dev). */
  dependencies: boolean;
  /** Look inside model files (pickle, PyTorch, Keras, NumPy) for code that runs on load. */
  models: boolean;
  /** Use Gitleaks, TruffleHog, Semgrep, OSV-Scanner, Trivy, ModelScan, ModelAudit when installed. */
  external_tools: "auto" | "off";
  semgrep_config: string;
  /** Extra ignore globs (on top of each project's .sentinelignore). */
  ignore: string[];
  /** Lowest severity that makes `code scan` exit with code 3 (for CI and git hooks). */
  fail_on: Severity;
  agent_writes: AgentWritePolicy;
}

const ACTIONS: Action[] = ["allow", "redact", "require_approval", "deny", "quarantine"];
const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

function expandPath(p: string, baseDir: string): string {
  const home = p === "~" || p.startsWith("~/") || p.startsWith("~\\") ? join(homedir(), p.slice(1)) : p;
  return isAbsolute(home) ? home : resolve(baseDir, home);
}

export function parseCodeScanConfig(raw: unknown, baseDir: string): CodeScanConfig {
  const r = (raw ?? {}) as Record<string, any>;
  const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : []);
  const act = (v: unknown, d: Action): Action => {
    if (v === undefined) return d;
    if (!ACTIONS.includes(v as Action) || v === "redact") throw new Error(`code_scan.agent_writes: "${String(v)}" is not one of allow, require_approval, deny, quarantine`);
    return v as Action;
  };
  const aw = (r.agent_writes ?? {}) as Record<string, unknown>;
  const failOn = (r.fail_on ?? "high") as Severity;
  if (!SEVERITIES.includes(failOn)) throw new Error(`code_scan.fail_on must be one of ${SEVERITIES.join(", ")}`);
  return {
    projects: list(r.projects).map((p) => expandPath(p, baseDir)),
    interval_hours: typeof r.interval_hours === "number" && r.interval_hours > 0 ? r.interval_hours : 24,
    dependencies: r.dependencies === true,
    models: r.models !== false,
    external_tools: r.external_tools === "auto" ? "auto" : "off",
    semgrep_config: typeof r.semgrep_config === "string" && r.semgrep_config ? r.semgrep_config : "p/default",
    ignore: list(r.ignore),
    fail_on: failOn,
    agent_writes: {
      enabled: aw.enabled !== false,
      secrets: act(aw.secrets, "deny"),
      critical: act(aw.critical, "deny"),
      high: act(aw.high, "require_approval"),
      medium: act(aw.medium, "allow"),
      low: act(aw.low, "allow"),
    },
  };
}
