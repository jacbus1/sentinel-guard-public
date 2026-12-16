import type { Severity } from "@sentinel-guard/core";

export type FindingKind = "secret" | "code" | "dependency" | "config" | "model";

/** One problem found in code. `id` is stable across scans so repeats are recognised. */
export interface CodeFinding {
  id: string;
  kind: FindingKind;
  rule: string;
  severity: Severity;
  title: string;
  /** Path relative to the scanned folder, with forward slashes. */
  file: string;
  line?: number;
  /** The offending line, with any secret replaced. */
  snippet?: string;
  fix?: string;
  /** Which scanner found it: builtin, osv, gitleaks, semgrep, osv-scanner, trivy. */
  source: string;
}

export function codeFindingId(rule: string, file: string, key: string | number = ""): string {
  return `${rule}@${file}${key !== "" ? `#${key}` : ""}`;
}
