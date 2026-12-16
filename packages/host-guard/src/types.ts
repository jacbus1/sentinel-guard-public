import type { Severity } from "@sentinel-guard/core";

/** One problem Host Guard found. `id` is stable across scans so repeats can be recognised. */
export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  title: string;
  detail?: string;
  /** What it is about: "127.0.0.1:6379", "/srv/app/.env", "https://example.com". */
  target: string;
  /** One-line fix, in plain words. */
  fix?: string;
}

export function findingId(rule: string, target: string): string {
  return `${rule}@${target}`;
}
