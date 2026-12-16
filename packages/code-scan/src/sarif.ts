/** SARIF 2.1.0 output, so GitHub code scanning (and most IDEs) can show the findings inline. */
import { VERSION, type Severity } from "@sentinel-guard/core";
import type { CodeFinding } from "./types.js";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = { critical: "error", high: "error", medium: "warning", low: "note" };
const SCORE: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0" };

export function toSarif(findings: CodeFinding[]): Record<string, unknown> {
  const rules = new Map<string, CodeFinding>();
  for (const f of findings) if (!rules.has(f.rule)) rules.set(f.rule, f);
  const ruleIds = [...rules.keys()];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Sentinel Code Scan",
            version: VERSION,
            informationUri: "https://github.com/jacbus1/sentinel-guard-public",
            rules: ruleIds.map((id) => {
              const f = rules.get(id)!;
              return {
                id,
                shortDescription: { text: f.kind === "dependency" ? `Vulnerable dependency (${id})` : f.title.slice(0, 120) },
                help: { text: f.fix ?? "" },
                defaultConfiguration: { level: LEVEL[f.severity] },
                properties: { "security-severity": SCORE[f.severity], tags: ["security", f.kind] },
              };
            }),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.rule,
          ruleIndex: ruleIds.indexOf(f.rule),
          level: LEVEL[f.severity],
          message: { text: `${f.title}${f.fix ? `\nFix: ${f.fix}` : ""}` },
          partialFingerprints: { sentinelId: f.id },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || "." },
                ...(f.line ? { region: { startLine: f.line } } : {}),
              },
            },
          ],
        })),
      },
    ],
  };
}
