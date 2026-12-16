// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Code Scan commands, reached through the main `sentinel` command as `sentinel code ...`. */
import { realpathSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { SEVERITY_RANK, severityLabel, tr, type SentinelConfig, type Severity } from "@sentinel-guard/core";
import "./i18n/zh-Hant.js";
import { parseCodeScanConfig } from "./config.js";
import { checkPackages, collectPackages } from "./deps.js";
import { detectTools, runExternal, syftSbom } from "./external.js";
import { scanChanges } from "./git.js";
import { installHook, uninstallHook } from "./hook.js";
import { MODEL_EXTENSIONS, scanModelFile } from "./models.js";
import { toSarif } from "./sarif.js";
import { countBySeverity, dedupe, failing, scanProject, sortFindings } from "./scan.js";
import { readIgnore } from "./scanner.js";
import { cycloneDx } from "./sbom.js";
import type { CodeFinding } from "./types.js";

export const commands = ["code"];
export const booleanFlags = ["json", "staged", "offline", "no-models", "no-tools", "force"];

import { help } from "./help.js";
export { help };

export interface CliContext {
  config?: SentinelConfig;
  args: string[];
  flags: Record<string, string | boolean>;
  multi: (name: string) => string[];
}

const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function formatCodeFindings(findings: CodeFinding[]): string {
  if (!findings.length) return tr("No problems found.");
  return [...findings]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
    .map((f) => `[${severityLabel(f.severity)}] ${f.title}\n    ${f.file || "."}${f.line ? `:${f.line}` : ""}${f.snippet ? `  ${f.snippet}` : ""}\n    ${tr("Fix: {fix}", { fix: f.fix ?? "-" })}`)
    .join("\n\n");
}

function summaryLine(c: Record<Severity, number>): string {
  return tr("{critical} critical, {high} high, {medium} medium, {low} low", { ...c });
}

export async function cli(ctx: CliContext): Promise<number> {
  const [, sub, arg] = ctx.args;
  const cfg = parseCodeScanConfig(ctx.config?.sections.code_scan, ctx.config?.baseDir ?? process.cwd());
  const failOn = (typeof ctx.flags["fail-on"] === "string" ? ctx.flags["fail-on"] : cfg.fail_on) as Severity;
  if (!(failOn in SEVERITY_RANK)) throw new Error(tr("--fail-on must be critical, high, medium or low"));
  const json = ctx.flags.json === true;

  switch (sub) {
    case "scan": {
      const root = resolve(arg ?? ".");
      const deps = cfg.dependencies && ctx.flags.offline !== true;
      const external = cfg.external_tools !== "off" && ctx.flags.offline !== true && ctx.flags["no-tools"] !== true;
      const models = cfg.models && ctx.flags["no-models"] !== true;
      let findings: CodeFinding[];
      let scanners: string[] = ["builtin"];
      let errors: string[] = [];
      let scope: string;

      if (ctx.flags.staged === true || typeof ctx.flags.diff === "string") {
        const base = typeof ctx.flags.diff === "string" ? ctx.flags.diff : undefined;
        const ignore = readIgnore(root, cfg.ignore);
        const changes = await scanChanges(root, base, ignore);
        findings = changes.findings;
        const changed = new Set(changes.files);
        scope = base ? tr("{n} changed file(s) since {base}", { n: changes.files.length, base }) : tr("{n} staged file(s)", { n: changes.files.length });
        if (models) {
          for (const f of changes.files) {
            if (MODEL_EXTENSIONS.includes(f.toLowerCase().split(".").pop() ?? "")) {
              try {
                findings.push(...scanModelFile(join(changes.root, f), f));
              } catch {
                /* unreadable */
              }
            }
          }
        }
        // For pull requests also run the slower checks, limited to what changed.
        if (base !== undefined) {
          if (deps) {
            const lock = collectPackages(changes.root, ignore);
            const pk = lock.packages.filter((p) => changed.has(p.file));
            if (pk.length) {
              try {
                findings.push(...(await checkPackages(pk)));
                scanners.push("osv");
              } catch (err) {
                errors.push(`osv: ${(err as Error).message}`);
              }
            }
          }
          if (external) {
            const ext = await runExternal(changes.root, { tools: await detectTools(), semgrepConfig: cfg.semgrep_config, dependencies: false });
            findings.push(...ext.findings.filter((f) => changed.has(f.file)));
            scanners.push(...ext.ran);
            errors.push(...ext.errors);
          }
        }
        findings = sortFindings(dedupe(findings));
      } else {
        const r = await scanProject(root, { dependencies: deps, models, external, semgrepConfig: cfg.semgrep_config, ignore: cfg.ignore });
        findings = r.findings;
        scanners = r.scanners;
        errors = r.errors;
        scope = `${basename(root)}: ${tr("{locks} lock file(s), {pkgs} package(s), {models} model file(s)", { locks: r.lockfiles.length, pkgs: r.packages.length, models: r.modelFiles.length })}`;
        if (typeof ctx.flags.sbom === "string") {
          writeFileSync(resolve(ctx.flags.sbom), JSON.stringify(cycloneDx(root, r.name, r.packages, r.modelFiles), null, 2));
        }
      }

      if (typeof ctx.flags.sarif === "string") writeFileSync(resolve(ctx.flags.sarif), JSON.stringify(toSarif(findings), null, 2));
      const counts = countBySeverity(findings);
      if (json) console.log(JSON.stringify({ scope, scanners, errors, counts, findings }, null, 2));
      else {
        console.log(formatCodeFindings(findings));
        console.log(`\n${tr("Scanned {scope} with {scanners}. {summary}.", { scope, scanners: scanners.join(", "), summary: summaryLine(counts) })}`);
        for (const e of errors) console.log(tr("Note: {note}", { note: e }));
      }
      return failing(findings, failOn) ? 3 : 0;
    }
    case "sbom": {
      const root = resolve(arg ?? ".");
      const out = typeof ctx.flags.out === "string" ? resolve(ctx.flags.out) : undefined;
      let text: string | undefined;
      if (cfg.external_tools !== "off" && ctx.flags.offline !== true && ctx.flags["no-tools"] !== true && (await detectTools()).syft) text = await syftSbom(root);
      if (!text) {
        const ignore = readIgnore(root, cfg.ignore);
        const { packages } = collectPackages(root, ignore);
        const { scanModels } = await import("./models.js");
        text = JSON.stringify(cycloneDx(root, basename(root), packages, scanModels(root, ignore).files), null, 2);
      }
      if (out) {
        writeFileSync(out, text);
        console.log(tr("SBOM written to {file}", { file: out }));
      } else console.log(text);
      return 0;
    }
    case "hook": {
      const action = arg;
      const repo = resolve(ctx.args[3] ?? ".");
      if (action === "install") {
        const bin = realpathSync(process.argv[1]!);
        const file = await installHook(repo, bin, { force: ctx.flags.force === true, failOn });
        console.log(tr("Installed {file}. Every commit is now scanned; problems at \"{level}\" or above block it.", { file, level: failOn }));
        return 0;
      }
      if (action === "uninstall") {
        const file = await uninstallHook(repo);
        console.log(file ? tr("Removed {file}.", { file }) : tr("No Sentinel hook found."));
        return 0;
      }
      throw new Error(tr("Usage: sentinel code hook install|uninstall [repo] [--force]"));
    }
    case "tools": {
      const found = await detectTools();
      const all = ["gitleaks", "trufflehog", "semgrep", "osv-scanner", "trivy", "modelscan", "modelaudit", "syft"];
      for (const t of all) console.log(`${t.padEnd(12)} ${found[t as keyof typeof found] ? tr("installed ({path})", { path: found[t as keyof typeof found] }) : tr("not installed")}`);
      console.log(`\n${tr("The built-in scanner always runs. External tools require external_tools: auto.")}`);
      return 0;
    }
    default:
      console.log(tr(help));
      return sub ? 1 : 0;
  }
}
