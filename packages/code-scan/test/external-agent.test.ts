import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { AuditLog, Gateway, PolicyEngine, loadConfig, type Alert, type AgentEvent } from "@sentinel-guard/core";
import { agentWriteInspector, extractWrites, patchAdditions } from "../src/agentWrite.js";
import { parseCodeScanConfig } from "../src/config.js";
import { detectTools, parseGitleaks, parseOsvScanner, parseSemgrep, parseTrivy, parseTrufflehog, runExternal, type Runner } from "../src/external.js";
import { start } from "../src/module.js";
import { toSarif } from "../src/sarif.js";
import { dedupe, scanProject } from "../src/scan.js";

const tmp = () => mkdtempSync(join(tmpdir(), "cs-ext-"));
const AWS = "AKIA" + "Z7XQ4ABCDEFGHIJK";
let n = 0;
const ev = (p: Partial<AgentEvent>): AgentEvent => ({ id: `e${++n}`, sessionId: "s", agentId: "coder", harness: "test", kind: "tool_call", ...p });

test("external tool output is turned into findings with relative paths", () => {
  const root = "/repo";
  assert.deepEqual(parseGitleaks(JSON.stringify([{ RuleID: "aws-access-token", Description: "AWS key", File: "/repo/src/a.js", StartLine: 3 }]), root).map((f) => `${f.file}:${f.line}:${f.severity}`), ["src/a.js:3:critical"]);
  const th = parseTrufflehog('{"DetectorName":"Github","Verified":true,"SourceMetadata":{"Data":{"Filesystem":{"file":"/repo/x.env","line":1}}}}\nnoise\n', root);
  assert.equal(th[0]!.severity, "critical");
  assert.match(th[0]!.title, /Live/);
  const sg = parseSemgrep(JSON.stringify({ results: [{ check_id: "python.lang.security.audit.eval", path: "app.py", start: { line: 9 }, extra: { severity: "ERROR", message: "Detected eval\nmore" } }] }), root);
  assert.deepEqual([sg[0]!.severity, sg[0]!.title, sg[0]!.line], ["high", "Detected eval", 9]);
  const osv = parseOsvScanner(JSON.stringify({ results: [{ source: { path: "/repo/package-lock.json" }, packages: [{ package: { name: "lodash", version: "4.17.20", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-1", database_specific: { severity: "CRITICAL" } }] }] }] }), root);
  assert.deepEqual([osv[0]!.file, osv[0]!.severity], ["package-lock.json", "critical"]);
  const tv = parseTrivy(JSON.stringify({ Results: [{ Target: "Dockerfile", Misconfigurations: [{ ID: "DS002", Title: "Image user should not be root", Severity: "HIGH", Resolution: "Add USER" }] }] }), root);
  assert.deepEqual([tv[0]!.kind, tv[0]!.rule, tv[0]!.severity], ["config", "trivy.DS002", "high"]);
});

test("tools are found by asking for their version; missing ones are skipped", async () => {
  const run: Runner = async (cmd) => (cmd === "gitleaks" ? { code: 0, stdout: "8.21.2", stderr: "" } : { code: null, stdout: "", stderr: "" });
  assert.deepEqual(await detectTools(run), { gitleaks: "8.21.2" });
  const seen: string[] = [];
  const r = await runExternal("/repo", {
    tools: { semgrep: "1.0", trivy: "0.5" },
    run: async (cmd, args) => {
      seen.push(`${cmd} ${args.slice(0, 2).join(" ")}`);
      return cmd === "semgrep" ? { code: 0, stdout: '{"results":[]}', stderr: "" } : { code: 2, stdout: "", stderr: "db download failed" };
    },
  });
  assert.deepEqual(seen, ["semgrep scan --config", "trivy fs --scanners"]);
  assert.deepEqual(r.ran, ["semgrep"]);
  assert.deepEqual(r.errors, ["trivy: db download failed"]);
});

test("the same secret from two scanners is reported once, at the higher severity", () => {
  const base = { kind: "secret" as const, file: "a.js", line: 3, rule: "x", title: "t", source: "builtin" };
  const out = dedupe([{ ...base, id: "1", severity: "high" }, { ...base, id: "2", severity: "critical", source: "gitleaks" }]);
  assert.deepEqual(out.map((f) => f.source), ["gitleaks"]);
});

test("extracts code from many harnesses' write tools", () => {
  assert.deepEqual(extractWrites(ev({ tool: { name: "Write", args: { file_path: "a.py", content: "x" } } })), [{ path: "a.py", text: "x" }]);
  assert.equal(extractWrites(ev({ tool: { name: "MultiEdit", args: { file_path: "a.py", edits: [{ old_string: "a", new_string: "b" }, { old_string: "c", new_string: "d" }] } } }))[0]!.text, "b\nd");
  assert.equal(extractWrites(ev({ tool: { name: "filesystem.edit_file", args: { path: "a.js", edits: [{ oldText: "a", newText: "eval(x)" }] } } }))[0]!.text, "eval(x)");
  assert.equal(extractWrites(ev({ tool: { name: "str_replace_based_edit_tool", args: { command: "create", path: "a.js", file_text: "y" } } }))[0]!.text, "y");
  assert.deepEqual(extractWrites(ev({ tool: { name: "Bash", args: { command: "ls" } } })), []);
  const patch = "*** Begin Patch\n*** Add File: src/x.py\n+import os\n+os.system(cmd)\n*** Update File: b.js\n@@\n-old\n+new\n*** End Patch";
  assert.deepEqual(patchAdditions(patch), [{ path: "src/x.py", text: "import os\nos.system(cmd)\n" }, { path: "b.js", text: "new\n" }]);
  assert.equal(extractWrites(ev({ tool: { name: "apply_patch", args: { input: patch } } })).length, 2);
});

test("the gateway blocks an agent writing a secret, asks about risky code, allows clean code", () => {
  const dir = tmp();
  const gw = new Gateway({ engine: new PolicyEngine(), audit: new AuditLog(join(dir, "audit.jsonl")), dataDir: dir });
  gw.addInspector("code-scan", agentWriteInspector(parseCodeScanConfig({}, dir).agent_writes));
  const secret = gw.evaluate(ev({ tool: { name: "Write", args: { file_path: "src/config.ts", content: `export const key = "${AWS}";` } } }));
  assert.equal(secret.action, "deny");
  assert.ok(secret.ruleIds.includes("code-scan.secret.aws-access-key"));
  assert.ok(!JSON.stringify(secret).includes(AWS));
  const risky = gw.evaluate(ev({ tool: { name: "Edit", args: { file_path: "app.py", old_string: "a", new_string: "subprocess.run(c, shell=True)" } } }));
  assert.equal(risky.action, "require_approval");
  assert.ok(risky.approvalId);
  assert.equal(gw.evaluate(ev({ tool: { name: "Write", args: { file_path: "app.py", content: "print('hi')" } } })).action, "allow");
  // Secrets in a local .env file are expected (core's protected-path rule governs writing it);
  // the same in .env.example are a leak.
  const env = gw.evaluate(ev({ tool: { name: "Write", args: { file_path: ".env", content: `AWS_KEY=${AWS}` } } }));
  assert.ok(!env.ruleIds.some((r) => r.startsWith("code-scan.")));
  const example = gw.evaluate(ev({ tool: { name: "Write", args: { file_path: ".env.example", content: `AWS_KEY=${AWS}` } } }));
  assert.ok(example.ruleIds.includes("code-scan.secret.aws-access-key"));
});

test("a failing inspector fails closed", () => {
  const dir = tmp();
  const gw = new Gateway({ engine: new PolicyEngine(), audit: new AuditLog(join(dir, "audit.jsonl")), dataDir: dir });
  const remove = gw.addInspector("broken", () => {
    throw new Error("boom");
  });
  assert.equal(gw.evaluate(ev({ tool: { name: "Read", args: {} } })).action, "deny");
  remove();
  assert.equal(gw.evaluate(ev({ tool: { name: "Read", args: {} } })).action, "allow");
});

test("config validation", () => {
  assert.throws(() => parseCodeScanConfig({ agent_writes: { high: "block" } }, "/"), /not one of/);
  assert.throws(() => parseCodeScanConfig({ fail_on: "severe" }, "/"), /fail_on/);
  const c = parseCodeScanConfig({ projects: ["app"], dependencies: false, external_tools: "off" }, "/base");
  assert.deepEqual([c.projects[0], c.dependencies, c.external_tools, c.agent_writes.secrets], [resolve("/base", "app"), false, "off", "deny"]);
});

test("SARIF output for GitHub code scanning", () => {
  const s = toSarif([{ id: "a", kind: "code", rule: "py.eval", severity: "high", title: "eval", file: "a.py", line: 2, fix: "no", source: "builtin" }]) as { runs: { results: { level: string; locations: { physicalLocation: { region: { startLine: number } } }[] }[]; tool: { driver: { rules: { properties: Record<string, unknown> }[] } } }[] };
  assert.equal(s.runs[0]!.results[0]!.level, "error");
  assert.equal(s.runs[0]!.results[0]!.locations[0]!.physicalLocation.region.startLine, 2);
  assert.equal(s.runs[0]!.tool.driver.rules[0]!.properties["security-severity"], "8.0");
});

test("module: scheduled project scan alerts once for new problems and registers the inspector", async () => {
  const dir = tmp();
  const proj = join(dir, "proj");
  const { mkdirSync } = await import("node:fs");
  mkdirSync(proj);
  writeFileSync(join(proj, "a.py"), "eval(x)\n");
  writeFileSync(join(dir, "sentinel.yaml"), `version: 1\nmodules: { code_scan: true }\ncode_scan:\n  projects: [proj]\n  dependencies: false\n  external_tools: "off"\n`);
  const cfg = loadConfig(join(dir, "sentinel.yaml"));
  const alerts: Alert[] = [];
  let inspectors = 0;
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const handle = await start({ config: cfg, gateway: { audit, alert: async (a) => void alerts.push(a), addInspector: () => (inspectors++, () => {}) } });
  assert.equal(inspectors, 1);
  const { scanAndReport, CodeFindingTracker } = await import("../src/module.js");
  const { parseCodeScanConfig: p } = await import("../src/config.js");
  const tracker = new CodeFindingTracker(join(dir, "known.json"));
  const ctx = { config: cfg, gateway: { audit, alert: async (a: Alert) => void alerts.push(a) } };
  await scanAndReport(proj, p(cfg.sections.code_scan, dir), tracker, ctx, dir);
  await scanAndReport(proj, p(cfg.sections.code_scan, dir), tracker, ctx, dir);
  assert.equal(alerts.length, 1);
  assert.match(alerts[0]!.title, /1 new problem/);
  writeFileSync(join(proj, "a.py"), "print(1)\n");
  await scanAndReport(proj, p(cfg.sections.code_scan, dir), tracker, ctx, dir);
  assert.match(alerts[1]!.title, /1 problem\(s\) fixed/);
  await handle.stop();
});

test("scanProject runs offline with only the built-in scanner", async () => {
  const d = tmp();
  writeFileSync(join(d, "a.js"), "eval(x)\n");
  writeFileSync(join(d, "requirements.txt"), "flask==0.12\n");
  const r = await scanProject(d, { dependencies: false, external: false });
  assert.deepEqual([r.scanners, r.counts.high, r.packages.length], [["builtin"], 1, 1]);
});
