// Modified for the public source edition, 2026-12-16. See NOTICE.
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { main, parseArgs } from "../src/cli.js";
import { loadConfig, loadEnvFile, resolveEnvRefs } from "../src/config.js";
import { loadPolicy } from "../src/policy.js";
import { tmp } from "./helpers.js";

test("env: references resolve from the environment", () => {
  const out = resolveEnvRefs({ a: "env:X", b: ["env:Y", "plain"], c: "env:MISSING" }, { X: "1", Y: "2" });
  assert.deepEqual(out, { a: "1", b: ["2", "plain"], c: undefined });
});

test(".env parser handles quotes and comments without overriding", () => {
  const f = join(tmp(), ".env");
  writeFileSync(f, '# c\nA=\nexport B="two words"\nC=\'x\'\nA=9\n');
  const env: NodeJS.ProcessEnv = { C: "keep" };
  loadEnvFile(f, env);
  assert.deepEqual(env, { A: "9", B: "two words", C: "keep" });
});

test("parseArgs", () => {
  assert.deepEqual(parseArgs(["kill", "on", "--reason", "drill", "--force"]), { _: ["kill", "on"], flags: { reason: "drill", force: true } });
  assert.deepEqual(parseArgs(["--port=9000"]).flags, { port: "9000" });
});

test("init --all writes a working setup with fresh tokens", async () => {
  const dir = tmp();
  writeFileSync(join(dir, ".gitignore"), "node_modules/\n");
  const log = console.log;
  console.log = () => undefined;
  try {
    assert.equal(await main(["init", "--all", "--dir", dir]), 0);
  } finally {
    console.log = log;
  }
  for (const f of ["sentinel.yaml", "policies/default.yaml", ".env", ".env.example"]) assert.ok(existsSync(join(dir, f)), f);
  assert.match(readFileSync(join(dir, ".gitignore"), "utf8"), /^\.env$/m);
  if (process.platform !== "win32") assert.equal(statSync(join(dir, ".env")).mode & 0o777, 0o600);

  const env: NodeJS.ProcessEnv = {};
  loadEnvFile(join(dir, ".env"), env);
  assert.ok((env.SENTINEL_ADMIN_TOKEN ?? "").length >= 40);
  assert.notEqual(env.SENTINEL_ADMIN_TOKEN, env.SENTINEL_ADAPTER_TOKEN);

  const cfg = loadConfig(join(dir, "sentinel.yaml"), env);
  assert.deepEqual(cfg.modules, { host_guard: true, code_scan: true, agent_guard: true });
  assert.equal(cfg.server.host, "127.0.0.1");
  assert.equal(cfg.server.admin_token, env.SENTINEL_ADMIN_TOKEN);
  assert.equal(cfg.notify.telegram?.bot_token, undefined, "empty values stay unset");
  assert.ok(loadPolicy(cfg.policy_file).rules.length > 0);
});

test("init with one module flag turns on only that module and keeps existing .env", async () => {
  const dir = tmp();
  writeFileSync(join(dir, ".env"), "SENTINEL_ADMIN_TOKEN=mine\n");
  const log = console.log;
  console.log = () => undefined;
  try {
    await main(["init", "--code-scan", "--dir", dir]);
  } finally {
    console.log = log;
  }
  const cfg = loadConfig(join(dir, "sentinel.yaml"), {});
  assert.deepEqual(cfg.modules, { host_guard: false, code_scan: true, agent_guard: false });
  assert.equal(readFileSync(join(dir, ".env"), "utf8"), "SENTINEL_ADMIN_TOKEN=mine\n");
});
