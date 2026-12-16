import assert from "node:assert/strict";
import { test } from "node:test";
import { checkEndpoint, childEnvironment } from "../src/transport.js";
import { parse } from "yaml";
import { configTemplate, POLICY_TEMPLATE } from "../src/templates.js";
import { GatewayClient } from "../src/client.js";

test("local defaults keep third-party processing opt-in", () => {
  const cfg = parse(configTemplate({ host_guard: true, agent_guard: true, code_scan: true }));
  assert.equal(cfg.server.host, "127.0.0.1");
  assert.equal(cfg.code_scan.dependencies, false);
  assert.equal(cfg.code_scan.external_tools, "off");
  assert.equal(cfg.host_guard.probe_local_services, false);
  assert.equal(cfg.host_guard.blocking.mode, "dry_run");
  assert.equal(parse(POLICY_TEMPLATE).defaults.unknown_tools, "require_approval");
});
test("subprocesses receive only the approved environment", () => {
  const safe = childEnvironment({ PATH: "bin", SENTINEL_ADMIN_TOKEN: "sample", SMTP_URL: "example", OTHER: "omit" });
  assert.deepEqual(safe, { PATH: "bin" });
});
test("remote destinations require encrypted transport", () => {
  assert.equal(checkEndpoint("http://localhost:8080").hostname, "localhost");
  assert.equal(checkEndpoint("https://notify.example").protocol, "https:");
  assert.throws(() => checkEndpoint("smtp://mail.example", true));
  assert.throws(() => new GatewayClient({ url: "http://remote.example", token: "sample" }));
});
