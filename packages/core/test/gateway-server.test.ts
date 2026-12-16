// Modified for the public source edition, 2026-12-16. See NOTICE.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { AuditLog, verifyAuditFile } from "../src/audit.js";
import { GatewayClient } from "../src/client.js";
import { Gateway } from "../src/gateway.js";
import type { Channel, Message } from "../src/notifier/channels.js";
import { Notifier } from "../src/notifier/notifier.js";
import { PolicyEngine, mergePolicy } from "../src/policy.js";
import { createApiServer } from "../src/server.js";
import { tmp } from "./helpers.js";

const ADMIN = "admin-token-for-tests";
const ADAPTER = "adapter-token-for-tests";
const dir = tmp();
const sent: Message[] = [];
const channel: Channel = { name: "telegram", send: async (m) => void sent.push(m) };
const audit = new AuditLog(join(dir, "audit.jsonl"));
const gateway = new Gateway({
  engine: new PolicyEngine(mergePolicy({ agents: { "*": { require_approval: ["Bash"] } } })),
  audit,
  notifier: new Notifier([channel]),
  dataDir: dir,
});
const server = createApiServer({ gateway, adminToken: ADMIN, adapters: [{ id: "cc", token: ADAPTER }] });
let base = "";

before(async () => {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

async function call(method: string, path: string, token?: string, body?: unknown) {
  const res = await fetch(base + path, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: (await res.json()) as any };
}

const event = (extra: object = {}) => ({ sessionId: "s", agentId: "a", harness: "test", kind: "tool_call", tool: { name: "files.read" }, ...extra });

test("health needs no token", async () => {
  const r = await call("GET", "/v1/health");
  assert.equal(r.status, 200);
  assert.equal(r.json.ok, true);
});

test("events need a valid adapter token", async () => {
  assert.equal((await call("POST", "/v1/events", undefined, event())).status, 401);
  assert.equal((await call("POST", "/v1/events", "wrong", event())).status, 401);
  const r = await call("POST", "/v1/events", ADAPTER, event());
  assert.equal(r.status, 200);
  assert.equal(r.json.action, "allow");
  assert.equal(r.json.adapter, "cc");
});

test("bad events are rejected with 400", async () => {
  assert.equal((await call("POST", "/v1/events", ADAPTER, { kind: "teleport" })).status, 400);
  const res = await fetch(base + "/v1/events", { method: "POST", headers: { authorization: `Bearer ${ADAPTER}` }, body: "{not json" });
  assert.equal(res.status, 400);
});

test("admin endpoints refuse adapter tokens", async () => {
  assert.equal((await call("GET", "/v1/status", ADAPTER)).status, 401);
  assert.equal((await call("GET", "/v1/status", ADMIN)).status, 200);
});

test("the decision trail excludes content and tool arguments", async () => {
  const marker = "private-fixture-text";
  const r = await call("POST", "/v1/events", ADAPTER, event({ content: marker, tool: { name: "files.read", args: { note: marker } } }));
  assert.equal(r.status, 200);
  assert.equal(readFileSync(audit.file, "utf8").includes(marker), false);
});

test("approval flow", async () => {
  const d = await call("POST", "/v1/events", ADAPTER, event({ tool: { name: "Bash", args: { command: "ls" } } }));
  assert.equal(d.json.action, "require_approval");
  const id = d.json.approvalId as string;
  assert.deepEqual((await call("GET", `/v1/approvals/${id}`, ADAPTER)).json, { status: "pending" });
  const pending = await call("GET", "/v1/approvals?status=pending", ADMIN);
  assert.ok(pending.json.some((a: { id: string }) => a.id === id));
  assert.equal((await call("POST", `/v1/approvals/${id}`, ADAPTER, { approve: true })).status, 401);
  assert.equal((await call("POST", `/v1/approvals/${id}`, ADMIN, { approve: true })).json.status, "approved");
});

test("kill switch denies everything and alerts", async () => {
  sent.length = 0;
  assert.equal((await call("POST", "/v1/kill", ADMIN, { engaged: true, reason: "drill" })).json.engaged, true);
  const r = await call("POST", "/v1/events", ADAPTER, event());
  assert.equal(r.json.action, "deny");
  assert.ok(r.json.reasons[0].includes("kill switch"));
  await new Promise((res) => setTimeout(res, 20));
  assert.ok(sent.some((m) => m.subject.includes("Kill switch engaged")));
  await call("POST", "/v1/kill", ADMIN, { engaged: false });
  assert.equal((await call("POST", "/v1/events", ADAPTER, event())).json.action, "allow");
});

test("kill switch state survives a restart", () => {
  gateway.setKill(true, "persist");
  const again = new Gateway({ engine: new PolicyEngine(), audit, dataDir: dir });
  assert.equal(again.killState.engaged, true);
  gateway.setKill(false);
});

test("modules can raise alerts through the API", async () => {
  sent.length = 0;
  const r = await call("POST", "/v1/alerts", ADAPTER, { severity: "critical", title: "Port 5432 open to the network", source: "host-guard" });
  assert.equal(r.status, 202);
  assert.ok(sent.some((m) => m.subject.includes("Port 5432")));
});

test("gateway fails closed when policy evaluation throws", () => {
  const broken = new PolicyEngine();
  broken.evaluate = () => {
    throw new Error("bug");
  };
  const g = new Gateway({ engine: broken, audit, dataDir: tmp() });
  const d = g.evaluate({ id: "x", sessionId: "s", agentId: "a", harness: "t", kind: "prompt" });
  assert.equal(d.action, "deny");
  assert.ok(d.ruleIds.includes("builtin.fail-closed"));
});

test("client fails closed in enforce mode and open in observe mode", async () => {
  const e = { id: "x", sessionId: "s", agentId: "a", harness: "t", kind: "prompt" as const };
  const dead = "http://127.0.0.1:1";
  assert.equal((await new GatewayClient({ url: dead, token: "t", timeoutMs: 500 }).evaluate(e)).action, "deny");
  assert.equal((await new GatewayClient({ url: dead, token: "t", mode: "observe", timeoutMs: 500 }).evaluate(e)).action, "allow");
  assert.equal((await new GatewayClient({ url: base, token: ADAPTER }).evaluate(e)).action, "allow");
});

test("everything above is in an intact audit log", () => {
  const r = verifyAuditFile(audit.file);
  assert.equal(r.ok, true);
  assert.ok(r.records > 10);
});
