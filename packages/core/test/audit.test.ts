import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { AuditLog, verifyAuditFile } from "../src/audit.js";
import { FAKE, tmp } from "./helpers.js";

test("appends a hash chain that verifies and survives a restart", () => {
  const file = join(tmp(), "audit.jsonl");
  const log = new AuditLog(file);
  log.append("a", { n: 1 });
  log.append("b", { n: 2 });
  const again = new AuditLog(file);
  assert.equal(again.head.seq, 2);
  again.append("c", { n: 3 });
  assert.deepEqual(verifyAuditFile(file), { ok: true, records: 3 });
});

test("detects an edited record", () => {
  const file = join(tmp(), "audit.jsonl");
  const log = new AuditLog(file);
  log.append("a", { amount: 1 });
  log.append("b", { amount: 2 });
  writeFileSync(file, readFileSync(file, "utf8").replace('"amount":1', '"amount":9'));
  const r = verifyAuditFile(file);
  assert.equal(r.ok, false);
  assert.equal(r.brokenAt, 1);
});

test("detects a deleted record", () => {
  const file = join(tmp(), "audit.jsonl");
  const log = new AuditLog(file);
  for (let i = 0; i < 3; i++) log.append("x", { i });
  const lines = readFileSync(file, "utf8").split("\n");
  lines.splice(1, 1);
  writeFileSync(file, lines.join("\n"));
  const r = verifyAuditFile(file);
  assert.equal(r.ok, false);
  assert.equal(r.brokenAt, 2);
});

test("never writes secrets to disk", () => {
  const file = join(tmp(), "audit.jsonl");
  new AuditLog(file).append("event", { content: `here is ${FAKE.aws}`, headers: { authorization: "Bearer abc" } });
  const raw = readFileSync(file, "utf8");
  assert.ok(!raw.includes(FAKE.aws));
  assert.ok(!raw.includes("Bearer abc"));
  assert.equal(verifyAuditFile(file).ok, true);
});
