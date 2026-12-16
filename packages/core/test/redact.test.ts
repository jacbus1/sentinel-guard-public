// Modified for the public source edition, 2026-12-16. See NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { findSecrets, redactText, redactValue } from "../src/redact.js";
import { FAKE } from "./helpers.js";

test("finds and redacts common credentials", () => {
  const text = `aws=${FAKE.aws} gh ${FAKE.github} bot ${FAKE.telegram}`;
  const ids = findSecrets(text).map((f) => f.id);
  assert.ok(ids.includes("aws-access-key"));
  assert.ok(ids.includes("github-token"));
  assert.ok(ids.includes("telegram-bot-token"));
  const out = redactText(text);
  assert.ok(!out.includes(FAKE.aws) && !out.includes(FAKE.github) && !out.includes(FAKE.telegram));
});

test("redacts password assignments but keeps the key name", () => {
  assert.equal(redactText("password = hunter2hunter2"), "password = [REDACTED:password-assignment]");
  assert.equal(redactText('API_KEY="' + "sample".repeat(3) + '"'), 'API_KEY="[REDACTED:password-assignment]"');
});

test("redacts credentials inside URLs", () => {
  assert.equal(redactText("postgres://admin:s3cret@db:5432/app"), "postgres://[REDACTED:url-credentials]@db:5432/app");
});

test("redactValue walks objects and masks sensitive keys", () => {
  const out = redactValue({ a: { token: "short", note: `key ${FAKE.aws}` }, list: [FAKE.github], password: "" });
  assert.equal(out.a.token, "[REDACTED:key]");
  assert.ok(!JSON.stringify(out).includes(FAKE.aws));
  assert.ok(!JSON.stringify(out).includes(FAKE.github));
  assert.equal(out.password, "");
});

test("leaves ordinary text alone", () => {
  const t = "The build passed in 42s. See README.md for details.";
  assert.equal(redactText(t), t);
  assert.equal(findSecrets(t).length, 0);
});
