import assert from "node:assert/strict";
import { test } from "node:test";
import type { Channel, Message } from "../src/notifier/channels.js";
import { buildChannels } from "../src/notifier/channels.js";
import { Notifier } from "../src/notifier/notifier.js";
import { FAKE } from "./helpers.js";

function fake(name: string, fail = false): Channel & { sent: Message[] } {
  const sent: Message[] = [];
  return {
    name,
    sent,
    async send(m) {
      if (fail) throw new Error("boom");
      sent.push(m);
    },
  };
}

test("routes by severity", async () => {
  const [tg, mail, hook] = [fake("telegram"), fake("email"), fake("webhook")];
  const n = new Notifier([tg, mail, hook]);
  await n.notify({ severity: "critical", title: "A", source: "t" });
  assert.deepEqual([tg.sent.length, mail.sent.length, hook.sent.length], [1, 1, 1]);
  await n.notify({ severity: "high", title: "B", source: "t" });
  assert.deepEqual([tg.sent.length, mail.sent.length, hook.sent.length], [2, 2, 1]);
  assert.equal(await n.notify({ severity: "medium", title: "C", source: "t" }), "hourly");
  assert.equal(await n.notify({ severity: "low", title: "D", source: "t" }), "daily");
  assert.equal(tg.sent.length, 2);
  await n.flush("hourly");
  assert.equal(tg.sent.length, 3);
  assert.match(tg.sent[2]!.subject, /Hourly summary: 1 alert/);
});

test("merges repeats inside the dedupe window and reports the count", async () => {
  let now = 0;
  const tg = fake("telegram");
  const n = new Notifier([tg], { dedupe_minutes: 10 }, { now: () => now });
  await n.notify({ severity: "high", title: "SSH brute force", source: "t" });
  assert.equal(await n.notify({ severity: "high", title: "SSH brute force", source: "t" }), "deduped");
  assert.equal(await n.notify({ severity: "high", title: "SSH brute force", source: "t" }), "deduped");
  now += 11 * 60 * 1000;
  await n.notify({ severity: "high", title: "SSH brute force", source: "t" });
  assert.equal(tg.sent.length, 2);
  assert.match(tg.sent[1]!.text, /2 similar alert\(s\) merged/);
});

test("alerts never carry secrets", async () => {
  const tg = fake("telegram");
  await new Notifier([tg]).notify({ severity: "critical", title: `leak ${FAKE.aws}`, body: `token ${FAKE.github}`, source: "t" });
  const all = JSON.stringify(tg.sent);
  assert.ok(!all.includes(FAKE.aws) && !all.includes(FAKE.github));
});

test("one failing channel does not stop the others", async () => {
  const results: unknown[] = [];
  const n = new Notifier([fake("telegram", true), fake("email")], {}, { onDelivery: (_a, r) => results.push(...r) });
  const r = await n.notify({ severity: "high", title: "x", source: "t" });
  assert.ok(Array.isArray(r));
  assert.deepEqual(
    (r as { channel: string; ok: boolean }[]).map((x) => [x.channel, x.ok]),
    [
      ["telegram", false],
      ["email", true],
    ],
  );
  assert.equal(results.length, 2);
});

test("channels are only built when fully configured", () => {
  assert.equal(buildChannels({ telegram: { bot_token: "x" } }).length, 0);
  const names = buildChannels({
    telegram: { bot_token: "x", chat_id: "1" },
    email: { smtp_url: "smtp://localhost:2525", to: "a@example.com" },
    webhook: { url: "https://hooks.example.com/x" },
  }).map((c) => c.name);
  assert.deepEqual(names, ["telegram", "email", "webhook"]);
});

test("falls back to any configured channel when the route's channels are missing", async () => {
  const hook = fake("webhook");
  await new Notifier([hook]).notify({ severity: "high", title: "only a webhook", source: "t" });
  assert.equal(hook.sent.length, 1);
});
