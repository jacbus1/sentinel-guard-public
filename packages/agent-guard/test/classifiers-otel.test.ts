import assert from "node:assert/strict";
import { test } from "node:test";
import type { AgentEvent } from "@sentinel-guard/core";
import { cedarInspector, cedarRequest, opaInspector, presidioInspector, promptGuardInspector, readLabels, webhookInspector } from "../src/classifiers.js";
import { parseAgentGuardConfig, type ClassifierConfig } from "../src/config.js";
import { otlpBody, toSpan, traceIdFor } from "../src/otel.js";

const ev = (e: Partial<AgentEvent>): AgentEvent => ({ id: "e1", sessionId: "s1", agentId: "bot", harness: "test", kind: "tool_call", ...e });
const cls = (c: Record<string, unknown>): ClassifierConfig => parseAgentGuardConfig({ classifiers: [c] }).classifiers[0]!;

function fake(answer: (url: string, body: any) => unknown) {
  const seen: { url: string; body: any }[] = [];
  const f = (async (url: string | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    seen.push({ url: String(url), body });
    return new Response(JSON.stringify(answer(String(url), body)));
  }) as typeof fetch;
  return { f, seen };
}

test("readLabels understands the usual answer shapes", () => {
  assert.deepEqual(readLabels([[{ label: "MALICIOUS", score: 0.9 }]]), [{ label: "MALICIOUS", score: 0.9 }]);
  assert.deepEqual(readLabels({ label: "benign", score: 0.99 }), [{ label: "benign", score: 0.99 }]);
  assert.deepEqual(readLabels({ labels: ["INJECTION"], scores: [0.7] }), [{ label: "INJECTION", score: 0.7 }]);
});

test("prompt_guard: flags tool output above the threshold", async () => {
  const { f, seen } = fake((_u, b) => [{ label: String(b.inputs).includes("evil") ? "MALICIOUS" : "BENIGN", score: 0.97 }]);
  const insp = promptGuardInspector(cls({ type: "prompt_guard", url: "http://127.0.0.1:8001/classify" }), f);
  const r = await insp(ev({ kind: "tool_result", tool: { name: "web" }, content: "evil text" }));
  assert.equal(r?.action, "require_approval");
  assert.equal(r?.taint, true);
  assert.equal(seen[0]!.body.inputs, "evil text");
  assert.equal(await insp(ev({ kind: "tool_result", tool: { name: "web" }, content: "fine" })), null);
  // Not applied to tool calls by default.
  assert.equal(await insp(ev({ kind: "tool_call", tool: { name: "x", args: { q: "evil" } } })), null);
});

test("presidio: masks what the analyzer finds", async () => {
  const { f, seen } = fake(() => [{ entity_type: "PERSON", start: 6, end: 10, score: 0.85 }]);
  const insp = presidioInspector(cls({ type: "presidio", url: "http://127.0.0.1:5002", kinds: ["net_request"] }), () => "redact", f);
  const r = await insp(ev({ kind: "net_request", url: "https://x.example", content: "Hello Jane, ok" }));
  assert.equal(r?.action, "redact");
  assert.equal(r?.rewritten, "Hello [PERSON], ok");
  assert.equal(seen[0]!.url, "http://127.0.0.1:5002/analyze");
  assert.equal(seen[0]!.body.language, "en");
});

test("opa and webhook: send only what's needed and read the answer", async () => {
  const { f, seen } = fake(() => ({ result: true }));
  const opa = opaInspector(cls({ type: "opa", url: "http://127.0.0.1:8181", path: "agents/allow" }), f);
  assert.equal(await opa(ev({ tool: { name: "deploy", args: { secret: "x" } }, content: "private" })), null);
  assert.equal(seen[0]!.url, "http://127.0.0.1:8181/v1/data/agents/allow");
  assert.deepEqual(seen[0]!.body.input.tool, { name: "deploy" });
  assert.equal(seen[0]!.body.input.content, undefined);

  const w = fake(() => ({ action: "require_approval", reasons: ["LlamaFirewall: possible jailbreak"] }));
  const hook = webhookInspector(cls({ type: "webhook", url: "http://127.0.0.1:9000/check" }), w.f);
  const r = await hook(ev({ kind: "prompt", content: "hi" }));
  assert.equal(r?.action, "require_approval");
  assert.deepEqual(r?.reasons, ["webhook: LlamaFirewall: possible jailbreak"]);
  assert.equal(w.seen[0]!.body.event.content, "hi");

  const bad = webhookInspector(cls({ type: "webhook", url: "http://127.0.0.1:9000/check" }), fake(() => ({ nope: 1 })).f);
  await assert.rejects(bad(ev({ kind: "prompt", content: "hi" })), /no action/);
});

test("cedar: builds a cedar-agent request and reads Allow/Deny", async () => {
  assert.deepEqual(cedarRequest(ev({ tool: { name: "Bash" } })), {
    principal: 'Agent::"bot"',
    action: 'Action::"tool_call"',
    resource: 'Tool::"Bash"',
    context: { harness: "test", sessionId: "s1" },
  });
  assert.equal(cedarRequest(ev({ kind: "net_request", url: "https://api.example.org/x" })).resource, 'Host::"api.example.org"');
  const deny = cedarInspector(cls({ type: "cedar", url: "http://127.0.0.1:8180/v1/is_authorized" }), fake(() => ({ decision: "Deny", diagnostics: { reason: ["no-bash"] } })).f);
  assert.equal((await deny(ev({ tool: { name: "Bash" } })))?.action, "deny");
  const allow = cedarInspector(cls({ type: "cedar", url: "http://127.0.0.1:8180/v1/is_authorized" }), fake(() => ({ decision: "Allow" })).f);
  assert.equal(await allow(ev({ tool: { name: "Read" } })), null);
});

test("otel: spans follow the GenAI conventions and carry no content", () => {
  const span = toSpan(
    ev({ kind: "tool_call", tool: { name: "WebFetch", args: { url: "https://x.example" } }, url: "https://x.example/a", content: "TOP SECRET", ts: new Date().toISOString() }),
    { action: "deny", reasons: ["blocked"], ruleIds: ["r1"] },
  );
  const attrs = Object.fromEntries(span.attributes.map((a) => [a.key, Object.values(a.value)[0]]));
  assert.equal(attrs["gen_ai.operation.name"], "execute_tool");
  assert.equal(attrs["gen_ai.tool.name"], "WebFetch");
  assert.equal(attrs["gen_ai.conversation.id"], "s1");
  assert.equal(attrs["sentinel.decision"], "deny");
  assert.equal(attrs["server.address"], "x.example");
  assert.equal(span.status.code, 2);
  assert.equal(span.traceId, traceIdFor("s1"));
  assert.equal(span.traceId.length, 32);
  assert.doesNotMatch(JSON.stringify(otlpBody([span], "svc", "1")), /TOP SECRET/);
});
