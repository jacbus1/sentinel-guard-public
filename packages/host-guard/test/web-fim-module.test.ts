import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AssetRegistry } from "../src/assets.js";
import { FileIntegrity } from "../src/fim.js";
import { FindingTracker } from "../src/module.js";
import { checkWebsite } from "../src/website.js";

const tmp = () => mkdtempSync(join(tmpdir(), "hg-test-"));

test("assets: localhost is verified at once, other sites need proof", async () => {
  const reg = new AssetRegistry(join(tmp(), "assets.json"));
  assert.equal(reg.add("http://localhost:3000").verified, true);
  const a = reg.add("example.com");
  assert.equal(a.url, "https://example.com");
  assert.equal(a.verified, false);
  assert.throws(() => reg.add("ftp://example.com"));
  assert.throws(() => reg.add("https://user:pw@example.com"));

  const wrong = await reg.verify(a.id, { resolveTxt: async () => [["sentinel-verify=nope"]], fetch: (async () => new Response("nope")) as typeof fetch });
  assert.equal(wrong.ok, false);
  const viaDns = await reg.verify(a.id, { resolveTxt: async () => [[`sentinel-verify=${a.token}`]] });
  assert.equal(viaDns.ok, true);
  assert.equal(new AssetRegistry(reg.file).get(a.id)?.verified, true, "saved to disk");

  const b = reg.add("https://other.example.org");
  const viaFile = await reg.verify(b.id, {
    resolveTxt: async () => {
      throw new Error("ENOTFOUND");
    },
    fetch: (async (u: string | URL | Request) => new Response(String(u).endsWith("/.well-known/sentinel-verify.txt") ? b.token : "")) as typeof fetch,
  });
  assert.equal(viaFile.ok, true);
});

test("website checks find missing headers and exposed files", async () => {
  const srv = createServer((req, res) => {
    if (req.url === "/.env") return res.writeHead(200, { "content-type": "text/plain" }).end("DB_PASSWORD=hunter2\n");
    if (req.url === "/.git/HEAD") return res.writeHead(404).end("not found");
    if (req.url === "/phpinfo.php") return res.writeHead(200, { "content-type": "text/html" }).end("<html>Welcome</html>");
    res.writeHead(200, { server: "nginx/1.18.0", "content-type": "text/html" }).end("<html>hi</html>");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  const reg = new AssetRegistry(join(tmp(), "assets.json"));
  const a = reg.add(`http://127.0.0.1:${port}`);
  const r = await checkWebsite(a);
  srv.close();
  const rules = r.findings.map((f) => f.rule);
  assert.equal(r.up, true);
  assert.ok(rules.includes("sensitive-file"));
  assert.equal(r.findings.filter((f) => f.rule === "sensitive-file").length, 1, "soft pages are not reported");
  assert.ok(rules.includes("missing-csp"));
  assert.ok(rules.includes("version-leak-server"));
  assert.ok(!rules.includes("no-https-redirect"), "localhost needs no HTTPS");
});

test("unverified websites are never checked", async () => {
  const reg = new AssetRegistry(join(tmp(), "assets.json"));
  await assert.rejects(checkWebsite(reg.add("https://example.com")), /not verified/);
});

test("a site that is down is reported", async () => {
  const reg = new AssetRegistry(join(tmp(), "assets.json"));
  const r = await checkWebsite(reg.add("http://127.0.0.1:1"));
  assert.equal(r.up, false);
  assert.equal(r.findings[0]!.rule, "site-down");
});

test("file integrity reports each change once", () => {
  const dir = tmp();
  writeFileSync(join(dir, "a.conf"), "one");
  writeFileSync(join(dir, "b.conf"), "two");
  const fim = new FileIntegrity(join(tmp(), "fim.json"), [dir]);
  assert.equal(fim.baseline(), 2);
  assert.deepEqual(fim.check(), []);
  writeFileSync(join(dir, "a.conf"), "changed");
  writeFileSync(join(dir, "c.conf"), "new");
  assert.deepEqual(
    fim.check().map((c) => [c.change, c.path.endsWith("a.conf") ? "a" : "c"]),
    [
      ["modified", "a"],
      ["added", "c"],
    ],
  );
  assert.deepEqual(fim.check(), []);
});

test("finding tracker alerts on new and fixed problems only", () => {
  const t = new FindingTracker(join(tmp(), "findings.json"));
  const f = { id: "x@1", rule: "x", severity: "high" as const, title: "X", target: "1" };
  assert.equal(t.update("local", [f]).added.length, 1);
  assert.equal(t.update("local", [f]).added.length, 0);
  assert.equal(t.update("site:a", []).fixed.length, 0, "other scopes are untouched");
  assert.equal(t.update("local", []).fixed.length, 1);
});
