import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { scanLocal } from "../src/localScan.js";
import { checkProject } from "../src/projects.js";
import { KNOWN_PORTS, probeNoAuth } from "../src/services.js";

const tmp = () => mkdtempSync(join(tmpdir(), "hg-test-"));

test("flags exposed risky services, ignores local ones and allowed ports", async () => {
  const r = await scanLocal({
    listPorts: async () => [
      { address: "0.0.0.0", port: 27017, family: 4, process: "mongod" },
      { address: "127.0.0.1", port: 5432, family: 4 },
      { address: "0.0.0.0", port: 22, family: 4 },
      { address: "::", port: 7777, family: 6 },
    ],
    listDocker: async () => [{ container: "db", image: "postgres", hostIp: "0.0.0.0", hostPort: 5433, containerPort: 5432 }],
    allowed_exposed_ports: [22],
    probe: false,
  });
  const byRule = (rule: string) => r.findings.filter((f) => f.rule === rule);
  assert.equal(byRule("exposed-service").length, 1);
  assert.equal(byRule("exposed-service")[0]!.severity, "critical");
  assert.equal(byRule("exposed-port")[0]!.target, ":::7777");
  assert.equal(byRule("docker-published")[0]!.severity, "high");
  assert.ok(!r.findings.some((f) => f.target.endsWith(":22") || f.target.endsWith(":5432")));
});

test("services that answer without a password are reported", async () => {
  const r = await scanLocal({
    listPorts: async () => [{ address: "127.0.0.1", port: 6379, family: 4 }],
    listDocker: async () => undefined,
    probeFn: async () => "open",
  });
  const f = r.findings.find((x) => x.rule === "no-auth");
  assert.ok(f);
  assert.equal(f.severity, "high"); // local only: one step below the exposed severity
});

test("redis probe against a fake server", async () => {
  for (const [reply, expected] of [
    ["+PONG\r\n", "open"],
    ["-NOAUTH Authentication required.\r\n", "protected"],
  ] as const) {
    const srv = createServer((s) => s.once("data", () => s.end(reply)));
    await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
    const port = (srv.address() as { port: number }).port;
    assert.equal(await probeNoAuth(KNOWN_PORTS[6379]!, port), expected);
    srv.close();
  }
});

test("probes refuse to touch other machines", async () => {
  await assert.rejects(probeNoAuth(KNOWN_PORTS[6379]!, 6379, "10.0.0.5"));
});

test("project checks: .env in git, public folder, debug and CORS", async () => {
  const dir = tmp();
  execFileSync("git", ["init", "-q", dir]);
  writeFileSync(join(dir, ".env"), "SECRET_KEY=abc\n");
  mkdirSync(join(dir, "public"));
  writeFileSync(join(dir, "public", ".env"), "X=1\n");
  writeFileSync(join(dir, "settings.py"), "DEBUG = True\n");
  writeFileSync(join(dir, "server.js"), "app.use(cors({ origin: '*', credentials: true }))\n");
  writeFileSync(join(dir, ".env.example"), "SECRET_KEY=\n");
  let rules = (await checkProject(dir)).map((f) => f.rule).sort();
  assert.ok(rules.includes("env-not-ignored"));
  assert.ok(rules.includes("env-in-public-dir"));
  assert.ok(rules.includes("django-debug"));
  assert.ok(rules.includes("cors-any-origin-credentials"));

  execFileSync("git", ["-C", dir, "add", ".env"]);
  rules = (await checkProject(dir)).map((f) => f.rule);
  assert.ok(rules.includes("env-committed"));

  const clean = tmp();
  execFileSync("git", ["init", "-q", clean]);
  writeFileSync(join(clean, ".gitignore"), ".env\n");
  writeFileSync(join(clean, ".env"), "A=1\n");
  const f = await checkProject(clean);
  assert.ok(!f.some((x) => x.rule.startsWith("env-not") || x.rule === "env-committed"));
});
