import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { langOf } from "../src/rules.js";
import { listFiles, readIgnore, scanFolder, scanText } from "../src/scanner.js";

const tmp = () => mkdtempSync(join(tmpdir(), "cs-test-"));
const rules = (file: string, code: string) => scanText(file, code).map((f) => f.rule);
// Built from pieces so secret scanners do not flag this test file.
const AWS = "AKIA" + "Z7XQ4ABCDEFGHIJK";

test("language detection", () => {
  assert.equal(langOf("src/a.tsx"), "js");
  assert.equal(langOf("Dockerfile"), "docker");
  assert.equal(langOf("deploy/api.Dockerfile"), "docker");
  assert.equal(langOf("x.py"), "py");
  assert.equal(langOf("README.md"), undefined);
});

test("finds injection in each language and leaves safe code alone", () => {
  assert.ok(rules("a.js", "exec(`rm -rf ${dir}`)").includes("js.child-process-interpolation"));
  assert.deepEqual(rules("a.js", 'execFile("ls", [dir])'), []);
  assert.ok(rules("a.ts", "await db.query(`SELECT * FROM u WHERE id=${id}`)").includes("js.sql-interpolation"));
  assert.deepEqual(rules("a.ts", 'await db.query("SELECT * FROM u WHERE id=$1", [id])'), []);
  assert.ok(rules("a.py", 'cur.execute("SELECT * FROM u WHERE id=%s" % uid)').includes("py.sql-interpolation"));
  assert.deepEqual(rules("a.py", 'cur.execute("SELECT * FROM u WHERE id=%s", (uid,))'), []);
  assert.ok(rules("a.py", "yaml.load(f)").includes("py.yaml-load"));
  assert.deepEqual(rules("a.py", "yaml.load(f, Loader=yaml.SafeLoader)"), []);
  assert.deepEqual(rules("a.py", "ast.literal_eval(s)"), []);
  assert.ok(rules("a.php", "system('ping ' . $_GET['host']);").includes("php.command-injection"));
  assert.ok(rules("a.php", "include($_GET['page']);").includes("php.file-inclusion"));
  assert.ok(rules("a.go", 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", id))').includes("go.sql-sprintf"));
  assert.ok(rules("a.go", "tls.Config{InsecureSkipVerify: true}").includes("tls.verification-off"));
  assert.ok(rules("A.java", 'stmt.executeQuery("SELECT * FROM t WHERE id=" + id);').includes("java.sql-concat"));
});

test("Dockerfile: unpinned base flagged, build stages are not", () => {
  const f = scanText("Dockerfile", "FROM node:22-alpine AS build\nRUN npm ci\nFROM build AS final\nFROM ubuntu\n");
  assert.deepEqual(f.map((x) => `${x.rule}:${x.line}`), ["docker.latest-tag:4"]);
});

test("secrets: provider keys are critical and redacted in the snippet; placeholders are ignored", () => {
  const f = scanText("config.js", `const k = "${AWS}";`);
  assert.equal(f[0]!.severity, "critical");
  assert.ok(!f[0]!.snippet!.includes(AWS));
  assert.equal(scanText("a.py", 'API_KEY = "s3cretValue9a8b7c"')[0]!.rule, "secret.hardcoded-credential");
  assert.deepEqual(scanText("a.py", 'API_KEY = "your-api-key-here1"'), []);
  assert.deepEqual(scanText("a.ts", "const password = process.env.DB_PASSWORD;"), []);
  assert.deepEqual(scanText("a.py", 'password = "${DB_PASSWORD}"'), []);
  const url = scanText("a.yml", "url: postgres://app:Hunter2pass@db.example.com/app");
  assert.equal(url[0]!.rule, "secret.url-credentials");
  assert.equal(url[0]!.severity, "high");
  assert.equal(scanText("a.yml", "url: postgres://app:Hunter2pass@localhost/app")[0]!.severity, "medium");
});

test("sentinel-ignore silences a line; onlyLines limits the scan", () => {
  assert.deepEqual(scanText("a.py", "eval(x)  # sentinel-ignore"), []);
  const code = "eval(a)\nx = 1\neval(b)\n";
  assert.deepEqual(scanText("a.py", code, new Set([3])).map((f) => f.line), [3]);
});

test("finding ids follow the line's text, not its number", () => {
  const a = scanText("a.py", "eval(x)")[0]!.id;
  const b = scanText("a.py", "\n\n\neval(x)")[0]!.id;
  assert.equal(a, b);
});

test("folder walk skips dependencies, lock files and ignored paths", () => {
  const d = tmp();
  mkdirSync(join(d, "node_modules/x"), { recursive: true });
  mkdirSync(join(d, "src"));
  mkdirSync(join(d, "fixtures"));
  writeFileSync(join(d, "node_modules/x/i.js"), "eval(a)");
  writeFileSync(join(d, "src/a.js"), "eval(a)");
  writeFileSync(join(d, "fixtures/b.js"), "eval(b)");
  writeFileSync(join(d, "package-lock.json"), "{}");
  writeFileSync(join(d, ".sentinelignore"), "# test data\nfixtures/\n");
  assert.deepEqual(listFiles(d, readIgnore(d)).sort(), [".sentinelignore", "src/a.js"]);
  assert.deepEqual(scanFolder(d).map((f) => f.file), ["src/a.js"]);
});

test("text inside strings, regexes and comments does not trigger code rules", () => {
  assert.deepEqual(rules("a.ts", 'const title = "eval() runs text as code";'), []);
  assert.deepEqual(rules("a.ts", "const re = /rejectUnauthorized\\s*:\\s*false/;"), []);
  assert.deepEqual(rules("a.ts", "// never call eval(x) here"), []);
  assert.deepEqual(rules("a.py", "# os.system(cmd) is unsafe"), []);
  assert.deepEqual(rules("a.ts", "const x = a / b; eval(y)"), ["js.eval"]);
  assert.deepEqual(rules("a.py", 'print("x"); os.system(cmd)'), ["py.os-system"]);
});
