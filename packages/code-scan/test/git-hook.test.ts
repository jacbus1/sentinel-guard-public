import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { addedLines, scanChanges } from "../src/git.js";
import { installHook, uninstallHook } from "../src/hook.js";

function repo(): string {
  const d = mkdtempSync(join(tmpdir(), "cs-git-"));
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { cwd: d });
  g("init", "-q", "-b", "main");
  writeFileSync(join(d, "old.py"), "eval(legacy)\n");
  g("add", ".");
  g("commit", "-qm", "base");
  return d;
}
const git = (d: string, ...a: string[]) => execFileSync("git", ["-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { cwd: d });

test("parses added line numbers from a zero-context diff", () => {
  const diff = ["diff --git a/x.py b/x.py", "--- a/x.py", "+++ b/x.py", "@@ -1,0 +2,2 @@", "+a", "+b", "@@ -9 +11 @@", "-c", "+d", "+++ /dev/null"].join("\n");
  assert.deepEqual([...addedLines(diff).get("x.py")!], [2, 3, 11]);
});

test("--staged judges only the new lines of staged files", async () => {
  const d = repo();
  writeFileSync(join(d, "old.py"), "eval(legacy)\nos.system(cmd)\n");
  writeFileSync(join(d, "new.js"), "eval(x)\n");
  writeFileSync(join(d, "unstaged.py"), "eval(y)\n");
  git(d, "add", "old.py", "new.js");
  const r = await scanChanges(d);
  assert.deepEqual(r.findings.map((f) => `${f.file}:${f.line}:${f.rule}`).sort(), ["new.js:1:js.eval", "old.py:2:py.os-system"]);
});

test("--diff compares a branch with its base", async () => {
  const d = repo();
  git(d, "checkout", "-qb", "feature");
  writeFileSync(join(d, "f.py"), "x = 1\npickle.loads(data)\n");
  git(d, "add", ".");
  git(d, "commit", "-qm", "feature");
  const r = await scanChanges(d, "main");
  assert.deepEqual(r.findings.map((f) => f.rule), ["py.pickle"]);
});

test("pre-commit hook installs, refuses to overwrite another hook, and uninstalls", async () => {
  const d = repo();
  const file = await installHook(d, "/opt/sentinel/bin.js");
  assert.ok(readFileSync(file, "utf8").includes("code scan --staged --fail-on high"));
  await installHook(d, "/opt/sentinel/bin.js"); // re-install over our own hook is fine
  assert.equal(await uninstallHook(d), file);
  assert.ok(!existsSync(file));
  writeFileSync(file, "#!/bin/sh\necho mine\n");
  await assert.rejects(() => installHook(d, "/x"), /not Sentinel's/);
  assert.equal(await uninstallHook(d), undefined);
});
