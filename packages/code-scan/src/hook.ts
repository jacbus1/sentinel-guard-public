/**
 * Git pre-commit hook: every commit is scanned (only the lines it adds) and blocked when it holds
 * a secret or a high-risk problem. `git commit --no-verify` still skips it, on purpose.
 */
import { tr } from "@sentinel-guard/core";
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { git, repoRoot } from "./git.js";

const MARK = "# sentinel-guard code-scan hook";

export function hookScript(bin: string, failOn: string): string {
  const node = process.execPath.replace(/\\/g, "/");
  const b = bin.replace(/\\/g, "/");
  return `#!/bin/sh
${MARK}
# Scans the lines this commit adds. Remove with: sentinel code hook uninstall
"${node}" "${b}" code scan --staged --fail-on ${failOn} || {
  echo ""
  echo "Sentinel blocked this commit. Fix the problems above, or add 'sentinel-ignore' in a comment on a line you have checked."
  exit 1
}
`;
}

async function hooksDir(repo: string): Promise<string> {
  const root = await repoRoot(repo);
  if (!root) throw new Error(tr("{path} is not a git repository.", { path: repo }));
  const r = await git(root, ["rev-parse", "--git-path", "hooks"]);
  const p = r.out.toString().trim() || ".git/hooks";
  return isAbsolute(p) ? p : resolve(root, p);
}

export async function installHook(repo: string, bin: string, o: { force?: boolean; failOn?: string } = {}): Promise<string> {
  const dir = await hooksDir(repo);
  const file = join(dir, "pre-commit");
  if (existsSync(file)) {
    const cur = readFileSync(file, "utf8");
    if (!cur.includes(MARK) && !o.force) {
      throw new Error(tr("{file} already exists and is not Sentinel's. Add this line to it instead:\n  sentinel code scan --staged || exit 1\n(or run again with --force to replace it)", { file }));
    }
  }
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, hookScript(bin, o.failOn ?? "high"));
  chmodSync(file, 0o755);
  return file;
}

export async function uninstallHook(repo: string): Promise<string | undefined> {
  const file = join(await hooksDir(repo), "pre-commit");
  if (!existsSync(file) || !readFileSync(file, "utf8").includes(MARK)) return undefined;
  unlinkSync(file);
  return file;
}
