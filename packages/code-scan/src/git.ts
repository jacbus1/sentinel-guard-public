// Modified for the public source edition, 2026-12-16. See NOTICE.
import { childEnvironment } from "@sentinel-guard/core";
/**
 * Git helpers so only new code is judged: the lines staged for a commit, or the lines a branch adds.
 */
import { tr } from "@sentinel-guard/core";
import { execFile } from "node:child_process";
import { scanBuffer } from "./scanner.js";
import type { CodeFinding } from "./types.js";

export function git(cwd: string, args: string[]): Promise<{ ok: boolean; out: Buffer; err: string }> {
  return new Promise((resolve) => {
    execFile("git", args, { env: childEnvironment(), cwd, encoding: "buffer", maxBuffer: 64 * 1024 * 1024, windowsHide: true, timeout: 60_000 }, (err, stdout, stderr) => {
      resolve({ ok: !err, out: stdout ?? Buffer.alloc(0), err: (stderr?.toString() || err?.message || "").trim() });
    });
  });
}

/** Parses `git diff -U0` output into the added line numbers of each file (new side). */
export function addedLines(diff: string): Map<string, Set<number>> {
  const out = new Map<string, Set<number>>();
  let file: string | undefined;
  for (const line of diff.split("\n")) {
    if (line.startsWith("+++ ")) {
      const p = line.slice(4).trim();
      file = p === "/dev/null" ? undefined : p.replace(/^b\//, "").replace(/^"b\//, "").replace(/"$/, "");
      if (file && !out.has(file)) out.set(file, new Set());
      continue;
    }
    const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (h && file) {
      const start = Number(h[1]);
      const count = h[2] === undefined ? 1 : Number(h[2]);
      const set = out.get(file)!;
      for (let i = 0; i < count; i++) set.add(start + i);
    }
  }
  for (const [f, s] of out) if (!s.size) out.delete(f);
  return out;
}

export async function repoRoot(cwd: string): Promise<string | undefined> {
  const r = await git(cwd, ["rev-parse", "--show-toplevel"]);
  return r.ok ? r.out.toString().trim() : undefined;
}

export interface DiffScan {
  root: string;
  files: string[];
  findings: CodeFinding[];
}

/**
 * Scans only the lines that are new: staged changes (`base` undefined) or what HEAD adds
 * compared with `base` (a branch, tag or commit; the merge base is used).
 */
export async function scanChanges(cwd: string, base?: string, ignore: RegExp[] = []): Promise<DiffScan> {
  const root = await repoRoot(cwd);
  if (!root) throw new Error(tr("{path} is not inside a git repository.", { path: cwd }));
  const range = base === undefined ? ["--cached"] : [`${base}...HEAD`];
  const d = await git(root, ["-c", "core.quotepath=off", "diff", ...range, "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR"]);
  if (!d.ok) throw new Error(`git diff failed: ${d.err}`);
  const lines = addedLines(d.out.toString("utf8"));
  const findings: CodeFinding[] = [];
  const files: string[] = [];
  for (const [file, set] of lines) {
    if (ignore.some((re) => re.test(file))) continue;
    // Read the new version from git (the index for staged changes), not from the working tree.
    const spec = base === undefined ? `:${file}` : `HEAD:${file}`;
    const blob = await git(root, ["show", spec]);
    if (!blob.ok) continue;
    files.push(file);
    findings.push(...scanBuffer(file, blob.out, set));
  }
  return { root, files, findings };
}
