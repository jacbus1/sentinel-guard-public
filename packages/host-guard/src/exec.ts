// Modified for the public source edition, 2026-12-16. See NOTICE.
import { childEnvironment } from "@sentinel-guard/core";
import { execFile } from "node:child_process";

/** Runs a program without a shell (arguments are never interpreted). Resolves with stdout, or undefined on failure. */
export function run(cmd: string, args: string[], timeoutMs = 10_000): Promise<string | undefined> {
  return new Promise((resolve) => {
    execFile(cmd, args, { env: childEnvironment(), timeout: timeoutMs, windowsHide: true, maxBuffer: 8 * 1024 * 1024 }, (err, stdout) => {
      resolve(err ? undefined : stdout);
    });
  });
}

/** Like run(), but reports the error message too. */
export function runChecked(cmd: string, args: string[], timeoutMs = 10_000): Promise<{ ok: boolean; out: string; err?: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { env: childEnvironment(), timeout: timeoutMs, windowsHide: true, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve(err ? { ok: false, out: stdout, err: (stderr || err.message).trim() } : { ok: true, out: stdout });
    });
  });
}
