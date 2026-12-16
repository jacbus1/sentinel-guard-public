/** File integrity monitoring: remembers a fingerprint of important files and reports changes. */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export interface FilePrint {
  sha256: string;
  size: number;
}

export type Baseline = Record<string, FilePrint>;

export interface FimChange {
  path: string;
  change: "modified" | "added" | "removed";
}

const MAX_HASH = 64 * 1024 * 1024;
const MAX_FILES = 50_000;

function fingerprint(path: string): FilePrint | undefined {
  try {
    const st = statSync(path);
    if (!st.isFile()) return undefined;
    if (st.size > MAX_HASH) return { sha256: `size:${st.size}:mtime:${st.mtimeMs}`, size: st.size };
    return { sha256: createHash("sha256").update(readFileSync(path)).digest("hex"), size: st.size };
  } catch {
    return undefined;
  }
}

export function snapshot(paths: string[]): Baseline {
  const out: Baseline = {};
  let n = 0;
  const visit = (p: string) => {
    if (n >= MAX_FILES) return;
    let st;
    try {
      st = statSync(p);
    } catch {
      return;
    }
    if (st.isDirectory()) {
      let names: string[] = [];
      try {
        names = readdirSync(p);
      } catch {
        return;
      }
      for (const name of names) if (name !== "node_modules" && name !== ".git") visit(join(p, name));
    } else if (st.isFile()) {
      const fp = fingerprint(p);
      if (fp) {
        out[p] = fp;
        n++;
      }
    }
  };
  for (const p of paths) visit(p);
  return out;
}

export function diff(before: Baseline, after: Baseline): FimChange[] {
  const changes: FimChange[] = [];
  for (const [p, fp] of Object.entries(after)) {
    const old = before[p];
    if (!old) changes.push({ path: p, change: "added" });
    else if (old.sha256 !== fp.sha256) changes.push({ path: p, change: "modified" });
  }
  for (const p of Object.keys(before)) if (!(p in after)) changes.push({ path: p, change: "removed" });
  return changes.sort((a, b) => a.path.localeCompare(b.path));
}

export class FileIntegrity {
  constructor(
    private file: string,
    readonly paths: string[],
  ) {}

  hasBaseline(): boolean {
    return existsSync(this.file);
  }

  baseline(): number {
    const b = snapshot(this.paths);
    mkdirSync(dirname(this.file), { recursive: true });
    writeFileSync(this.file, JSON.stringify(b), { mode: 0o600 });
    return Object.keys(b).length;
  }

  /** Compares with the stored baseline, then stores the new state so each change is reported once. */
  check(): FimChange[] {
    if (!this.hasBaseline()) {
      this.baseline();
      return [];
    }
    const before = JSON.parse(readFileSync(this.file, "utf8")) as Baseline;
    const now = snapshot(this.paths);
    const changes = diff(before, now);
    if (changes.length) writeFileSync(this.file, JSON.stringify(now), { mode: 0o600 });
    return changes;
  }
}
