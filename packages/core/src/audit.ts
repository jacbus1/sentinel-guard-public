// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Append-only, hash-chained audit log stored as JSON Lines.
 * Each record carries the hash of the record before it, so any edit, deletion or
 * reordering breaks the chain and `sentinel audit verify` reports where.
 * Secrets are redacted before a record is written.
 */
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalJson } from "./canonical.js";
import { redactValue } from "./redact.js";

export const GENESIS_HASH = "0".repeat(64);

export interface AuditRecord {
  seq: number;
  ts: string;
  type: string;
  data: unknown;
  prevHash: string;
  hash: string;
}

export function hashRecord(r: Omit<AuditRecord, "hash">): string {
  return createHash("sha256")
    .update(r.prevHash)
    .update("\n")
    .update(canonicalJson({ seq: r.seq, ts: r.ts, type: r.type, data: r.data }))
    .digest("hex");
}

export class AuditLog {
  private seq = 0;
  private prevHash = GENESIS_HASH;

  constructor(readonly file: string) {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    if (existsSync(file)) {
      const lines = readFileSync(file, "utf8").split("\n").filter((l) => l.trim() !== "");
      const last = lines.at(-1);
      if (last) {
        const rec = JSON.parse(last) as AuditRecord;
        this.seq = rec.seq;
        this.prevHash = rec.hash;
      }
    }
  }

  append(type: string, data: unknown): AuditRecord {
    const base = {
      seq: this.seq + 1,
      ts: new Date().toISOString(),
      type,
      data: redactValue(data),
      prevHash: this.prevHash,
    };
    const rec: AuditRecord = { ...base, hash: hashRecord(base) };
    appendFileSync(this.file, JSON.stringify(rec) + "\n", { encoding: "utf8", mode: 0o600 });
    this.seq = rec.seq;
    this.prevHash = rec.hash;
    return rec;
  }

  get head(): { seq: number; hash: string } {
    return { seq: this.seq, hash: this.prevHash };
  }
}

export interface VerifyResult {
  ok: boolean;
  records: number;
  /** 1-based line number of the first broken record. */
  brokenAt?: number;
  error?: string;
}

export function verifyAuditFile(file: string): VerifyResult {
  if (!existsSync(file)) return { ok: true, records: 0 };
  const lines = readFileSync(file, "utf8").split("\n");
  let prev = GENESIS_HASH;
  let expectedSeq = 1;
  let count = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim() === "") continue;
    let rec: AuditRecord;
    try {
      rec = JSON.parse(line) as AuditRecord;
    } catch {
      return { ok: false, records: count, brokenAt: i + 1, error: "line is not valid JSON" };
    }
    if (rec.seq !== expectedSeq) return { ok: false, records: count, brokenAt: i + 1, error: `expected seq ${expectedSeq}, found ${rec.seq}` };
    if (rec.prevHash !== prev) return { ok: false, records: count, brokenAt: i + 1, error: "prevHash does not match the previous record" };
    const { hash, ...rest } = rec;
    if (hashRecord(rest) !== hash) return { ok: false, records: count, brokenAt: i + 1, error: "record content does not match its hash" };
    prev = hash;
    expectedSeq++;
    count++;
  }
  return { ok: true, records: count };
}
