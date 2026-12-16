/**
 * Blocks attacking IP addresses in the host firewall, for a limited time.
 *   mode off      : never block (default)
 *   mode dry_run  : record what would be blocked, change nothing
 *   mode enforce  : add a firewall rule, remove it when it expires
 * Backends: ufw, iptables (Linux), pf (macOS), Windows Firewall (netsh), or your own command.
 * Commands run without a shell and the address is validated first, so log content can never
 * become a command. Loopback, private ranges (unless allowed) and your allowlist are never blocked.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { dirname } from "node:path";
import { runChecked } from "./exec.js";

export type BlockMode = "off" | "dry_run" | "enforce";
export type Backend = "auto" | "ufw" | "iptables" | "pf" | "windows" | "command";

export interface BlockerConfig {
  mode?: BlockMode;
  backend?: Backend;
  duration_minutes?: number;
  allowlist?: string[];
  block_private?: boolean;
  max_active?: number;
  command?: { block: string[]; unblock: string[] };
}

export interface BlockEntry {
  ip: string;
  reason: string;
  at: string;
  expiresAt: string;
  applied: boolean;
  backend: string;
  error?: string;
}

function v4ToBig(ip: string): bigint {
  return ip.split(".").reduce((acc, o) => (acc << 8n) + BigInt(Number(o)), 0n);
}

function v6ToBig(ip: string): bigint {
  let s = ip.toLowerCase().replace(/%.*$/, "");
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = v4ToBig(v4[1]!);
    s = s.replace(v4[1]!, `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`);
  }
  const [head, tail] = s.split("::") as [string, string | undefined];
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const groups = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g || "0", 16)), 0n);
}

/** True when ip falls inside cidr (or equals it). Works for IPv4 and IPv6. */
export function inCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  const fam = isIP(ip);
  if (!base || fam === 0 || isIP(base) !== fam) {
    // IPv4-mapped IPv6 vs IPv4
    const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    return mapped ? inCidr(mapped[1]!, cidr) : false;
  }
  const width = fam === 4 ? 32 : 128;
  const bits = bitsRaw === undefined ? width : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  const a = fam === 4 ? v4ToBig(ip) : v6ToBig(ip);
  const b = fam === 4 ? v4ToBig(base) : v6ToBig(base);
  const shift = BigInt(width - bits);
  return a >> shift === b >> shift;
}

const NEVER = ["127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8"];
const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"];

export function blockCommands(backend: Exclude<Backend, "auto">, ip: string, custom?: BlockerConfig["command"]): { block: string[]; unblock: string[] } {
  const v6 = isIP(ip) === 6;
  switch (backend) {
    case "ufw":
      return { block: ["ufw", "insert", "1", "deny", "from", ip, "comment", "sentinel"], unblock: ["ufw", "--force", "delete", "deny", "from", ip] };
    case "iptables": {
      const bin = v6 ? "ip6tables" : "iptables";
      const rule = ["INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "sentinel"];
      return { block: [bin, "-I", ...rule], unblock: [bin, "-D", ...rule] };
    }
    case "pf":
      return { block: ["pfctl", "-t", "sentinel", "-T", "add", ip], unblock: ["pfctl", "-t", "sentinel", "-T", "delete", ip] };
    case "windows": {
      const name = `name=Sentinel block ${ip}`;
      return {
        block: ["netsh", "advfirewall", "firewall", "add", "rule", name, "dir=in", "action=block", `remoteip=${ip}`],
        unblock: ["netsh", "advfirewall", "firewall", "delete", "rule", name],
      };
    }
    case "command": {
      if (!custom?.block?.length || !custom.unblock?.length) throw new Error("backend 'command' needs command.block and command.unblock");
      const fill = (a: string[]) => a.map((x) => x.split("{ip}").join(ip));
      return { block: fill(custom.block), unblock: fill(custom.unblock) };
    }
  }
}

export function autoBackend(platform: NodeJS.Platform = process.platform): Exclude<Backend, "auto" | "command"> {
  if (platform === "win32") return "windows";
  if (platform === "darwin") return "pf";
  return "ufw";
}

export type Runner = (argv: string[]) => Promise<{ ok: boolean; err?: string }>;

export class Blocker {
  private entries: BlockEntry[] = [];
  readonly mode: BlockMode;
  readonly backend: Exclude<Backend, "auto">;
  private timer?: NodeJS.Timeout;

  constructor(
    private file: string,
    private cfg: BlockerConfig = {},
    private runner: Runner = async (argv) => runChecked(argv[0]!, argv.slice(1)),
    private now: () => number = Date.now,
  ) {
    this.mode = cfg.mode ?? "off";
    this.backend = !cfg.backend || cfg.backend === "auto" ? autoBackend() : cfg.backend;
    if (existsSync(file)) this.entries = JSON.parse(readFileSync(file, "utf8")) as BlockEntry[];
  }

  private save(): void {
    mkdirSync(dirname(this.file), { recursive: true });
    writeFileSync(this.file, JSON.stringify(this.entries, null, 2), { mode: 0o600 });
  }

  list(): BlockEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  /** Why an address must not be blocked, or undefined when it may be. */
  protectedReason(ip: string): string | undefined {
    if (isIP(ip) === 0) return "not a valid IP address";
    if (NEVER.some((c) => inCidr(ip, c))) return "loopback or reserved address";
    if (!this.cfg.block_private && PRIVATE.some((c) => inCidr(ip, c))) return "private network address (set block_private: true to allow)";
    if ((this.cfg.allowlist ?? []).some((c) => inCidr(ip, c))) return "in your allowlist";
    return undefined;
  }

  async block(ip: string, reason: string): Promise<{ status: "blocked" | "would_block" | "already" | "skipped" | "failed" | "off"; detail?: string; entry?: BlockEntry }> {
    if (this.mode === "off") return { status: "off" };
    const why = this.protectedReason(ip);
    if (why) return { status: "skipped", detail: why };
    const active = this.entries.find((e) => e.ip === ip);
    if (active) return { status: "already", entry: active };
    if (this.entries.length >= (this.cfg.max_active ?? 500)) return { status: "skipped", detail: "too many active blocks" };
    const t = this.now();
    const entry: BlockEntry = {
      ip,
      reason: reason.slice(0, 300),
      at: new Date(t).toISOString(),
      expiresAt: new Date(t + (this.cfg.duration_minutes ?? 60) * 60_000).toISOString(),
      applied: false,
      backend: this.mode === "dry_run" ? "dry_run" : this.backend,
    };
    if (this.mode === "enforce") {
      const r = await this.runner(blockCommands(this.backend, ip, this.cfg.command).block);
      if (!r.ok) return { status: "failed", detail: r.err ?? "firewall command failed" };
      entry.applied = true;
    }
    this.entries.push(entry);
    this.save();
    return { status: this.mode === "enforce" ? "blocked" : "would_block", entry };
  }

  async unblock(ip: string): Promise<boolean> {
    const e = this.entries.find((x) => x.ip === ip);
    if (!e) return false;
    if (e.applied) {
      const r = await this.runner(blockCommands(e.backend as Exclude<Backend, "auto">, ip, this.cfg.command).unblock);
      if (!r.ok) {
        e.error = r.err ?? "unblock failed";
        this.save();
        return false;
      }
    }
    this.entries = this.entries.filter((x) => x !== e);
    this.save();
    return true;
  }

  /** Removes blocks whose time is up. Returns the addresses released. */
  async sweep(): Promise<string[]> {
    const t = this.now();
    const done: string[] = [];
    for (const e of [...this.entries]) {
      if (Date.parse(e.expiresAt) <= t && (await this.unblock(e.ip))) done.push(e.ip);
    }
    return done;
  }

  startSweeper(intervalMs = 60_000, onRelease?: (ips: string[]) => void): void {
    this.timer = setInterval(() => {
      void this.sweep().then((ips) => ips.length && onRelease?.(ips));
    }, intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }
}
