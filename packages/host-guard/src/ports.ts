/**
 * Lists TCP ports that are listening on this machine, on every OS, without native modules:
 *   Linux   /proc/net/tcp and tcp6 (process names from /proc/<pid>/fd when readable)
 *   macOS   lsof -nP -iTCP -sTCP:LISTEN
 *   Windows netstat -ano -p TCP / TCPv6 (process names from tasklist)
 */
import { readFileSync, readdirSync, readlinkSync } from "node:fs";
import { run } from "./exec.js";

export interface ListeningPort {
  address: string;
  port: number;
  family: 4 | 6;
  pid?: number;
  process?: string;
}

export type Exposure = "local" | "network";

export function exposureOf(address: string): Exposure {
  const a = address.replace(/^\[|\]$/g, "").toLowerCase();
  if (a === "::1" || a.startsWith("127.") || a === "localhost" || a.startsWith("::ffff:127.")) return "local";
  return "network";
}

function hexToIPv4(hex: string): string {
  const n = parseInt(hex, 16);
  return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255].join(".");
}

function hexToIPv6(hex: string): string {
  // /proc stores four 32-bit words, each in host (little-endian) byte order.
  const bytes: string[] = [];
  for (let w = 0; w < 4; w++) {
    const word = hex.slice(w * 8, w * 8 + 8);
    for (let b = 3; b >= 0; b--) bytes.push(word.slice(b * 2, b * 2 + 2));
  }
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i]! + bytes[i + 1]!).replace(/^0{1,3}/, ""));
  const full = groups.join(":");
  if (full === "0:0:0:0:0:0:0:0") return "::";
  if (full === "0:0:0:0:0:0:0:1") return "::1";
  const v4mapped = full.match(/^0:0:0:0:0:ffff:([0-9a-f]+):([0-9a-f]+)$/);
  if (v4mapped) {
    const hi = parseInt(v4mapped[1]!, 16);
    const lo = parseInt(v4mapped[2]!, 16);
    return `::ffff:${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return full.replace(/(^|:)0(:0)+(:|$)/, "::");
}

/** Parses /proc/net/tcp or tcp6 text. Returns listening sockets with their inode. */
export function parseProcNetTcp(text: string, family: 4 | 6): (ListeningPort & { inode: string })[] {
  const out: (ListeningPort & { inode: string })[] = [];
  for (const line of text.split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10 || f[3] !== "0A") continue;
    const [addrHex, portHex] = f[1]!.split(":");
    if (!addrHex || !portHex) continue;
    out.push({
      address: family === 4 ? hexToIPv4(addrHex) : hexToIPv6(addrHex),
      port: parseInt(portHex, 16),
      family,
      inode: f[9]!,
    });
  }
  return out;
}

/** Parses `lsof -nP -iTCP -sTCP:LISTEN` output (macOS, also Linux). */
export function parseLsof(text: string): ListeningPort[] {
  const out: ListeningPort[] = [];
  for (const line of text.split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 9) continue;
    const name = f.slice(8).join(" ").replace(/\s*\(LISTEN\)\s*$/, "");
    const m = name.match(/^(.*):(\d+)$/);
    if (!m) continue;
    let address = m[1]!.replace(/^\[|\]$/g, "");
    const family = f[4] === "IPv6" ? 6 : 4;
    if (address === "*") address = family === 6 ? "::" : "0.0.0.0";
    out.push({ address, port: Number(m[2]), family, pid: Number(f[1]), process: f[0] });
  }
  return out;
}

/** Parses Windows `netstat -ano` output. */
export function parseNetstatWindows(text: string): ListeningPort[] {
  const out: ListeningPort[] = [];
  for (const line of text.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f[0] !== "TCP" || f[3] !== "LISTENING") continue;
    const m = f[1]!.match(/^\[?(.*?)\]?:(\d+)$/);
    if (!m) continue;
    const address = m[1]!.replace(/%\d+$/, "");
    out.push({ address, port: Number(m[2]), family: address.includes(":") ? 6 : 4, pid: Number(f[4]) });
  }
  return out;
}

/** Parses `tasklist /fo csv /nh` into pid -> image name. */
export function parseTasklist(text: string): Map<number, string> {
  const map = new Map<number, string>();
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^"([^"]+)","(\d+)"/);
    if (m) map.set(Number(m[2]), m[1]!);
  }
  return map;
}

function linuxProcessByInode(): Map<string, { pid: number; process: string }> {
  const map = new Map<string, { pid: number; process: string }>();
  let pids: string[] = [];
  try {
    pids = readdirSync("/proc").filter((d) => /^\d+$/.test(d));
  } catch {
    return map;
  }
  for (const pid of pids) {
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue;
    }
    let comm: string | undefined;
    for (const fd of fds) {
      try {
        const link = readlinkSync(`/proc/${pid}/fd/${fd}`);
        const m = link.match(/^socket:\[(\d+)\]$/);
        if (m) {
          comm ??= readFileSync(`/proc/${pid}/comm`, "utf8").trim();
          map.set(m[1]!, { pid: Number(pid), process: comm });
        }
      } catch {
        /* process gone or not ours */
      }
    }
  }
  return map;
}

function dedupe(ports: ListeningPort[]): ListeningPort[] {
  const seen = new Map<string, ListeningPort>();
  for (const p of ports) {
    const k = `${p.address}|${p.port}`;
    if (!seen.has(k)) seen.set(k, p);
  }
  return [...seen.values()].sort((a, b) => a.port - b.port || a.address.localeCompare(b.address));
}

export async function listListeningPorts(platform: NodeJS.Platform = process.platform): Promise<ListeningPort[]> {
  if (platform === "linux") {
    const rows: (ListeningPort & { inode: string })[] = [];
    for (const [file, fam] of [
      ["/proc/net/tcp", 4],
      ["/proc/net/tcp6", 6],
    ] as const) {
      try {
        rows.push(...parseProcNetTcp(readFileSync(file, "utf8"), fam));
      } catch {
        /* tcp6 may be missing */
      }
    }
    const owners = linuxProcessByInode();
    return dedupe(
      rows.map(({ inode, ...p }) => {
        const o = owners.get(inode);
        return o ? { ...p, pid: o.pid, process: o.process } : p;
      }),
    );
  }
  if (platform === "win32") {
    const out = [(await run("netstat", ["-ano", "-p", "TCP"])) ?? "", (await run("netstat", ["-ano", "-p", "TCPv6"])) ?? ""].join("\n");
    const ports = parseNetstatWindows(out);
    const names = parseTasklist((await run("tasklist", ["/fo", "csv", "/nh"])) ?? "");
    return dedupe(ports.map((p) => (p.pid && names.has(p.pid) ? { ...p, process: names.get(p.pid) } : p)));
  }
  const lsof = await run("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"]);
  if (lsof) return dedupe(parseLsof(lsof));
  return [];
}
