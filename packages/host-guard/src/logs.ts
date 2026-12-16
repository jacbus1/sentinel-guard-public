/**
 * Attack detection from logs. Understands web server access logs (nginx, Apache, Caddy in
 * common/combined format), SSH and PAM auth logs, JSON-lines app logs and Falco runtime alerts
 * (JSON output, e.g. a shell spawned in a container). Looks for attack
 * payloads in requests, scanner tools, password guessing and floods, per source IP.
 */
import { closeSync, openSync, readSync, statSync } from "node:fs";
import { tr, type Severity } from "@sentinel-guard/core";

export interface LogEvent {
  source: string;
  line: string;
  ip?: string;
  method?: string;
  path?: string;
  status?: number;
  ua?: string;
  authFailure?: boolean;
  user?: string;
  /** A Falco runtime security alert (json_output: true). */
  falco?: { rule: string; priority: string; output: string };
}

export interface Detection {
  rule: string;
  severity: Severity;
  ip?: string;
  title: string;
  detail: string;
  /** True when this source should be blocked. */
  block: boolean;
}

const ACCESS_RE = /^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
const IP = String.raw`([0-9a-fA-F:.]+)`;
const AUTH_RES: { re: RegExp; user: number; ip: number }[] = [
  { re: new RegExp(String.raw`Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from ${IP}`), user: 1, ip: 2 },
  { re: new RegExp(String.raw`Invalid user (\S*) from ${IP}`), user: 1, ip: 2 },
  { re: new RegExp(String.raw`authentication failure;.*rhost=${IP}(?:\s+user=(\S+))?`), user: 2, ip: 1 },
];

function safeDecode(s: string): string {
  let out = s;
  for (let i = 0; i < 2; i++) {
    try {
      const d = decodeURIComponent(out.replace(/\+/g, " "));
      if (d === out) break;
      out = d;
    } catch {
      break;
    }
  }
  return out;
}

export function parseLine(line: string, source: string): LogEvent | undefined {
  const t = line.trim();
  if (!t) return undefined;
  if (t.startsWith("{")) {
    try {
      const j = JSON.parse(t) as Record<string, unknown>;
      if (typeof j.rule === "string" && typeof j.priority === "string" && typeof j.output === "string") {
        return { source, line: t, falco: { rule: j.rule, priority: j.priority, output: j.output } };
      }
      const pick = (...ks: string[]) => ks.map((k) => j[k]).find((v) => v !== undefined && v !== null);
      const status = Number(pick("status", "status_code", "statusCode"));
      return {
        source,
        line: t,
        ip: pick("ip", "remote_addr", "client_ip", "remoteAddress", "clientIp") as string | undefined,
        method: pick("method", "request_method") as string | undefined,
        path: pick("path", "url", "uri", "request_uri") as string | undefined,
        status: Number.isFinite(status) ? status : undefined,
        ua: pick("user_agent", "userAgent", "http_user_agent") as string | undefined,
        authFailure: pick("event") === "auth_failure" || pick("auth") === "failed" || undefined,
        user: pick("user", "username") as string | undefined,
      };
    } catch {
      /* fall through */
    }
  }
  const m = t.match(ACCESS_RE);
  if (m) return { source, line: t, ip: m[1], method: m[2], path: m[3], status: Number(m[4]), ua: m[5] };
  for (const a of AUTH_RES) {
    const x = t.match(a.re);
    if (x) return { source, line: t, ip: x[a.ip], user: x[a.user], authFailure: true };
  }
  return { source, line: t };
}

interface Signature {
  rule: string;
  severity: Severity;
  title: string;
  test: (e: LogEvent, decodedPath: string) => boolean;
}

export const SIGNATURES: Signature[] = [
  { rule: "log4shell", severity: "critical", title: "Log4Shell (JNDI) exploit attempt", test: (e, p) => /\$\{jndi:/i.test(p) || /\$\{jndi:/i.test(e.ua ?? "") },
  { rule: "sqli", severity: "high", title: "SQL injection attempt", test: (_e, p) => /(\bunion(?:\s|\/\*[\s\S]*?\*\/)+(?:all(?:\s|\/\*[\s\S]*?\*\/)+)?select\b|\bor\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bsleep\s*\(\s*\d|benchmark\s*\(|information_schema|xp_cmdshell|'\s*--)/i.test(p) },
  { rule: "path-traversal", severity: "high", title: "Path traversal attempt", test: (_e, p) => /(\.\.[/\\]){2,}|\/etc\/passwd|\bwin\.ini\b|\/proc\/self\/environ/i.test(p) },
  { rule: "command-injection", severity: "high", title: "Command injection attempt", test: (_e, p) => /([;|&]\s*(wget|curl|bash|sh|nc|powershell)\b|\$\([^)]*\)|`[^`]+`)/i.test(p) },
  { rule: "xss", severity: "medium", title: "Cross-site scripting attempt", test: (_e, p) => /<script|javascript:|\bon(error|load)\s*=|<svg[^>]*on\w+=/i.test(p) },
  { rule: "sensitive-probe", severity: "medium", title: "Probe for sensitive files or admin pages", test: (_e, p) => /\/\.env\b|\/\.git\/|\/\.aws\/|wp-login\.php|xmlrpc\.php|phpmyadmin|\/actuator\b|\/vendor\/phpunit|\/\.ssh\/|\/config\.json$|\/backup\.(zip|tar|sql)/i.test(p) },
  { rule: "scanner", severity: "medium", title: "Known attack scanner", test: (e) => /sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|acunetix|nessus|openvas|hydra/i.test(e.ua ?? "") },
];

/** Falco priorities worth an alert. Notice and below are left out to keep the noise down. */
const FALCO_SEVERITY: Record<string, Severity> = { emergency: "critical", alert: "critical", critical: "critical", error: "high", warning: "medium" };

export interface DetectorOptions {
  /** Auth failures from one IP within 5 minutes before it is treated as password guessing. */
  bruteforce_threshold?: number;
  /** 401/403 responses from one IP within 5 minutes. */
  denied_threshold?: number;
  /** 404 responses from one IP within 1 minute. */
  notfound_threshold?: number;
  /** Attack payload hits from one IP within 10 minutes before blocking. */
  signature_block_threshold?: number;
  now?: () => number;
}

export class Detector {
  private hits = new Map<string, number[]>();
  private o: Required<Omit<DetectorOptions, "now">>;
  private now: () => number;

  constructor(o: DetectorOptions = {}) {
    this.o = {
      bruteforce_threshold: o.bruteforce_threshold ?? 10,
      denied_threshold: o.denied_threshold ?? 20,
      notfound_threshold: o.notfound_threshold ?? 60,
      signature_block_threshold: o.signature_block_threshold ?? 3,
    };
    this.now = o.now ?? Date.now;
  }

  /** Counts a hit and returns how many fell inside the window. */
  private count(key: string, windowMs: number): number {
    const t = this.now();
    const arr = (this.hits.get(key) ?? []).filter((x) => t - x < windowMs);
    arr.push(t);
    this.hits.set(key, arr);
    if (this.hits.size > 50_000) {
      for (const [k, v] of this.hits) if (!v.length || t - v[v.length - 1]! > 15 * 60_000) this.hits.delete(k);
    }
    return arr.length;
  }

  inspect(e: LogEvent): Detection[] {
    const out: Detection[] = [];
    if (e.falco) {
      const severity = FALCO_SEVERITY[e.falco.priority.toLowerCase()];
      if (severity) {
        out.push({ rule: `falco.${e.falco.rule.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`, severity, title: `Falco: ${e.falco.rule}`, detail: e.falco.output.slice(0, 500), block: false });
      }
      return out;
    }
    const ip = e.ip;
    const where = tr("{ip} in {source}", { ip: ip ?? tr("unknown source"), source: e.source });
    if (e.path || e.ua) {
      const p = safeDecode(e.path ?? "");
      for (const s of SIGNATURES) {
        if (!s.test(e, p)) continue;
        const n = ip ? this.count(`sig|${ip}`, 10 * 60_000) : 1;
        out.push({
          rule: s.rule,
          severity: s.severity,
          ip,
          title: tr("{attack} from {ip}", { attack: tr(s.title), ip: ip ?? tr("unknown source") }),
          detail: `${e.method ?? ""} ${(e.path ?? "").slice(0, 300)}${e.status ? ` -> ${e.status}` : ""} (${where})`.trim(),
          block: !!ip && (s.severity === "critical" || n >= this.o.signature_block_threshold),
        });
        break;
      }
    }
    if (ip && e.authFailure) {
      const n = this.count(`auth|${ip}`, 5 * 60_000);
      if (n === this.o.bruteforce_threshold) {
        out.push({ rule: "bruteforce", severity: "high", ip, title: tr("Password guessing from {ip}", { ip }), detail: `${tr("{n} failed logins in 5 minutes", { n })}${e.user ? tr(", last tried user \"{user}\"", { user: e.user }) : ""} (${where})`, block: true });
      }
    }
    if (ip && (e.status === 401 || e.status === 403)) {
      const n = this.count(`denied|${ip}`, 5 * 60_000);
      if (n === this.o.denied_threshold) {
        out.push({ rule: "denied-flood", severity: "high", ip, title: tr("Repeated refused logins or requests from {ip}", { ip }), detail: `${tr("{n} responses with 401/403 in 5 minutes", { n })} (${where})`, block: true });
      }
    }
    if (ip && e.status === 404) {
      const n = this.count(`404|${ip}`, 60_000);
      if (n === this.o.notfound_threshold) {
        out.push({ rule: "scan-404", severity: "medium", ip, title: tr("Website scanning from {ip}", { ip }), detail: `${tr("{n} not-found responses in 1 minute", { n })} (${where})`, block: true });
      }
    }
    return out;
  }
}

/** Follows a log file by polling, so it works the same on every OS. Survives rotation and truncation. */
export class FileTailer {
  private offset = 0;
  private partial = "";
  private timer?: NodeJS.Timeout;
  private ino?: number;

  constructor(
    readonly file: string,
    private onLine: (line: string) => void,
    private opts: { fromStart?: boolean; intervalMs?: number } = {},
  ) {}

  start(): void {
    try {
      const st = statSync(this.file);
      this.ino = st.ino;
      this.offset = this.opts.fromStart ? 0 : st.size;
    } catch {
      this.offset = 0;
    }
    if (this.opts.fromStart) this.poll();
    this.timer = setInterval(() => this.poll(), this.opts.intervalMs ?? 2000);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }

  poll(): void {
    let st;
    try {
      st = statSync(this.file);
    } catch {
      return;
    }
    if ((this.ino !== undefined && st.ino !== this.ino && st.ino !== 0) || st.size < this.offset) {
      this.offset = 0; // rotated or truncated
      this.partial = "";
    }
    this.ino = st.ino;
    if (st.size === this.offset) return;
    const fd = openSync(this.file, "r");
    try {
      while (this.offset < st.size) {
        const len = Math.min(1024 * 1024, st.size - this.offset);
        const buf = Buffer.alloc(len);
        const n = readSync(fd, buf, 0, len, this.offset);
        if (n <= 0) break;
        this.offset += n;
        const text = this.partial + buf.subarray(0, n).toString("utf8");
        const lines = text.split(/\r?\n/);
        this.partial = lines.pop() ?? "";
        for (const l of lines) if (l) this.onLine(l);
      }
    } finally {
      closeSync(fd);
    }
  }
}
