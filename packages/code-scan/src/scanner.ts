/**
 * The built-in scanner: secrets and risky code patterns, line by line. No network, no extra tools.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { SECRET_PATTERNS, globToRegExp, redactText, tr } from "@sentinel-guard/core";
import { CODE_RULES, langOf } from "./rules.js";
import { codeFindingId, type CodeFinding } from "./types.js";

/** Folders that hold generated or third-party code. */
export const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "out", "target", "vendor", ".venv", "venv", "env", "__pycache__",
  ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", "coverage", ".tox", ".mypy_cache", ".pytest_cache",
  "bower_components", ".gradle", ".idea", ".terraform", "Pods", "sentinel-data",
]);

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_LINE = 2000;

/** Provider keys found by core's patterns. Generic assignments are handled below with stricter checks. */
const PROVIDER_SECRETS = SECRET_PATTERNS.filter((p) => !["password-assignment", "url-credentials", "jwt"].includes(p.id));

const ASSIGNED_SECRET =
  /\b([A-Za-z_]*(?:password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token|client_?secret|private_?key)[A-Za-z_]*)["']?\s*(?:[:=]|=>|:=)\s*(["'`])([^"'`\s]{8,})\2/i;
const URL_CREDENTIALS = /\b[a-z][a-z0-9+.-]*:\/\/([^\s:/@"'`]+):([^\s@/"'`]+)@([\w.-]+)/i;
const LOCAL_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|host\.docker\.internal)$/i;
const PLACEHOLDER = /^(?:\$\{|\$\(|%\(|\{\{|<|\*+$|x{4,}|\.\.\.)|example|changeme|change[_-]?me|placeholder|your[_-]|dummy|sample|redacted|test|fake|password$|secret$|^env:|process\.env|os\.environ|getenv/i;

function hashLine(text: string): string {
  return createHash("sha256").update(text.trim()).digest("hex").slice(0, 12);
}

function snippet(line: string): string {
  const s = redactText(line.trim());
  return s.length > 160 ? `${s.slice(0, 157)}...` : s;
}

function secretFindings(file: string, line: string, n: number): CodeFinding[] {
  const out: CodeFinding[] = [];
  for (const p of PROVIDER_SECRETS) {
    p.re.lastIndex = 0;
    if (p.re.test(line)) {
      p.re.lastIndex = 0;
      out.push({
        id: codeFindingId(`secret.${p.id}`, file, hashLine(line)),
        kind: "secret",
        rule: `secret.${p.id}`,
        severity: "critical",
        title: tr("Secret in code: {kind}", { kind: p.id.replace(/-/g, " ") }),
        file,
        line: n,
        snippet: snippet(line),
        fix: tr("Remove it, rotate the key now (treat it as leaked), and load it from an environment variable or secret store."),
        source: "builtin",
      });
    }
  }
  if (out.length) return out;
  const m = ASSIGNED_SECRET.exec(line);
  const v = m?.[3] ?? "";
  // A real-looking value: not a placeholder or variable reference, with both letters and digits.
  if (m && !PLACEHOLDER.test(v) && /\d/.test(v) && /[a-z]/i.test(v)) {
    out.push({
      id: codeFindingId("secret.hardcoded-credential", file, hashLine(line)),
      kind: "secret",
      rule: "secret.hardcoded-credential",
      severity: "high",
      title: tr("Hard-coded credential in \"{name}\"", { name: m[1] }),
      file,
      line: n,
      snippet: snippet(line),
      fix: tr("Load it from an environment variable or secret store, and rotate it if it was ever committed."),
      source: "builtin",
    });
  }
  const u = URL_CREDENTIALS.exec(line);
  if (u && !PLACEHOLDER.test(u[2]!) && !PLACEHOLDER.test(u[1]!)) {
    out.push({
      id: codeFindingId("secret.url-credentials", file, hashLine(line)),
      kind: "secret",
      rule: "secret.url-credentials",
      // Local development databases are common and lower risk, but still worth knowing about.
      severity: LOCAL_HOST.test(u[3]!) ? "medium" : "high",
      title: tr("Password inside a connection URL"),
      file,
      line: n,
      snippet: snippet(line),
      fix: tr("Build the URL from environment variables at runtime."),
      source: "builtin",
    });
  }
  return out;
}

const SLASH_COMMENT = new Set(["js", "go", "java", "cs", "php"]);
const HASH_COMMENT = new Set(["py", "sh", "rb", "php"]);
const MASKED_LANGS = new Set(["js", "py", "php", "go", "java", "rb", "cs", "sh"]);

/**
 * Marks which characters of a line sit inside a string, regex literal or comment, so a rule
 * does not fire on text that merely mentions eval( or similar. Works one line at a time.
 */
export function literalMask(line: string, lang: string): Uint8Array {
  const mask = new Uint8Array(line.length);
  // Continuation lines of a /* ... */ block comment usually start with "*".
  if (SLASH_COMMENT.has(lang) && /^\s*\*/.test(line)) return mask.fill(1);
  let quote: string | undefined;
  let lastCode = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) {
      mask[i] = 1;
      if (c === "\\") {
        if (i + 1 < line.length) mask[++i] = 1;
      } else if (c === quote) quote = undefined;
      continue;
    }
    if ((SLASH_COMMENT.has(lang) && c === "/" && (line[i + 1] === "/" || line[i + 1] === "*")) || (HASH_COMMENT.has(lang) && c === "#")) {
      mask.fill(1, i);
      break;
    }
    if (c === '"' || c === "'" || c === "`") {
      quote = c;
      mask[i] = 1;
      continue;
    }
    // A JavaScript regex literal starts with / where a value is expected.
    if (lang === "js" && c === "/" && (lastCode === "" || /[(,=:[!&|?{};]/.test(lastCode))) {
      quote = "/";
      mask[i] = 1;
      continue;
    }
    if (!/\s/.test(c)) lastCode = c;
  }
  return mask;
}

/** Scans one file's text. `file` is used for the language and in the findings. */
export function scanText(file: string, text: string, onlyLines?: Set<number>): CodeFinding[] {
  const lang = langOf(file);
  const lines = text.split(/\r?\n/);
  const out: CodeFinding[] = [];
  const stages = new Set<string>();
  if (lang === "docker") {
    for (const l of lines) {
      const m = /^\s*FROM\s+\S+\s+AS\s+(\S+)/i.exec(l);
      if (m) stages.add(m[1]!.toLowerCase());
    }
  }
  const rules = lang ? CODE_RULES.filter((r) => r.langs.includes(lang) || r.langs.includes("any")) : [];
  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    if (onlyLines && !onlyLines.has(n)) continue;
    let line = lines[i]!;
    if (/sentinel-ignore/.test(line)) continue;
    if (line.length > MAX_LINE) line = line.slice(0, MAX_LINE);
    out.push(...secretFindings(file, line, n));
    let mask: Uint8Array | undefined;
    for (const r of rules) {
      const m = r.re.exec(line);
      if (!m || r.unless?.test(line)) continue;
      if (lang && MASKED_LANGS.has(lang)) {
        mask ??= literalMask(line, lang);
        if (mask[m.index]) continue;
      }
      if (r.id === "docker.latest-tag") {
        const base = /^\s*FROM\s+([^\s:@]+)/i.exec(line)?.[1]?.toLowerCase();
        if (base && stages.has(base)) continue;
      }
      out.push({
        id: codeFindingId(r.id, file, hashLine(line)),
        kind: "code",
        rule: r.id,
        severity: r.severity,
        title: tr(r.title),
        file,
        line: n,
        snippet: snippet(line),
        fix: tr(r.fix),
        source: "builtin",
      });
    }
  }
  return out;
}

function isBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Reads ignore patterns from .sentinelignore (one glob per line, # for comments). */
export function readIgnore(root: string, extra: string[] = []): RegExp[] {
  let lines: string[] = [];
  try {
    lines = readFileSync(join(root, ".sentinelignore"), "utf8").split(/\r?\n/);
  } catch {
    /* none */
  }
  return [...lines, ...extra]
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((g) => {
      const glob = g.endsWith("/") ? `${g}**` : g;
      return globToRegExp(glob.includes("/") ? glob.replace(/^\//, "") : `**/${glob}`);
    });
}

export function isIgnored(rel: string, ignore: RegExp[]): boolean {
  return ignore.some((re) => re.test(rel));
}

const SKIP_FILES = /(?:\.min\.(?:js|css)$|\.map$|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$)/;

/** Lists the files under root that the scanner should read, as paths relative to root with "/". */
export function listFiles(root: string, ignore: RegExp[] = [], max = 20_000, includeLockfiles = false): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    if (out.length >= max) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (out.length >= max) return;
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join("/");
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || isIgnored(`${rel}/`, ignore)) continue;
        walk(full);
      } else if (e.isFile()) {
        if ((!includeLockfiles && SKIP_FILES.test(rel)) || isIgnored(rel, ignore)) continue;
        out.push(rel);
      }
    }
  };
  walk(root);
  return out;
}

/** Scans every readable text file under root. */
export function scanFolder(root: string, ignore = readIgnore(root)): CodeFinding[] {
  const out: CodeFinding[] = [];
  for (const rel of listFiles(root, ignore)) {
    const full = join(root, rel);
    try {
      if (statSync(full).size > MAX_FILE_BYTES) continue;
      const buf = readFileSync(full);
      if (isBinary(buf)) continue;
      out.push(...scanText(rel, buf.toString("utf8")));
    } catch {
      /* unreadable: skip */
    }
  }
  return out;
}

export function scanBuffer(rel: string, buf: Buffer, onlyLines?: Set<number>): CodeFinding[] {
  if (buf.length > MAX_FILE_BYTES || isBinary(buf)) return [];
  return scanText(rel, buf.toString("utf8"), onlyLines);
}
