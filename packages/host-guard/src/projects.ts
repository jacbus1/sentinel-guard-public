/**
 * Checks your project folders for the mistakes that most often expose a local or deployed app:
 * .env files that git would commit or a web server would serve, private keys in the repo,
 * debug mode switched on, and CORS that lets any site read logged-in responses.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";
import { tr, type Severity } from "@sentinel-guard/core";
import { run } from "./exec.js";
import { findingId, type Finding } from "./types.js";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".venv", "venv", "__pycache__", "vendor", "target", ".cache", "coverage"]);
const PUBLIC_DIRS = new Set(["public", "static", "www", "htdocs", "wwwroot", "public_html", "dist", "build", "out"]);
const MAX_FILES = 20_000;
const MAX_SIZE = 512 * 1024;

interface ContentRule {
  id: string;
  files: RegExp;
  re: RegExp;
  severity: Severity;
  title: string;
  fix: string;
}

export const CONTENT_RULES: ContentRule[] = [
  { id: "django-debug", files: /settings.*\.py$/, re: /^\s*DEBUG\s*=\s*True\b/m, severity: "medium", title: "Django DEBUG is on", fix: "Set DEBUG = False outside development; debug pages leak settings and code." },
  { id: "flask-debug", files: /\.py$/, re: /\.run\([^)]*debug\s*=\s*True/, severity: "medium", title: "Flask debug mode is on", fix: "Remove debug=True; the Werkzeug debugger lets visitors run code." },
  { id: "laravel-debug", files: /^\.env(\..+)?$/, re: /^APP_DEBUG\s*=\s*true\b/im, severity: "medium", title: "Laravel APP_DEBUG is on", fix: "Set APP_DEBUG=false outside development." },
  { id: "rails-consider-all-requests-local", files: /production\.rb$/, re: /consider_all_requests_local\s*=\s*true/, severity: "medium", title: "Rails shows full error pages in production", fix: "Set consider_all_requests_local = false in production.rb." },
  { id: "cors-any-origin-credentials", files: /\.(js|mjs|cjs|ts|py|go|rb|php|java|cs)$/, re: /origin\s*:\s*(['"]\*['"]|true)[\s\S]{0,200}credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,200}origin\s*:\s*(['"]\*['"]|true)/, severity: "high", title: "CORS allows any site with credentials", fix: "List the exact origins you trust instead of '*' or true." },
  { id: "django-cors-all", files: /\.py$/, re: /^\s*CORS_(ORIGIN_)?ALLOW_ALL(_ORIGINS)?\s*=\s*True/m, severity: "medium", title: "Django CORS allows every origin", fix: "Use CORS_ALLOWED_ORIGINS with the sites you trust." },
  { id: "listen-all-interfaces", files: /\.(js|mjs|cjs|ts)$/, re: /\.listen\(\s*\d+\s*,\s*['"]0\.0\.0\.0['"]/, severity: "low", title: "Server listens on every network interface", fix: "Bind to 127.0.0.1 unless other machines need to reach it." },
  { id: "private-key-file", files: /\.(pem|key|p8|ppk)$|^id_(rsa|ed25519|ecdsa)$/, re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, severity: "high", title: "Private key inside the project", fix: "Move keys out of the project folder and load them from a secrets store." },
];

function walk(root: string, onFile: (path: string, rel: string) => void): void {
  let count = 0;
  const stack = [root];
  while (stack.length && count < MAX_FILES) {
    const dir = stack.pop()!;
    let entries: import("node:fs").Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(p);
      } else if (e.isFile()) {
        count++;
        onFile(p, relative(root, p).split(sep).join("/"));
      }
    }
  }
}

async function gitTracked(root: string): Promise<Set<string> | undefined> {
  const out = await run("git", ["-C", root, "ls-files", "-z"], 15_000);
  return out === undefined ? undefined : new Set(out.split("\0").filter(Boolean));
}

async function gitIgnored(root: string, rels: string[]): Promise<Set<string>> {
  if (rels.length === 0) return new Set();
  // check-ignore exits 1 when nothing matches, which run() reports as undefined.
  const out = await run("git", ["-C", root, "check-ignore", ...rels], 15_000);
  return new Set((out ?? "").split(/\r?\n/).filter(Boolean));
}

export async function checkProject(root: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const envFiles: string[] = [];
  const add = (rule: string, severity: Severity, title: string, target: string, fix: string, detail?: string) =>
    findings.push({ id: findingId(rule, target), rule, severity, title, target, fix, detail });

  walk(root, (path, rel) => {
    const name = basename(path);
    const isEnv = /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template|dist)$/.test(name);
    if (isEnv) {
      envFiles.push(rel);
      const parts = rel.split("/");
      if (parts.slice(0, -1).some((d) => PUBLIC_DIRS.has(d))) {
        add("env-in-public-dir", "critical", tr(".env file inside a folder a web server may serve"), path, tr("Move it out of the public folder; anyone could download it."));
      }
      if (process.platform !== "win32") {
        try {
          if (statSync(path).mode & 0o004) add("env-world-readable", "medium", tr(".env file can be read by every user on this machine"), path, tr("Run: {command}", { command: `chmod 600 "${path}"` }));
        } catch {
          /* ignore */
        }
      }
    }
    if (rel.split("/").slice(0, -1).some((d) => PUBLIC_DIRS.has(d)) && (name === "id_rsa" || /\.(sql|sqlite|db|bak|dump)$/i.test(name))) {
      add("data-in-public-dir", "high", tr("Database dump or key inside a public folder"), path, tr("Move it out of the folder your web server serves."));
    }
    for (const r of CONTENT_RULES) {
      if (!r.files.test(name)) continue;
      try {
        if (statSync(path).size > MAX_SIZE) continue;
        const text = readFileSync(path, "utf8");
        if (r.re.test(text)) add(r.id, r.severity, tr(r.title), path, tr(r.fix));
      } catch {
        /* unreadable */
      }
    }
  });

  const tracked = await gitTracked(root);
  if (tracked) {
    const ignored = await gitIgnored(root, envFiles);
    for (const rel of envFiles) {
      const full = join(root, rel);
      if (tracked.has(rel)) {
        add("env-committed", "critical", tr(".env file is committed to git"), full, tr("Remove it from git (git rm --cached), rotate every secret in it, and add it to .gitignore."));
      } else if (!ignored.has(rel)) {
        add("env-not-ignored", "high", tr(".env file is not in .gitignore"), full, tr("Add .env to .gitignore so it is never committed."));
      }
    }
  }
  return findings;
}
