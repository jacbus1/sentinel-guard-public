/**
 * Checks for a verified website: is it up, does HTTP redirect to HTTPS, how long is the
 * certificate valid, are the usual security headers set, and are well-known sensitive
 * files (.env, .git) downloadable. Requests are plain GETs, a handful per check.
 */
import { tr } from "@sentinel-guard/core";
import { connect as tlsConnect } from "node:tls";
import type { Asset } from "./assets.js";
import { findingId, type Finding } from "./types.js";

export interface WebsiteDeps {
  fetch?: typeof fetch;
  certDaysLeft?: (host: string, port: number) => Promise<{ daysLeft: number; authorized: boolean; error?: string }>;
  now?: () => number;
}

export interface WebsiteResult {
  url: string;
  up: boolean;
  status?: number;
  ms?: number;
  findings: Finding[];
}

export function certInfo(host: string, port = 443, now = Date.now): Promise<{ daysLeft: number; authorized: boolean; error?: string }> {
  return new Promise((resolve) => {
    const s = tlsConnect({ host, port, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {  // sentinel-ignore: reads the certificate to report on it, sends no data
      const c = s.getPeerCertificate();
      const days = c?.valid_to ? Math.floor((Date.parse(c.valid_to) - now()) / 86_400_000) : -1;
      resolve({ daysLeft: days, authorized: s.authorized, error: s.authorizationError ? String(s.authorizationError) : undefined });
      s.end();
    });
    s.on("error", (e) => resolve({ daysLeft: -1, authorized: false, error: e.message }));
    s.on("timeout", () => {
      s.destroy();
      resolve({ daysLeft: -1, authorized: false, error: "timeout" });
    });
  });
}

const SENSITIVE_PATHS: { path: string; looks: (body: string) => boolean; title: string }[] = [
  { path: "/.env", looks: (b) => /^[A-Z_][A-Z0-9_]*=.*/m.test(b) && !/<html/i.test(b), title: ".env file is downloadable" },
  { path: "/.git/HEAD", looks: (b) => /^ref: refs\//.test(b.trim()), title: ".git folder is downloadable (your source code and history)" },
  { path: "/.git/config", looks: (b) => /\[core\]/.test(b), title: ".git/config is downloadable" },
  { path: "/server-status", looks: (b) => /Apache Server Status/i.test(b), title: "Apache server-status page is public" },
  { path: "/phpinfo.php", looks: (b) => /phpinfo\(\)|PHP Version/i.test(b), title: "phpinfo page is public" },
  { path: "/.DS_Store", looks: (b) => b.includes("Bud1"), title: ".DS_Store file lists your folder contents" },
];

export async function checkWebsite(a: Asset, deps: WebsiteDeps = {}): Promise<WebsiteResult> {
  if (!a.verified) throw new Error(tr("{url} is not verified yet", { url: a.url }));
  const f = deps.fetch ?? fetch;
  const now = deps.now ?? Date.now;
  const findings: Finding[] = [];
  const add = (rule: string, severity: Finding["severity"], title: string, fix: string, detail?: string) =>
    findings.push({ id: findingId(rule, a.url), rule, severity, title, target: a.url, fix, detail });
  const url = new URL(a.url);

  const t0 = now();
  let res: Response;
  try {
    res = await f(a.url + "/", { redirect: "manual", signal: AbortSignal.timeout(15_000) });
  } catch (e) {
    add("site-down", "high", tr("{host} is not responding", { host: a.host }), tr("Check the server, DNS and hosting provider."), (e as Error).message);
    return { url: a.url, up: false, findings };
  }
  const ms = now() - t0;
  if (res.status >= 500) add("site-error", "high", tr("{host} answers with HTTP {status}", { host: a.host, status: res.status }), tr("Check the application and server logs."));

  if (url.protocol === "http:" && !/^(localhost|127\.|\[?::1)/.test(url.hostname)) {
    const loc = res.headers.get("location") ?? "";
    if (!(res.status >= 300 && res.status < 400 && loc.startsWith("https://"))) {
      add("no-https-redirect", "medium", tr("{host} does not redirect HTTP to HTTPS", { host: a.host }), tr("Redirect every http:// request to https://."));
    }
  }

  const h = res.headers;
  await res.body?.cancel().catch(() => undefined);
  if (url.protocol === "https:") {
    if (!h.get("strict-transport-security")) add("missing-hsts", "low", tr("Strict-Transport-Security header is missing"), tr("Add Strict-Transport-Security: max-age=31536000; includeSubDomains"));
    const cert = await (deps.certDaysLeft ?? ((host, port) => certInfo(host, port, now)))(url.hostname, Number(url.port || 443));
    if (!cert.authorized) add("cert-invalid", "high", tr("TLS certificate for {host} is not trusted", { host: a.host }), tr("Renew or fix the certificate chain."), cert.error);
    else if (cert.daysLeft < 7) add("cert-expiring", "high", tr("TLS certificate expires in {n} day(s)", { n: cert.daysLeft }), tr("Renew the certificate now."));
    else if (cert.daysLeft < 21) add("cert-expiring", "medium", tr("TLS certificate expires in {n} days", { n: cert.daysLeft }), tr("Renew the certificate soon, or check that auto-renewal works."));
  }
  const csp = h.get("content-security-policy") ?? "";
  if (!csp) add("missing-csp", "low", tr("Content-Security-Policy header is missing"), tr("Add a Content-Security-Policy to limit where scripts can load from."));
  if (h.get("x-content-type-options")?.toLowerCase() !== "nosniff") add("missing-nosniff", "low", tr("X-Content-Type-Options: nosniff is missing"), tr("Add X-Content-Type-Options: nosniff"));
  if (!h.get("x-frame-options") && !/frame-ancestors/i.test(csp)) add("missing-frame-protection", "low", tr("Page can be framed by other sites (clickjacking)"), tr("Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."));
  for (const name of ["server", "x-powered-by"]) {
    const v = h.get(name);
    if (v && /\d/.test(v)) add(`version-leak-${name}`, "low", tr("{header} header reveals software version ({version})", { header: name, version: v }), tr("Hide the version in the {header} header.", { header: name }));
  }

  for (const s of SENSITIVE_PATHS) {
    try {
      const r = await f(a.url + s.path, { redirect: "manual", signal: AbortSignal.timeout(10_000) });
      if (r.status === 200) {
        const body = (await r.text()).slice(0, 4096);
        if (s.looks(body)) {
          findings.push({
            id: findingId("sensitive-file", a.url + s.path),
            rule: "sensitive-file",
            severity: s.path.startsWith("/.env") || s.path.startsWith("/.git") ? "critical" : "high",
            title: tr(s.title),
            target: a.url + s.path,
            fix: tr("Block {path} in your web server and rotate any secrets it held.", { path: s.path }),
          });
        }
      } else {
        await r.body?.cancel();
      }
    } catch {
      /* ignore single path failures */
    }
  }
  return { url: a.url, up: res.status < 500, status: res.status, ms, findings };
}
