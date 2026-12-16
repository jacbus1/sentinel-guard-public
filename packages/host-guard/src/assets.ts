/**
 * Asset registry. Websites must be proven yours before Host Guard checks them:
 *   DNS:  TXT record at _sentinel-verify.<host>   value  sentinel-verify=<token>
 *   File: https://<host>/.well-known/sentinel-verify.txt   containing <token>
 * Addresses on this machine (localhost, 127.0.0.1, ::1) count as verified straight away.
 */
import { tr } from "@sentinel-guard/core";
import { randomBytes } from "node:crypto";
import { resolveTxt } from "node:dns/promises";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export interface Asset {
  id: string;
  kind: "website";
  url: string;
  host: string;
  token: string;
  verified: boolean;
  method?: "dns" | "file" | "localhost";
  verifiedAt?: string;
  addedAt: string;
}

export interface VerifyDeps {
  resolveTxt?: (name: string) => Promise<string[][]>;
  fetch?: typeof fetch;
}

const LOCAL_HOSTS = /^(localhost|127(\.\d{1,3}){3}|\[?::1\]?)$/i;

export function normalizeSite(input: string): URL {
  const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(tr("only http and https sites can be added"));
  if (u.username || u.password) throw new Error(tr("leave credentials out of the address"));
  return new URL(u.origin);
}

export class AssetRegistry {
  private assets: Asset[] = [];

  constructor(readonly file: string) {
    if (existsSync(file)) this.assets = JSON.parse(readFileSync(file, "utf8")) as Asset[];
  }

  private save(): void {
    mkdirSync(dirname(this.file), { recursive: true });
    writeFileSync(this.file, JSON.stringify(this.assets, null, 2), { mode: 0o600 });
  }

  list(): Asset[] {
    return this.assets.map((a) => ({ ...a }));
  }

  get(idOrUrl: string): Asset | undefined {
    return this.assets.find((a) => a.id === idOrUrl || a.url === idOrUrl || a.host === idOrUrl);
  }

  add(input: string): Asset {
    const u = normalizeSite(input);
    const existing = this.assets.find((a) => a.url === u.origin);
    if (existing) return { ...existing };
    const local = LOCAL_HOSTS.test(u.hostname);
    const a: Asset = {
      id: randomBytes(4).toString("hex"),
      kind: "website",
      url: u.origin,
      host: u.hostname,
      token: randomBytes(16).toString("hex"),
      verified: local,
      method: local ? "localhost" : undefined,
      verifiedAt: local ? new Date().toISOString() : undefined,
      addedAt: new Date().toISOString(),
    };
    this.assets.push(a);
    this.save();
    return { ...a };
  }

  remove(idOrUrl: string): boolean {
    const before = this.assets.length;
    this.assets = this.assets.filter((a) => !(a.id === idOrUrl || a.url === idOrUrl || a.host === idOrUrl));
    if (this.assets.length !== before) this.save();
    return this.assets.length !== before;
  }

  async verify(idOrUrl: string, deps: VerifyDeps = {}): Promise<{ ok: boolean; asset?: Asset; message: string }> {
    const a = this.assets.find((x) => x.id === idOrUrl || x.url === idOrUrl || x.host === idOrUrl);
    if (!a) return { ok: false, message: tr("No asset matches {asset}", { asset: idOrUrl }) };
    if (a.verified) return { ok: true, asset: { ...a }, message: tr("Already verified") };
    const txt = deps.resolveTxt ?? resolveTxt;
    const f = deps.fetch ?? fetch;
    try {
      const records = await txt(`_sentinel-verify.${a.host}`);
      if (records.some((r) => r.join("").trim() === `sentinel-verify=${a.token}`)) return this.mark(a, "dns");
    } catch {
      /* no record */
    }
    try {
      const res = await f(`https://${a.host}/.well-known/sentinel-verify.txt`, { redirect: "error", signal: AbortSignal.timeout(8000) });
      if (res.ok && (await res.text()).trim() === a.token) return this.mark(a, "file");
    } catch {
      /* not reachable */
    }
    return { ok: false, asset: { ...a }, message: tr("Could not find the DNS record or the verification file yet") };
  }

  private mark(a: Asset, method: "dns" | "file") {
    a.verified = true;
    a.method = method;
    a.verifiedAt = new Date().toISOString();
    this.save();
    return { ok: true, asset: { ...a }, message: method === "dns" ? tr("Verified by DNS record") : tr("Verified by file") };
  }
}

export function verificationSteps(a: Asset): string {
  return [
    tr("Prove you own {host} with either:", { host: a.host }),
    tr("  DNS:  add a TXT record named {name} with the value {value}", { name: `_sentinel-verify.${a.host}`, value: `sentinel-verify=${a.token}` }),
    tr("  File: serve {url} containing {token}", { url: `https://${a.host}/.well-known/sentinel-verify.txt`, token: a.token }),
    tr("Then run: {command}", { command: `sentinel assets verify ${a.id}` }),
  ].join("\n");
}
