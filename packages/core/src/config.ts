// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Loads sentinel.yaml. Any string value written as `env:NAME` is read from the environment,
 * so secrets stay in .env or the process environment and never in the config file.
 */
import { parseLang, type Lang } from "./i18n.js";
import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { parse } from "yaml";
import type { Severity } from "./types.js";

export interface AdapterToken {
  id: string;
  token?: string;
}

export type RouteTarget = string[] | "hourly" | "daily";

export interface NotifyConfig {
  dedupe_minutes?: number;
  telegram?: { bot_token?: string; chat_id?: string };
  email?: { smtp_url?: string; from?: string; to?: string };
  webhook?: { url?: string; secret?: string };
  whatsapp?: { phone_number_id?: string; access_token?: string; to?: string };
  routes?: Partial<Record<Severity, RouteTarget>>;
}

export interface SentinelConfig {
  version: number;
  modules: { host_guard: boolean; code_scan: boolean; agent_guard: boolean };
  /** Output and alert language: en (default) or zh-Hant. */
  language: Lang;
  server: { host: string; port: number; admin_token?: string; adapters: AdapterToken[] };
  data_dir: string;
  policy_file: string;
  notify: NotifyConfig;
  /** Directory the config file lives in; relative paths resolve from here. */
  baseDir: string;
  /** Module sections (host_guard, code_scan, agent_guard...) with env: references resolved. */
  sections: Record<string, unknown>;
}

export function resolveEnvRefs<T>(value: T, env: NodeJS.ProcessEnv = process.env): T {
  if (typeof value === "string") {
    if (value.startsWith("env:")) {
      const v = env[value.slice(4).trim()];
      return (v === undefined || v === "" ? undefined : v) as T;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => resolveEnvRefs(v, env)) as T;
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolveEnvRefs(v, env)])) as T;
  }
  return value;
}

/** Minimal .env parser (KEY=VALUE, # comments, optional quotes). Never overrides the existing environment. */
export function loadEnvFile(file: string, env: NodeJS.ProcessEnv = process.env): number {
  if (!existsSync(file)) return 0;
  let n = 0;
  const fromFile = new Set<string>();
  for (const raw of readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq < 1) continue;
    const key = line.slice(0, eq).replace(/^export\s+/, "").trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || key === "__proto__" || key.toUpperCase() === "SENTINEL_CONTAINER") continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
    // The process environment wins; inside the file, a later line wins over an earlier one.
    if (env[key] === undefined || fromFile.has(key)) {
      env[key] = val;
      fromFile.add(key);
      n++;
    }
  }
  return n;
}

export const DEFAULT_PORT = 8787;

export function loadConfig(file: string, env: NodeJS.ProcessEnv = process.env): SentinelConfig {
  if (!existsSync(file)) throw new Error(`Config file not found: ${file}. Run \`sentinel init\` first.`);
  const raw = (parse(readFileSync(file, "utf8"), { maxAliasCount: 20 }) ?? {}) as Record<string, any>;
  const r = resolveEnvRefs(raw, env);
  const baseDir = dirname(resolve(file));
  const abs = (p: string) => (isAbsolute(p) ? p : resolve(baseDir, p));
  const adapters: AdapterToken[] = Array.isArray(r.server?.adapters) ? r.server.adapters : [];
  return {
    version: Number(r.version ?? 1),
    language: r.language === undefined || r.language === null || r.language === "" ? "en" : parseLang(r.language),
    modules: {
      host_guard: Boolean(r.modules?.host_guard),
      code_scan: Boolean(r.modules?.code_scan),
      agent_guard: Boolean(r.modules?.agent_guard),
    },
    server: {
      host: String(r.server?.host ?? "127.0.0.1"),
      port: Number(env.SENTINEL_PORT ?? r.server?.port ?? DEFAULT_PORT),
      admin_token: r.server?.admin_token,
      adapters,
    },
    data_dir: abs(String(r.data_dir ?? "./sentinel-data")),
    policy_file: abs(String(r.policy_file ?? "./policies/default.yaml")),
    notify: (r.notify ?? {}) as NotifyConfig,
    baseDir,
    sections: Object.fromEntries(
      Object.entries(r).filter(([k]) => !["version", "language", "modules", "server", "data_dir", "policy_file", "notify"].includes(k)),
    ),
  };
}
