/**
 * Languages. English is the default and the source text; Traditional Chinese (zh-Hant) is the
 * second language. Every module registers its own translations with addCatalog().
 *
 * Choose the language with (first match wins):
 *   --lang zh-Hant      on any command
 *   SENTINEL_LANG=zh-Hant
 *   language: zh-Hant   in sentinel.yaml
 * The computer's own locale is not used, so output stays English unless you ask.
 */

export type Lang = "en" | "zh-Hant";
export const LANGS: Lang[] = ["en", "zh-Hant"];

const catalogs: Record<Lang, Map<string, string>> = { en: new Map(), "zh-Hant": new Map() };
let current: Lang = "en";
let explicit = false;

/** Accepts en, en-US, zh, zh-TW, zh-HK, zh-Hant, zh_TW, chinese, 中文, 繁體中文… */
export function resolveLang(v: unknown): Lang | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().toLowerCase().replace(/_/g, "-");
  if (!s) return undefined;
  if (s === "en" || s.startsWith("en-") || s === "english") return "en";
  if (s === "zh" || s.startsWith("zh-") || s === "chinese" || s === "中文" || s === "繁體中文" || s === "繁中") return "zh-Hant";
  return undefined;
}

export function parseLang(v: unknown, where = "language"): Lang {
  const l = resolveLang(v);
  if (!l) throw new Error(`${where} must be one of ${LANGS.join(", ")} (got ${String(v)})`);
  return l;
}

/** Set the language. `fromUser` marks a choice from --lang or SENTINEL_LANG, which a config file can't override. */
export function setLang(l: Lang, fromUser = false): void {
  if (explicit && !fromUser) return;
  current = l;
  if (fromUser) explicit = true;
}

export function getLang(): Lang {
  return current;
}

/** For tests: forget a --lang / SENTINEL_LANG choice. */
export function resetLang(): void {
  current = "en";
  explicit = false;
}

export function addCatalog(lang: Lang, entries: Record<string, string>): void {
  const m = catalogs[lang];
  for (const [k, v] of Object.entries(entries)) m.set(k, v);
}

export function hasTranslation(text: string, lang: Lang = "zh-Hant"): boolean {
  return lang === "en" || catalogs[lang].has(text);
}

function fill(s: string, vars?: Record<string, string | number | undefined>): string {
  if (!vars) return s;
  return s.replace(/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g, (m, k: string) => (k in vars ? String(vars[k] ?? "") : m));
}

/**
 * Translate. `text` is the English source, with {name} placeholders filled from `vars`.
 * Falls back to English when no translation exists.
 */
export function tr(text: string, vars?: Record<string, string | number | undefined>, lang: Lang = current): string {
  const t = lang === "en" ? text : (catalogs[lang].get(text) ?? text);
  return fill(t, vars);
}

/** Pick between two forms by count, e.g. plural("{n} file", "{n} files", n). Chinese has one form. */
export function plural(one: string, many: string, n: number, vars: Record<string, string | number | undefined> = {}): string {
  return tr(n === 1 ? one : many, { n, ...vars });
}
