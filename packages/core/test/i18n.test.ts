// Modified for the public source edition, 2026-12-16. See NOTICE.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { main } from "../src/cli.js";
import { HELP } from "../src/help.js";
import { getLang, hasTranslation, plural, resetLang, resolveLang, setLang, tr } from "../src/index.js";
import { loadConfig } from "../src/config.js";
import { tmp } from "./helpers.js";

// dist/test -> packages
const PACKAGES = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const NAMES = ["core", "host-guard", "code-scan", "agent-guard"];

function srcFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "i18n") srcFiles(p, out);
    } else if (name.endsWith(".ts") && name !== "i18n.ts") out.push(p);
  }
  return out;
}

const STR = String.raw`"((?:[^"\\]|\\.)*)"`;
const CALL = new RegExp(String.raw`\b(?:tr|plural)\(\s*` + STR + String.raw`(?:\s*,\s*` + STR + ")?", "g");
const FIELD = new RegExp(String.raw`\b(?:title|fix|why|summary|label|partial|gap|note)\s*:\s*` + STR, "g");

/** Every English string the code passes to tr(), plus titles and fixes in rule tables. */
function englishStrings(pkg: string): { text: string; file: string }[] {
  const out: { text: string; file: string }[] = [];
  for (const file of srcFiles(join(PACKAGES, pkg, "src"))) {
    const s = readFileSync(file, "utf8");
    for (const re of [CALL, FIELD]) {
      re.lastIndex = 0;
      for (let m = re.exec(s); m; m = re.exec(s)) {
        for (const g of m.slice(1)) if (g) out.push({ text: JSON.parse(`"${g}"`) as string, file });
      }
    }
  }
  return out;
}

async function loadCatalogs(): Promise<void> {
  for (const pkg of NAMES.slice(1)) {
    const f = join(PACKAGES, pkg, "dist", "src", "i18n", "zh-Hant.js");
    if (existsSync(f)) await import(pathToFileURL(f).href);
  }
}

test("every English string has a Traditional Chinese translation", async (t) => {
  await loadCatalogs();
  for (const pkg of NAMES) {
    if (!existsSync(join(PACKAGES, pkg, "dist", "src")) && pkg !== "core") {
      t.diagnostic(`${pkg} is not built; skipped`);
      continue;
    }
    const missing = [...new Set(englishStrings(pkg).filter((x) => !hasTranslation(x.text)).map((x) => `${x.file.slice(PACKAGES.length + 1)}: ${x.text}`))];
    assert.deepEqual(missing, [], `${pkg}: add these to src/i18n/zh-Hant.ts`);
  }
});

test("translations keep every {placeholder}", async () => {
  await loadCatalogs();
  for (const pkg of NAMES) {
    if (!existsSync(join(PACKAGES, pkg, "src"))) continue;
    for (const { text } of englishStrings(pkg)) {
      const want = (text.match(/\{[a-zA-Z_]\w*\}/g) ?? []).sort();
      const zh = tr(text, undefined, "zh-Hant");
      const got = (zh.match(/\{[a-zA-Z_]\w*\}/g) ?? []).sort();
      assert.deepEqual([...new Set(got)], [...new Set(want)], `placeholders differ for: ${text}`);
    }
  }
});

test("language names resolve, English stays the default", () => {
  resetLang();
  assert.equal(getLang(), "en");
  for (const v of ["zh", "zh-TW", "zh_HK", "zh-Hant", "chinese", "中文", "繁體中文"]) assert.equal(resolveLang(v), "zh-Hant", v);
  for (const v of ["en", "en-US", "English"]) assert.equal(resolveLang(v), "en", v);
  assert.equal(resolveLang("fr"), undefined);
  assert.equal(tr("Hello {name}", { name: "Jo" }), "Hello Jo");
  assert.equal(plural("{n} file", "{n} files", 2), "2 files");
});

test("--lang and SENTINEL_LANG win over the config file", () => {
  resetLang();
  setLang("zh-Hant", true);
  setLang("en"); // from a config file: ignored
  assert.equal(getLang(), "zh-Hant");
  resetLang();
  setLang("zh-Hant");
  assert.equal(getLang(), "zh-Hant");
  resetLang();
});

test("help prints in Chinese with --lang zh-Hant and in English by default", async () => {
  const previous = process.env.SENTINEL_LANG;
  delete process.env.SENTINEL_LANG;
  const lines: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.join(" "));
  try {
    resetLang();
    // Verify the no-config default even after a user has initialised this checkout.
    await main(["help", "--config", join(tmp(), "no-config.yaml")]);
    const en = lines.join("\n");
    lines.length = 0;
    await main(["--lang", "zh-Hant", "help"]);
    const zh = lines.join("\n");
    assert.match(en, /defensive security/);
    assert.doesNotMatch(en, /防禦/);
    assert.match(zh, /防禦型安全系統/);
    assert.ok(zh.includes(tr(HELP, { version: "" }, "zh-Hant").split("\n")[2]!));
  } finally {
    if (previous !== undefined) process.env.SENTINEL_LANG = previous;
    console.log = log;
    resetLang();
  }
});

test("init writes language: and the config reads it", async () => {
  const dir = tmp();
  const log = console.log;
  console.log = () => undefined;
  try {
    resetLang();
    assert.equal(await main(["init", "--dir", dir, "--lang", "zh-Hant"]), 0);
  } finally {
    console.log = log;
    resetLang();
  }
  const yaml = readFileSync(join(dir, "sentinel.yaml"), "utf8");
  assert.match(yaml, /^language: zh-Hant/m);
  assert.equal(loadConfig(join(dir, "sentinel.yaml")).language, "zh-Hant");
  writeFileSync(join(dir, "sentinel.yaml"), yaml.replace(/^language: .*$/m, "language: klingon"));
  assert.throws(() => loadConfig(join(dir, "sentinel.yaml")), /language must be one of/);
});

test("the installed sentinel command speaks Chinese with --lang zh-Hant and English by default", async () => {
  const { execFileSync } = await import("node:child_process");
  const bin = fileURLToPath(new URL("../src/bin.js", import.meta.url));
  const env = { ...process.env };
  delete env.SENTINEL_LANG;
  const zh = execFileSync(process.execPath, [bin, "--lang", "zh-Hant", "help"], { env, encoding: "utf8" });
  assert.match(zh, /防禦型安全系統/);
  const en = execFileSync(process.execPath, [bin, "help"], { env, encoding: "utf8", cwd: tmp() });
  assert.match(en, /defensive security/);
  assert.doesNotMatch(en, /防禦/);
});
