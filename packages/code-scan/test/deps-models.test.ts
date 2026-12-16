import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  checkPackages, collectPackages, cvss3Score, parseGemfileLock, parseGoSum, parsePackageLock, parsePnpmLock, parseRequirements,
  parseTomlPackages, parseYarnLock, severityOf, type FetchLike,
} from "../src/deps.js";
import { isDangerousImport, pickleImports, scanModelFile, scanModels } from "../src/models.js";
import { cycloneDx, purl } from "../src/sbom.js";

const tmp = () => mkdtempSync(join(tmpdir(), "cs-deps-"));

test("lock file parsers read exact versions", () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "app" }, "node_modules/lodash": { version: "4.17.20" }, "node_modules/a/node_modules/@s/b": { version: "1.0.0" }, "node_modules/local": { link: true } } });
  assert.deepEqual(parsePackageLock(lock, "package-lock.json").map((p) => `${p.name}@${p.version}`), ["lodash@4.17.20", "@s/b@1.0.0"]);
  assert.deepEqual(parseRequirements("Django==3.2.0  # web\nrequests[socks]==2.19.0\nflask>=1\n-r other.txt\n", "r.txt").map((p) => `${p.name}@${p.version}`), ["django@3.2.0", "requests@2.19.0"]);
  assert.deepEqual(parseYarnLock('"lodash@^4.17.0", lodash@^4.17.20:\n  version "4.17.20"\n\n"@babel/core@^7":\n  version: 7.1.0\n', "yarn.lock").map((p) => `${p.name}@${p.version}`), ["lodash@4.17.20", "@babel/core@7.1.0"]);
  assert.deepEqual(parsePnpmLock("lockfileVersion: '9.0'\npackages:\n  lodash@4.17.20:\n    resolution: x\n  '@s/b@1.2.3':\n    resolution: y\n", "pnpm-lock.yaml").map((p) => `${p.name}@${p.version}`), ["lodash@4.17.20", "@s/b@1.2.3"]);
  assert.deepEqual(parseGoSum("github.com/x/y v1.2.3 h1:abc=\ngithub.com/x/y v1.2.3/go.mod h1:def=\n", "go.sum").map((p) => `${p.name}@${p.version}`), ["github.com/x/y@1.2.3"]);
  assert.deepEqual(parseTomlPackages('[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+x"\n\n[[package]]\nname = "mycrate"\nversion = "0.1.0"\n', "Cargo.lock", "crates.io").map((p) => p.name), ["serde"]);
  assert.deepEqual(parseGemfileLock("GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n      x (>= 1)\n    nokogiri (1.13.0-x86_64-linux)\n\nPLATFORMS\n", "Gemfile.lock").map((p) => `${p.name}@${p.version}`), ["rack@2.2.3", "nokogiri@1.13.0"]);
});

test("CVSS v3 scores and OSV severity labels", () => {
  assert.equal(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(severityOf({ id: "GHSA-x", database_specific: { severity: "MODERATE" } }), "medium");
  assert.equal(severityOf({ id: "PYSEC-x", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] }), "critical");
  assert.equal(severityOf({ id: "MAL-2026-1" }), "critical");
});

test("OSV lookup: batch query, details, fix versions", async () => {
  const calls: string[] = [];
  const fetch: FetchLike = async (url, init) => {
    calls.push(url);
    if (url.endsWith("/v1/querybatch")) {
      const q = JSON.parse(init!.body!) as { queries: { package: { name: string } }[] };
      return { ok: true, status: 200, json: async () => ({ results: q.queries.map((x) => (x.package.name === "lodash" ? { vulns: [{ id: "GHSA-aaaa" }] } : {})) }) };
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({ id: "GHSA-aaaa", summary: "Prototype pollution", aliases: ["CVE-2020-8203"], database_specific: { severity: "HIGH" }, affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }] }),
    };
  };
  const f = await checkPackages(
    [
      { name: "lodash", version: "4.17.20", ecosystem: "npm", file: "package-lock.json" },
      { name: "left-pad", version: "1.3.0", ecosystem: "npm", file: "package-lock.json" },
    ],
    { fetch },
  );
  assert.equal(f.length, 1);
  assert.equal(f[0]!.severity, "high");
  assert.match(f[0]!.title, /lodash 4\.17\.20: Prototype pollution \(GHSA-aaaa, CVE-2020-8203\)/);
  assert.match(f[0]!.fix!, /4\.17\.21/);
  assert.deepEqual(calls.map((u) => u.replace("https://api.osv.dev", "")), ["/v1/querybatch", "/v1/vulns/GHSA-aaaa"]);
});

// Pickles written by hand, so the test needs no Python.
const P0_EVIL = Buffer.from("cos\nsystem\n(S'echo hi'\ntR.", "latin1");
const P4_EVIL = Buffer.concat([
  Buffer.from([0x80, 0x04, 0x8c, 0x02]), Buffer.from("os"), Buffer.from([0x94, 0x8c, 0x06]), Buffer.from("system"), Buffer.from([0x94, 0x93, 0x94]),
  Buffer.from([0x8c, 0x02]), Buffer.from("id"), Buffer.from([0x94, 0x85, 0x94, 0x52, 0x94, 0x2e]),
]);
// {"w": [1, 2]} plus a reference to collections.OrderedDict, which is harmless.
const P2_SAFE = Buffer.concat([Buffer.from([0x80, 0x02]), Buffer.from("ccollections\nOrderedDict\n", "latin1"), Buffer.from([0x29, 0x52, 0x7d, 0x58, 1, 0, 0, 0, 0x77, 0x5d, 0x4b, 1, 0x4b, 2, 0x65, 0x73, 0x2e])]);

test("pickle reader finds imports without running anything", () => {
  assert.deepEqual(pickleImports(P0_EVIL).imports, [{ module: "os", name: "system" }]);
  assert.deepEqual(pickleImports(P4_EVIL).imports, [{ module: "os", name: "system" }]);
  const safe = pickleImports(P2_SAFE);
  assert.deepEqual(safe.imports, [{ module: "collections", name: "OrderedDict" }]);
  assert.equal(safe.incomplete, false);
  assert.ok(isDangerousImport("posix", "system"));
  assert.ok(isDangerousImport("builtins", "eval"));
  assert.ok(!isDangerousImport("torch._utils", "_rebuild_tensor_v2"));
});

/** A minimal stored (uncompressed) zip, like PyTorch writes. CRCs are not checked by the reader. */
function zip(entries: [string, Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let off = 0;
  for (const [name, data] of entries) {
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt32LE(data.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt32LE(data.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(n.length, 28);
    ch.writeUInt32LE(off, 42);
    parts.push(lh, n, data);
    central.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cd, end]);
}

test("model files: raw pickles, PyTorch zips, Keras Lambda, NumPy object arrays", () => {
  const d = tmp();
  writeFileSync(join(d, "evil.pkl"), P0_EVIL);
  writeFileSync(join(d, "ok.pkl"), P2_SAFE);
  writeFileSync(join(d, "model.pt"), zip([["archive/data.pkl", P4_EVIL], ["archive/data/0", Buffer.alloc(16)]]));
  writeFileSync(join(d, "clean.pt"), zip([["archive/data.pkl", P2_SAFE]]));
  writeFileSync(join(d, "m.keras"), zip([["config.json", Buffer.from('{"layers":[{"class_name":"Lambda"}]}')]]));
  const hdr = "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }";
  const npyHead = Buffer.alloc(10);
  Buffer.from("\x93NUMPY\x01\x00", "latin1").copy(npyHead);
  npyHead.writeUInt16LE(hdr.length, 8);
  writeFileSync(join(d, "obj.npy"), Buffer.concat([npyHead, Buffer.from(hdr, "latin1"), P2_SAFE]));
  writeFileSync(join(d, "weights.safetensors"), Buffer.alloc(32));

  assert.equal(scanModelFile(join(d, "model.pt"), "model.pt")[0]!.title, "Model file runs code when loaded: imports os.system (in archive/data.pkl)");
  const r = scanModels(d);
  const byFile = Object.fromEntries(r.files.map((f) => [f, r.findings.filter((x) => x.file === f).map((x) => x.rule)]));
  assert.deepEqual(byFile, {
    "evil.pkl": ["model.pickle-code-execution"],
    "ok.pkl": [],
    "model.pt": ["model.pickle-code-execution"],
    "clean.pt": [],
    "m.keras": ["model.keras-lambda"],
    "obj.npy": ["model.numpy-object-array"],
  });
});

test("SBOM: CycloneDX with purls and model hashes", () => {
  const d = tmp();
  writeFileSync(join(d, "requirements.txt"), "Flask_Login==0.6.0\n");
  writeFileSync(join(d, "m.pkl"), P2_SAFE);
  assert.equal(purl({ name: "@scope/pkg", version: "1.0.0", ecosystem: "npm", file: "" }), "pkg:npm/%40scope/pkg@1.0.0");
  assert.equal(purl({ name: "github.com/x/y", version: "1.2.3", ecosystem: "Go", file: "" }), "pkg:golang/github.com/x/y@v1.2.3");
  const { packages } = collectPackages(d);
  const bom = cycloneDx(d, "app", packages, ["m.pkl"]) as { specVersion: string; components: { type: string; purl?: string; hashes?: unknown[] }[] };
  assert.equal(bom.specVersion, "1.6");
  assert.equal(bom.components[0]!.purl, "pkg:pypi/flask-login@0.6.0");
  assert.equal(bom.components[1]!.type, "machine-learning-model");
  assert.equal(bom.components[1]!.hashes!.length, 1);
});
