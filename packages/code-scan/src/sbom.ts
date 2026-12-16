/**
 * Software bill of materials in CycloneDX 1.6 JSON: every locked package, plus model files as
 * machine-learning-model components (an ML-BOM) with their SHA-256, so you can prove later
 * exactly what shipped.
 */
import { createHash, randomUUID } from "node:crypto";
import { closeSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { VERSION } from "@sentinel-guard/core";
import type { Pkg } from "./deps.js";

const PURL_TYPE: Record<Pkg["ecosystem"], string> = {
  npm: "npm",
  PyPI: "pypi",
  Go: "golang",
  "crates.io": "cargo",
  RubyGems: "gem",
  Packagist: "composer",
};

export function purl(p: Pkg): string {
  const type = PURL_TYPE[p.ecosystem];
  const enc = (s: string) => encodeURIComponent(s).replace(/%2F/g, "/");
  let name = p.name;
  if (p.ecosystem === "npm" && name.startsWith("@")) name = `%40${name.slice(1)}`;
  else if (p.ecosystem === "PyPI") name = name.toLowerCase().replace(/[-_.]+/g, "-");
  else name = enc(name);
  const version = p.ecosystem === "Go" ? `v${p.version}` : p.version;
  return `pkg:${type}/${name}@${encodeURIComponent(version)}`;
}

export function sha256File(path: string): string {
  const h = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(1024 * 1024);
    for (let n = readSync(fd, buf); n > 0; n = readSync(fd, buf)) h.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return h.digest("hex");
}

export function cycloneDx(root: string, name: string, packages: Pkg[], modelFiles: string[] = []): Record<string, unknown> {
  const seen = new Set<string>();
  const components: Record<string, unknown>[] = [];
  for (const p of packages) {
    const id = purl(p);
    if (seen.has(id)) continue;
    seen.add(id);
    components.push({ type: "library", "bom-ref": id, name: p.name, version: p.version, purl: id, properties: [{ name: "sentinel:lockfile", value: p.file }] });
  }
  for (const m of modelFiles) {
    let hash: string | undefined;
    try {
      hash = sha256File(join(root, m));
    } catch {
      /* unreadable */
    }
    components.push({
      type: "machine-learning-model",
      "bom-ref": `model:${m}`,
      name: m,
      ...(hash ? { hashes: [{ alg: "SHA-256", content: hash }] } : {}),
    });
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: "application", name: "sentinel-guard", version: VERSION }] },
      component: { type: "application", "bom-ref": "root", name },
    },
    components,
  };
}
