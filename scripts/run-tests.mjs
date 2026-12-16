// Cross-platform test runner: finds compiled *.test.js files and runs them with node --test.
// (Windows shells do not expand globs, and Node 20 and 22 treat directory arguments differently.)
import { readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "packages");
const files = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith(".test.js") && p.includes(join("dist", "test"))) files.push(p);
  }
}
walk(root);
if (files.length === 0) {
  console.error("No compiled tests found. Run `npm run build` first.");
  process.exit(1);
}
const res = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(res.status ?? 1);
