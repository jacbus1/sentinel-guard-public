/** Small glob matcher: `**` crosses directories, `*` and `?` stay inside one segment. */
const cache = new Map<string, RegExp>();

export function globToRegExp(glob: string, caseInsensitive = false): RegExp {
  const key = `${caseInsensitive ? "i" : "s"}:${glob}`;
  const hit = cache.get(key);
  if (hit) return hit;
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        if (glob[i + 1] === "/") {
          i++;
          re += "(?:.*/)?";
        } else {
          re += ".*";
        }
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  const out = new RegExp(`^${re}$`, caseInsensitive ? "i" : "");
  cache.set(key, out);
  return out;
}

/** Normalizes a file path for matching: forward slashes, no leading "./". */
export function normalizePath(p: string): string {
  let out = p.replace(/\\/g, "/");
  while (out.startsWith("./")) out = out.slice(2);
  return out;
}

const PATH_CASE_INSENSITIVE = process.platform === "win32" || process.platform === "darwin";

export function matchPath(path: string, globs: string[] | undefined): boolean {
  if (!globs?.length) return false;
  const p = normalizePath(path);
  return globs.some((g) => globToRegExp(normalizePath(g), PATH_CASE_INSENSITIVE).test(p));
}

export function matchName(name: string, patterns: string[] | undefined): boolean {
  if (!patterns?.length) return false;
  return patterns.some((g) => globToRegExp(g).test(name));
}

/** Domain allowlist: "example.com" matches itself and subdomains; "*.example.com" only subdomains. */
export function matchDomain(host: string, patterns: string[] | undefined): boolean {
  if (!patterns?.length) return false;
  const h = host.toLowerCase().replace(/\.$/, "");
  return patterns.some((raw) => {
    const p = raw.toLowerCase();
    if (p === "*") return true;
    if (p.startsWith("*.")) return h.endsWith(p.slice(1));
    return h === p || h.endsWith(`.${p}`);
  });
}
