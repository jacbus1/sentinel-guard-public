/**
 * Built-in rules. They run with no extra tools installed, fast enough to check every file an
 * agent writes before it lands. Each rule looks at one line at a time.
 *
 * To silence a finding on purpose, put `sentinel-ignore` in a comment on that line.
 */
import type { Severity } from "@sentinel-guard/core";

export type Lang = "js" | "py" | "php" | "go" | "java" | "rb" | "cs" | "sh" | "docker" | "yaml" | "any";

export interface CodeRule {
  id: string;
  langs: Lang[];
  severity: Severity;
  title: string;
  fix: string;
  re: RegExp;
  /** The rule does not fire when the same line also matches this. */
  unless?: RegExp;
}

const EXT: Record<string, Lang> = {
  js: "js", mjs: "js", cjs: "js", jsx: "js", ts: "js", tsx: "js", mts: "js", cts: "js", vue: "js", svelte: "js",
  py: "py", pyw: "py",
  php: "php", phtml: "php",
  go: "go",
  java: "java", kt: "java", kts: "java", scala: "java",
  rb: "rb", erb: "rb",
  cs: "cs",
  sh: "sh", bash: "sh", zsh: "sh", ps1: "sh",
  yml: "yaml", yaml: "yaml",
};

/** Works out the language from a file name, or undefined when no rule applies. */
export function langOf(path: string): Lang | undefined {
  const name = path.split(/[\\/]/).pop()!.toLowerCase();
  if (name === "dockerfile" || name.startsWith("dockerfile.") || name.endsWith(".dockerfile") || name === "containerfile") return "docker";
  const ext = name.includes(".") ? name.split(".").pop()! : "";
  return EXT[ext];
}

const USER_INPUT_PHP = /\$_(?:GET|POST|REQUEST|COOKIE|SERVER\[['"]HTTP_)/;

export const CODE_RULES: CodeRule[] = [
  // ---- injection
  {
    id: "js.eval",
    langs: ["js"],
    severity: "high",
    title: "eval() or new Function() runs text as code",
    fix: "Parse the data instead (JSON.parse) or use a lookup table; never run strings as code.",
    re: /(?<![\w.$])(?:eval\s*\(|new\s+Function\s*\()/,
  },
  {
    id: "js.child-process-interpolation",
    langs: ["js"],
    severity: "critical",
    title: "Shell command built from variables (command injection)",
    fix: "Use execFile or spawn with an argument array and no shell, and validate the values.",
    re: /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)/,
  },
  {
    id: "js.shell-true",
    langs: ["js"],
    severity: "high",
    title: "Process started through a shell",
    fix: "Drop shell: true and pass arguments as an array.",
    re: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/,
  },
  {
    id: "js.sql-interpolation",
    langs: ["js"],
    severity: "critical",
    title: "SQL query built from variables (SQL injection)",
    fix: "Use parameterised queries (placeholders like ? or $1) and pass values separately.",
    re: /\b(?:query|execute|raw|exec|prepare|run|all|get)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)/i,
  },
  {
    id: "py.eval",
    langs: ["py"],
    severity: "high",
    title: "eval() or exec() runs text as code",
    fix: "Use ast.literal_eval or json.loads for data; never run strings as code.",
    re: /(?<![\w.])(?:eval|exec)\s*\(/,
    unless: /literal_eval/,
  },
  {
    id: "py.shell-true",
    langs: ["py"],
    severity: "high",
    title: "subprocess with shell=True",
    fix: "Pass a list of arguments and drop shell=True.",
    re: /\bsubprocess\.\w+\([^)]*shell\s*=\s*True/,
  },
  {
    id: "py.os-system",
    langs: ["py"],
    severity: "high",
    title: "os.system / os.popen runs a shell command",
    fix: "Use subprocess.run with a list of arguments.",
    re: /\bos\.(?:system|popen)\s*\(/,
  },
  {
    id: "py.sql-interpolation",
    langs: ["py"],
    severity: "critical",
    title: "SQL query built with f-strings, % or .format (SQL injection)",
    fix: "Use query parameters: cursor.execute(\"... WHERE id = %s\", (value,)).",
    re: /\.(?:execute|executemany|raw|extra)\s*\(\s*(?:f["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*(?:%|\.format\s*\(|\+))/i,
  },
  {
    id: "php.command-injection",
    langs: ["php"],
    severity: "critical",
    title: "Shell command uses request input (command injection)",
    fix: "Never pass request values to a shell; use a fixed command with escapeshellarg at the very least.",
    re: new RegExp(`\\b(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\([^;]*${USER_INPUT_PHP.source}`),
  },
  {
    id: "php.eval",
    langs: ["php"],
    severity: "high",
    title: "eval() runs text as code",
    fix: "Remove eval and handle the data directly.",
    re: /(?<![\w>$])eval\s*\(/,
  },
  {
    id: "php.sql-interpolation",
    langs: ["php"],
    severity: "critical",
    title: "SQL query uses request input (SQL injection)",
    fix: "Use prepared statements with bound parameters (PDO or mysqli).",
    re: new RegExp(`(?:query|mysqli_query|mysql_query|exec|prepare)\\s*\\([^;]*${USER_INPUT_PHP.source}`),
  },
  {
    id: "php.file-inclusion",
    langs: ["php"],
    severity: "critical",
    title: "include/require uses request input (file inclusion)",
    fix: "Map allowed values to fixed file names instead of using the input as a path.",
    re: new RegExp(`\\b(?:include|include_once|require|require_once)\\b[^;]*${USER_INPUT_PHP.source}`),
  },
  {
    id: "go.shell-command",
    langs: ["go"],
    severity: "high",
    title: "exec.Command runs a shell with -c",
    fix: "Call the program directly with separate arguments.",
    re: /exec\.Command(?:Context)?\([^)]*"(?:sh|bash|cmd|cmd\.exe|powershell)"\s*,\s*"(?:-c|\/c|-Command)"/,
  },
  {
    id: "go.sql-sprintf",
    langs: ["go"],
    severity: "critical",
    title: "SQL query built with fmt.Sprintf (SQL injection)",
    fix: "Use placeholders in db.Query/Exec and pass the values as arguments.",
    re: /\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\w*\(\s*(?:ctx\s*,\s*)?fmt\.Sprintf\(/,
  },
  {
    id: "java.runtime-exec",
    langs: ["java"],
    severity: "high",
    title: "Runtime.exec with a built-up command",
    fix: "Use ProcessBuilder with a fixed program and separate arguments.",
    re: /Runtime\.getRuntime\(\)\.exec\(\s*(?:"[^"]*"\s*\+|[a-z]\w*\s*\+)/,
  },
  {
    id: "java.sql-concat",
    langs: ["java", "cs"],
    severity: "critical",
    title: "SQL query built by string concatenation (SQL injection)",
    fix: "Use PreparedStatement / parameterised commands.",
    re: /\b(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|SqlCommand)\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+/i,
  },
  {
    id: "rb.eval",
    langs: ["rb"],
    severity: "high",
    title: "eval / system with interpolation",
    fix: "Avoid eval; pass system() arguments separately.",
    re: /(?<![\w.])(?:eval\s*[( ]|system\s*\(\s*"[^"]*#\{|`[^`]*#\{)/,
  },
  // ---- unsafe deserialisation
  {
    id: "py.pickle",
    langs: ["py"],
    severity: "high",
    title: "pickle / marshal loads data that can run code",
    fix: "Use JSON for data from outside; only unpickle files you created yourself.",
    re: /\b(?:pickle|cPickle|marshal|dill|joblib)\.loads?\s*\(/,
  },
  {
    id: "py.yaml-load",
    langs: ["py"],
    severity: "high",
    title: "yaml.load without SafeLoader can run code",
    fix: "Use yaml.safe_load().",
    re: /\byaml\.(?:load|load_all)\s*\(/,
    unless: /SafeLoader|CSafeLoader|BaseLoader/,
  },
  {
    id: "php.unserialize",
    langs: ["php"],
    severity: "critical",
    title: "unserialize() on request input",
    fix: "Use json_decode for data from users.",
    re: new RegExp(`\\bunserialize\\s*\\([^;]*${USER_INPUT_PHP.source}`),
  },
  {
    id: "java.object-input-stream",
    langs: ["java"],
    severity: "medium",
    title: "Java deserialisation with ObjectInputStream",
    fix: "Avoid native deserialisation of untrusted data, or use an allow-list filter (ObjectInputFilter).",
    re: /new\s+ObjectInputStream\s*\(/,
  },
  // ---- TLS and crypto
  {
    id: "tls.verification-off",
    langs: ["js", "py", "go", "java", "cs", "rb", "php", "sh"],
    severity: "high",
    title: "TLS certificate checking is turned off",
    fix: "Keep certificate verification on; add the right CA certificate instead.",
    re: /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|VERIFY_NONE|ServerCertificateValidationCallback\s*=.*=>\s*true|curl\s+[^|]*(?:\s-k\b|--insecure))/,
  },
  {
    id: "crypto.weak-hash",
    langs: ["js", "py", "go", "java", "cs", "rb", "php"],
    severity: "medium",
    title: "MD5 or SHA-1 used (too weak for passwords or signatures)",
    fix: "Use SHA-256 for checksums, and bcrypt, scrypt or Argon2 for passwords.",
    re: /(?:createHash\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|\bmd5\s*\(|\bsha1\s*\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\b(?:md5|sha1)\.New\(\)|MD5\.Create\(|SHA1\.Create\()/i,
    unless: /usedforsecurity\s*=\s*False|etag|checksum|cache/i,
  },
  {
    id: "jwt.none-or-unverified",
    langs: ["js", "py"],
    severity: "critical",
    title: "JWT accepted without checking the signature",
    fix: "Always verify tokens with an explicit algorithm list that does not include 'none'.",
    re: /(?:algorithms\s*[:=]\s*\[\s*["']none["']|verify_signature["']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False)/i,
  },
  // ---- web app settings
  {
    id: "web.xss-sink",
    langs: ["js"],
    severity: "medium",
    title: "HTML inserted directly (possible cross-site scripting)",
    fix: "Set textContent, or sanitise the HTML (e.g. DOMPurify) before inserting it.",
    re: /(?:\.innerHTML\s*\+?=(?!\s*["'`]\s*;?\s*$)|\.outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|\bv-html\s*=)/,
  },
  {
    id: "web.cors-any-origin-credentials",
    langs: ["js", "py", "go", "java", "cs", "php"],
    severity: "high",
    title: "CORS allows any origin together with credentials",
    fix: "List the exact origins that may call the API.",
    re: /(?:origin\s*:\s*(?:true|["']\*["'])[^}]*credentials\s*:\s*true|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowAllOrigins\s*:\s*true|AllowAnyOrigin\(\)[^;]*AllowCredentials\(\))/,
  },
  {
    id: "web.debug-on",
    langs: ["py", "js", "php"],
    severity: "medium",
    title: "Debug mode switched on in code",
    fix: "Read debug mode from an environment variable and keep it off in production.",
    re: /(?:\bapp\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|APP_DEBUG\s*=\s*true)/,
  },
  {
    id: "web.bind-all-interfaces",
    langs: ["py", "js", "go"],
    severity: "low",
    title: "Server listens on every network interface (0.0.0.0)",
    fix: "Listen on 127.0.0.1 unless the service is meant to be reached from other machines.",
    re: /(?:host\s*=\s*["']0\.0\.0\.0["']|listen\(\s*\d+\s*,\s*["']0\.0\.0\.0["']|ListenAndServe\(\s*":)/,
  },
  // ---- shell and containers
  {
    id: "sh.curl-pipe-shell",
    langs: ["sh", "docker", "yaml"],
    severity: "high",
    title: "Script downloaded and run in one step",
    fix: "Download the script, check its checksum or signature, then run it.",
    re: /\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*iex\b/i,
  },
  {
    id: "sh.chmod-777",
    langs: ["sh", "docker", "yaml"],
    severity: "medium",
    title: "chmod 777 gives everyone write access",
    fix: "Use the narrowest permissions that work, e.g. 755 for folders and 644 for files.",
    re: /\bchmod\s+(?:-R\s+)?0?777\b/,
  },
  {
    id: "docker.latest-tag",
    langs: ["docker"],
    severity: "low",
    title: "Base image pinned to :latest (or not pinned)",
    fix: "Pin a version (and ideally a digest) so builds are repeatable.",
    re: /^\s*FROM\s+(?!scratch\b)[^\s:@]+(?::latest)?(?:\s+AS\s+\w+)?\s*$/i,
  },
  {
    id: "docker.add-remote",
    langs: ["docker"],
    severity: "medium",
    title: "ADD downloads from a URL without a checksum",
    fix: "Use ADD --checksum=sha256:... or download and verify in a RUN step.",
    re: /^\s*ADD\s+(?!--checksum)https?:\/\//i,
  },
  {
    id: "yaml.privileged-container",
    langs: ["yaml"],
    severity: "high",
    title: "Container runs privileged or with the host's network/PID",
    fix: "Drop privileged mode and host namespaces; add only the capabilities it needs.",
    re: /^\s*(?:privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|network_mode\s*:\s*["']?host)/,
  },
  {
    id: "yaml.docker-socket",
    langs: ["yaml", "sh"],
    severity: "high",
    title: "Docker socket mounted into a container (full control of the host)",
    fix: "Avoid mounting /var/run/docker.sock; use a restricted proxy if you must.",
    re: /\/var\/run\/docker\.sock\s*:\s*\/var\/run\/docker\.sock/,
  },
];
