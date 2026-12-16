/** Validate destinations before sending private event or notification data. */
export function checkEndpoint(input: string, mail = false): URL {
  const u = new URL(input);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  const encrypted = mail ? "smtps:" : "https:";
  const plain = mail ? "smtp:" : "http:";
  if (u.protocol !== encrypted && !(local && u.protocol === plain))
    throw new Error("Remote endpoints require encrypted transport");
  if (!mail && (u.username || u.password)) throw new Error("Use headers for authentication");
  return u;
}

/** Never forward gateway secrets, alert credentials or arbitrary .env settings to subprocesses. */
export function childEnvironment(env = process.env): NodeJS.ProcessEnv {
  const safe = /^(PATH|HOME|USER|LOGNAME|SHELL|LANG|LC_[A-Z_]+|TERM|TMPDIR|TMP|TEMP|SYSTEMROOT|WINDIR|COMSPEC|PATHEXT|USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMFILES|PROGRAMFILES\(X86\)|SYSTEMDRIVE|XDG_RUNTIME_DIR|XDG_CONFIG_HOME|GIT_INDEX_FILE|GIT_DIR|GIT_WORK_TREE)$/i;
  return Object.fromEntries(Object.entries(env).filter(([name]) => safe.test(name)));
}
