/**
 * Secret detection and redaction. Used before anything is written to the audit log,
 * sent in an alert, or allowed to leave through an outbound event.
 */

export interface SecretPattern {
  id: string;
  re: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { id: "private-key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { id: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { id: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: "openai-key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { id: "stripe-key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "telegram-bot-token", re: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g },
  { id: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  {
    id: "password-assignment",
    re: /\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)(\s*[:=]\s*)(["']?)([^\s"']{6,})\3/gi,
  },
  { id: "url-credentials", re: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s:/@]+:[^\s@/]+@/gi },
];

export interface Finding {
  id: string;
  index: number;
}

export function findSecrets(text: string): Finding[] {
  const out: Finding[] = [];
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    for (const m of text.matchAll(p.re)) out.push({ id: p.id, index: m.index ?? 0 });
  }
  return out.sort((a, b) => a.index - b.index);
}

export function redactText(text: string): string {
  let out = text;
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    if (p.id === "password-assignment") {
      out = out.replace(p.re, (_m, k: string, sep: string, q: string) => `${k}${sep}${q}[REDACTED:${p.id}]${q}`);
    } else if (p.id === "url-credentials") {
      out = out.replace(p.re, (_m, scheme: string) => `${scheme}[REDACTED:${p.id}]@`);
    } else {
      out = out.replace(p.re, `[REDACTED:${p.id}]`);
    }
  }
  return out;
}

const SENSITIVE_KEY = /^(password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|client[_-]?secret)$/i;

/** Deep-redacts any JSON-like value: secret-looking strings and values under sensitive keys. */
export function redactValue<T>(value: T, depth = 0): T {
  if (depth > 20) return "[REDACTED:too-deep]" as T;
  if (typeof value === "string") return redactText(value) as T;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1)) as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SENSITIVE_KEY.test(k) && v != null && v !== "" ? "[REDACTED:key]" : redactValue(v, depth + 1);
    }
    return out as T;
  }
  return value;
}
