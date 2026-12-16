/**
 * Built-in personal-data (PII) detection and masking. Each kind has a pattern and, where the
 * number has one, a checksum (Luhn for cards and Canadian SINs, mod 97 for IBANs, the HKID check
 * digit), so random numbers are not flagged. For more kinds and languages, point Agent Guard at
 * Microsoft Presidio (see classifiers.ts).
 */

export const PII_KINDS = ["email", "phone", "credit_card", "iban", "us_ssn", "ca_sin", "hk_id", "ip_address"] as const;
export type PiiKind = (typeof PII_KINDS)[number];

/** On by default. ip_address is off: logs and configs are full of them. */
export const DEFAULT_PII_KINDS: PiiKind[] = ["email", "phone", "credit_card", "iban", "us_ssn", "ca_sin", "hk_id"];

export interface PiiMatch {
  kind: PiiKind;
  start: number;
  end: number;
  value: string;
}

function digits(s: string): string {
  return s.replace(/\D/g, "");
}

export function luhn(num: string): boolean {
  const d = digits(num);
  if (d.length < 2) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

export function ibanValid(iban: string): boolean {
  const s = iban.replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const moved = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of moved) {
    const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const c of v) rem = (rem * 10 + Number(c)) % 97;
  }
  return rem === 1;
}

/** Hong Kong identity card check digit. */
export function hkidValid(id: string): boolean {
  const m = /^([A-Z]{1,2})(\d{6})\(?([0-9A])\)?$/.exec(id.toUpperCase());
  if (!m) return false;
  const letters = m[1]!.length === 1 ? [36, m[1]!.charCodeAt(0) - 55] : [m[1]!.charCodeAt(0) - 55, m[1]!.charCodeAt(1) - 55];
  const vals = [...letters, ...m[2]!.split("").map(Number)];
  let sum = 0;
  vals.forEach((v, i) => (sum += v * (9 - i)));
  const r = sum % 11;
  const check = r === 0 ? "0" : 11 - r === 10 ? "A" : String(11 - r);
  return check === m[3];
}

const CARD_PREFIX = /^(?:4|5[1-5]|2[2-7]|3[47]|3[0689]|6(?:011|5|4[4-9]|22)|35)/;

interface Rule {
  kind: PiiKind;
  re: RegExp;
  check?: (v: string) => boolean;
}

const RULES: Rule[] = [
  { kind: "email", re: /\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b/g, check: (v) => !/@(?:example|test|localhost)\.|noreply|no-reply/i.test(v) },
  {
    kind: "credit_card",
    re: /\b(?:\d[ -]?){12,18}\d\b/g,
    check: (v) => {
      const d = digits(v);
      return d.length >= 13 && d.length <= 19 && CARD_PREFIX.test(d) && luhn(d) && !/^(\d)\1+$/.test(d);
    },
  },
  { kind: "iban", re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, check: ibanValid },
  { kind: "us_ssn", re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { kind: "ca_sin", re: /\b[1-79]\d{2}[ -]\d{3}[ -]\d{3}\b/g, check: luhn },
  { kind: "hk_id", re: /\b[A-Z]{1,2}\d{6}\(?[0-9A]\)?(?![\w)])/g, check: hkidValid },
  {
    kind: "phone",
    // International (+country), (area) local, or North American 416-555-0199 / 416.555.0199.
    re: /\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}\b|\(\d{3}\)\s?\d{3}[ .-]\d{4}\b|\b\d{3}[.-]\d{3}[.-]\d{4}\b/g,
    check: (v) => {
      const d = digits(v);
      return d.length >= 8 && d.length <= 15 && !/^(\d)\1+$/.test(d);
    },
  },
  {
    kind: "ip_address",
    re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    check: (v) => !/^(?:127\.|10\.|192\.168\.|0\.|255\.)/.test(v),
  },
];

/** Finds personal data. Overlapping matches keep the earliest rule in the list (cards before phones). */
export function findPii(text: string, kinds: readonly PiiKind[] = DEFAULT_PII_KINDS): PiiMatch[] {
  const want = new Set(kinds);
  const out: PiiMatch[] = [];
  const taken: [number, number][] = [];
  const overlaps = (s: number, e: number) => taken.some(([a, b]) => s < b && e > a);
  for (const r of RULES) {
    if (!want.has(r.kind)) continue;
    r.re.lastIndex = 0;
    for (const m of text.matchAll(r.re)) {
      const value = m[0];
      const start = m.index ?? 0;
      const end = start + value.length;
      if (overlaps(start, end)) continue;
      if (r.check && !r.check(value)) continue;
      out.push({ kind: r.kind, start, end, value });
      taken.push([start, end]);
    }
  }
  return out.sort((a, b) => a.start - b.start);
}

function label(m: PiiMatch): string {
  if (m.kind === "credit_card") return `[CARD ending ${digits(m.value).slice(-4)}]`;
  return `[${m.kind.toUpperCase()}]`;
}

/** Replaces spans (from findPii or from Presidio) with labels. Spans must not overlap. */
export function maskSpans(text: string, spans: { start: number; end: number; label: string }[]): string {
  let out = "";
  let at = 0;
  for (const s of [...spans].sort((a, b) => a.start - b.start)) {
    if (s.start < at) continue;
    out += text.slice(at, s.start) + s.label;
    at = s.end;
  }
  return out + text.slice(at);
}

export function maskPii(text: string, kinds: readonly PiiKind[] = DEFAULT_PII_KINDS): { text: string; matches: PiiMatch[] } {
  const matches = findPii(text, kinds);
  return { text: maskSpans(text, matches.map((m) => ({ start: m.start, end: m.end, label: label(m) }))), matches };
}

export function summarisePii(matches: { kind: string }[]): string {
  const counts = new Map<string, number>();
  for (const m of matches) counts.set(m.kind, (counts.get(m.kind) ?? 0) + 1);
  return [...counts].map(([k, n]) => (n > 1 ? `${n} ${k}` : k)).join(", ");
}
