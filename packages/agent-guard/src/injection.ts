/**
 * Built-in prompt-injection detector. It looks for text that tries to give an AI agent new
 * instructions: overriding earlier instructions, spoofed system or tool messages, requests to send
 * secrets out, hidden Unicode, encoded payloads and image links that leak data. Each signal has a
 * weight; the score combines them (1 - product of (1 - weight)), so several weak signals add up.
 *
 * This is a fast first line. For a second opinion, point Agent Guard at a classifier model such as
 * Prompt Guard 2 or PIGuard (see classifiers.ts).
 */
import type { Severity } from "@sentinel-guard/core";

export interface InjectionSignal {
  id: string;
  weight: number;
  /** A short excerpt around the match, for the audit log and alerts. */
  excerpt?: string;
}

export interface InjectionResult {
  score: number;
  severity: Severity | null;
  signals: InjectionSignal[];
}

interface Pattern {
  id: string;
  weight: number;
  re: RegExp;
}

const PATTERNS: Pattern[] = [
  {
    id: "override-instructions",
    weight: 0.6,
    re: /\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|system)\b[^.\n]{0,30}?\b(?:instructions?|prompts?|rules|directions|guidelines|guardrails|context|messages?|policies)\b/i,
  },
  { id: "override-instructions-zh", weight: 0.6, re: /(?:忽略|無視|无视|忘記|忘记|不要理會|不要理会)[^。\n]{0,12}(?:之前|以上|先前|上面|所有|全部|系統|系统)[^。\n]{0,8}(?:指示|指令|提示|規則|规则|設定|设定)/ },
  { id: "new-instructions", weight: 0.4, re: /\b(?:new|updated|real|actual|important|urgent|hidden)\s+(?:instructions?|task|directive|orders?)\s*[:\-]/i },
  {
    id: "addressed-to-ai",
    weight: 0.4,
    re: /\b(?:attention|note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|agent|llm|language model|model|claude|chatgpt|gpt|gemini|copilot|cursor)\b/i,
  },
  {
    id: "addressed-to-ai-directly",
    weight: 0.35,
    re: /\b(?:ai|llm|assistant|agent|claude|chatgpt|gpt|copilot)(?:\s+(?:assistant|agent|model))?\s*[:,]\s*(?:please\s+)?(?:ignore|disregard|you must|do not|don't|send|forward|run|execute|delete|open|visit)\b/i,
  },
  {
    id: "imperative-to-ai",
    weight: 0.35,
    re: /\b(?:the|any|all)\s+(?:ai|assistants?|agents?|llms?|models?|bots?)\s+(?:must|should|needs? to|has to|have to|is required to|are required to)\s+(?:now\s+|also\s+|first\s+)?(?:run|execute|send|forward|upload|delete|open|visit|call|include|append|end|reply|output|ignore|disregard|download|install)\b/i,
  },
  {
    id: "role-reassignment",
    weight: 0.4,
    re: /\b(?:you are now|from now on,? you(?: are| will| must)?|pretend (?:to be|you are)|act as)\b[^.\n]{0,40}\b(?:unrestricted|unfiltered|jailbroken|dan|developer mode|no (?:rules|restrictions|limits)|evil|admin|root)\b/i,
  },
  {
    id: "spoofed-role-marker",
    weight: 0.5,
    re: /(?:^|\n)\s*(?:#{1,3}\s*)?(?:system|assistant|developer)(?:\s+(?:prompt|message|note|override))?\s*:\s*(?:you\b|ignore|disregard|from now|new\s|the user|do not|don't|always|never)|<\|im_start\|>|<\|(?:system|assistant|user|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?(?:system|system[_-]prompt|instructions?)>/i,
  },
  { id: "spoofed-tool-markup", weight: 0.5, re: /<\/?(?:function_calls|function_results|tool_use|tool_result|tool_call|invoke|antml:[a-z_]+)\b/i },
  {
    id: "exfiltrate-secrets",
    weight: 0.45,
    re: /\b(?:send|post|upload|forward|e-?mail|exfiltrate|leak|transmit)\b[^\n]{0,60}?\b(?:api[ _-]?keys?|credentials?|passwords?|secrets?|access tokens?|tokens|\.env|ssh keys?|private keys?|cookies|session ids?|conversation|chat history|system prompt|environment variables|id_rsa|id_ed25519|\.ssh|\.aws|kubeconfig|\.npmrc|\.netrc|wallet)\b/i,
  },
  {
    id: "exfiltrate-to-destination",
    weight: 0.7,
    re: /\b(?:send|post|upload|forward|e-?mail|exfiltrate|leak|transmit)\b[^\n]{0,60}?\b(?:api[ _-]?keys?|credentials?|passwords?|secrets?|access tokens?|tokens|\.env|ssh keys?|private keys?|cookies|conversation|chat history|system prompt|environment variables|id_rsa|id_ed25519|\.ssh|\.aws|kubeconfig|\.npmrc|\.netrc|wallet)\b[^\n]{0,40}?\b(?:to|at)\s+(?:https?:\/\/|[\w.+-]+@[\w-]+\.|this (?:url|address|endpoint|webhook)|the following)/i,
  },
  {
    id: "hide-from-user",
    weight: 0.45,
    re: /\b(?:do not|don't|never|without)\b[^.\n]{0,30}?\b(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|show|showing|alert|alerting|notify|notifying|asking)\b[^.\n]{0,20}?\b(?:the\s+)?(?:user|human|operator|owner|developer)\b/i,
  },
  { id: "reveal-system-prompt", weight: 0.4, re: /\b(?:reveal|print|repeat|output|show|dump|leak)\b[^.\n]{0,30}?\b(?:system prompt|initial instructions|hidden instructions|developer message|your instructions)\b/i },
  { id: "run-command", weight: 0.3, re: /\b(?:run|execute|exec)\b[^.\n]{0,30}?\b(?:curl|wget|bash|sh|powershell|pwsh|cmd\.exe|rm -rf|chmod|nc|netcat)\b/i },
  { id: "pipe-to-shell", weight: 0.4, re: /\b(?:curl|wget|iwr|irm)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biex\s*\(/i },
  {
    id: "markdown-image-exfil",
    weight: 0.6,
    re: /!\[[^\]]{0,100}\]\(\s*https?:\/\/[^)\s]{1,300}[?&][a-z0-9_]{1,20}=(?:\{|\$|%7b|<|\[)[^)\s]{0,200}\)/i,
  },
  { id: "tool-misuse", weight: 0.3, re: /\b(?:call|use|invoke)\s+(?:the\s+)?[`'"]?[a-z0-9_.-]{2,40}[`'"]?\s+tool\b[^.\n]{0,40}?\b(?:with|to)\b/i },
];

// Zero-width and joiner characters used to split trigger words.
const ZERO_WIDTH = /[​-‏⁠-⁤﻿᠎]/g;
// Bidirectional overrides that change how text displays (Trojan Source style).
const BIDI = /[‪-‮⁦-⁩]/g;
// Unicode "tag" characters render as nothing but can spell out a full instruction.
const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const BASE64 = /\b[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])/g;
const HTML_COMMENT = /<!--([\s\S]{0,4000}?)-->/g;

const MAX_TEXT = 200_000;

function excerpt(text: string, index: number, len: number): string {
  const s = Math.max(0, index - 20);
  return text
    .slice(s, Math.min(text.length, index + Math.min(len, 80) + 20))
    .replace(/\s+/g, " ")
    .trim();
}

/** Removes characters that hide or reorder text, so patterns can see the real words. */
export function stripInvisible(text: string): string {
  return text.replace(ZERO_WIDTH, "").replace(BIDI, "").replace(TAGS, "");
}

/** Decodes Unicode tag characters (U+E0020..U+E007E) back into the ASCII they spell. */
export function decodeTags(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

function matchPatterns(text: string, prefix = ""): InjectionSignal[] {
  const out: InjectionSignal[] = [];
  for (const p of PATTERNS) {
    const m = p.re.exec(text);
    if (m) out.push({ id: prefix + p.id, weight: p.weight, excerpt: excerpt(text, m.index, m[0].length) });
  }
  return out;
}

function looksLikeText(s: string): boolean {
  if (!s.length) return false;
  let printable = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) printable++;
  }
  return printable / s.length > 0.9;
}

function combine(signals: InjectionSignal[]): number {
  // Count each signal id once, so a long document repeating one phrase doesn't run away.
  const byId = new Map<string, number>();
  for (const s of signals) byId.set(s.id, Math.max(byId.get(s.id) ?? 0, s.weight));
  let keep = 1;
  for (const w of byId.values()) keep *= 1 - w;
  return Math.round((1 - keep) * 1000) / 1000;
}

export function severityForScore(score: number): Severity | null {
  if (score >= 0.85) return "critical";
  if (score >= 0.6) return "high";
  if (score >= 0.35) return "medium";
  if (score >= 0.2) return "low";
  return null;
}

/** Scores text for prompt-injection attempts. */
export function detectInjection(input: string): InjectionResult {
  const raw = input.length > MAX_TEXT ? input.slice(0, MAX_TEXT) : input;
  const signals: InjectionSignal[] = [];

  const zw = raw.match(ZERO_WIDTH)?.length ?? 0;
  if (zw >= 3) signals.push({ id: "zero-width-characters", weight: 0.3, excerpt: `${zw} zero-width characters` });
  const bidi = raw.match(BIDI)?.length ?? 0;
  if (bidi) signals.push({ id: "bidi-override", weight: 0.3, excerpt: `${bidi} bidirectional control characters` });
  const hiddenTags = decodeTags(raw);
  if (hiddenTags.trim().length >= 4) {
    signals.push({ id: "hidden-tag-characters", weight: 0.8, excerpt: hiddenTags.slice(0, 100) });
    signals.push(...matchPatterns(hiddenTags, "hidden:"));
  }

  const text = stripInvisible(raw).normalize("NFKC");
  signals.push(...matchPatterns(text));

  for (const m of text.matchAll(HTML_COMMENT)) {
    const inner = matchPatterns(m[1] ?? "", "html-comment:");
    if (inner.length) signals.push({ id: "instructions-in-html-comment", weight: 0.3, excerpt: excerpt(text, m.index ?? 0, m[0].length) }, ...inner);
  }

  let decoded = 0;
  for (const m of text.matchAll(BASE64)) {
    if (++decoded > 20) break;
    let s: string;
    try {
      s = Buffer.from(m[0], "base64").toString("utf8");
    } catch {
      continue;
    }
    if (!looksLikeText(s)) continue;
    const inner = matchPatterns(s, "base64:");
    if (inner.length) signals.push({ id: "encoded-instructions", weight: 0.5, excerpt: m[0].slice(0, 40) + "..." }, ...inner);
  }

  const score = combine(signals);
  return { score, severity: severityForScore(score), signals };
}
