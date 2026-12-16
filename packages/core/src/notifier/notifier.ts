/**
 * Routes alerts by severity:
 *   critical -> every configured channel, immediately
 *   high     -> Telegram and email, immediately (or any configured channel if neither is set up)
 *   medium   -> one grouped message per hour
 *   low      -> one daily digest
 * Repeats of the same alert inside the dedupe window are merged and counted.
 * Every alert is redacted before it is sent, so alerts never carry secrets.
 */
import { tr } from "../i18n.js";
import type { NotifyConfig, RouteTarget } from "../config.js";
import { redactText } from "../redact.js";
import type { Alert, Severity } from "../types.js";
import type { Channel, Message } from "./channels.js";

export const DEFAULT_ROUTES: Record<Severity, RouteTarget> = {
  critical: ["*"],
  high: ["telegram", "email"],
  medium: "hourly",
  low: "daily",
};

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

export interface DeliveryResult {
  channel: string;
  ok: boolean;
  error?: string;
}

export interface NotifierOptions {
  /** Called after every delivery attempt; the gateway writes these to the audit log. */
  onDelivery?: (alert: Alert, results: DeliveryResult[]) => void;
  now?: () => number;
}

interface Seen {
  at: number;
  suppressed: number;
}

export class Notifier {
  private routes: Record<Severity, RouteTarget>;
  private dedupeMs: number;
  private seen = new Map<string, Seen>();
  private batches: Record<"hourly" | "daily", Alert[]> = { hourly: [], daily: [] };
  private timers: NodeJS.Timeout[] = [];
  private now: () => number;

  constructor(
    readonly channels: Channel[],
    cfg: NotifyConfig = {},
    private opts: NotifierOptions = {},
  ) {
    this.routes = { ...DEFAULT_ROUTES, ...(cfg.routes ?? {}) } as Record<Severity, RouteTarget>;
    this.dedupeMs = (cfg.dedupe_minutes ?? 10) * 60 * 1000;
    this.now = opts.now ?? Date.now;
  }

  /** Starts the hourly and daily flush timers. Not needed for one-off sends. */
  startTimers(): void {
    const h = setInterval(() => void this.flush("hourly"), HOUR);
    const d = setInterval(() => void this.flush("daily"), DAY);
    h.unref();
    d.unref();
    this.timers.push(h, d);
  }

  async stop(): Promise<void> {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    await this.flush("hourly");
    await this.flush("daily");
  }

  /** Returns the channels it was sent to now, or "hourly"/"daily"/"deduped". */
  async notify(input: Alert): Promise<DeliveryResult[] | "hourly" | "daily" | "deduped"> {
    const alert: Alert = {
      ...input,
      title: redactText(input.title),
      body: input.body ? redactText(input.body) : undefined,
      ts: input.ts ?? new Date(this.now()).toISOString(),
    };
    const key = alert.dedupeKey ?? `${alert.source}|${alert.severity}|${alert.title}`;
    const prev = this.seen.get(key);
    const t = this.now();
    if (prev && t - prev.at < this.dedupeMs) {
      prev.suppressed++;
      return "deduped";
    }
    const suppressed = prev?.suppressed ?? 0;
    this.seen.set(key, { at: t, suppressed: 0 });
    this.prune(t);
    if (suppressed > 0) alert.body = `${alert.body ?? ""}\n(${suppressed} similar alert(s) merged since the last one.)`.trim();

    const route = this.routes[alert.severity];
    if (route === "hourly" || route === "daily") {
      this.batches[route].push(alert);
      return route;
    }
    return this.deliver(alert, route, formatAlert(alert));
  }

  async flush(which: "hourly" | "daily"): Promise<DeliveryResult[]> {
    const items = this.batches[which];
    if (items.length === 0) return [];
    this.batches[which] = [];
    const subject = `[Sentinel] ${tr(which === "hourly" ? "Hourly summary: {n} alert(s)" : "Daily digest: {n} alert(s)", { n: items.length })}`;
    const text = items.map((a) => `- [${severityLabel(a.severity)}] ${a.title} (${a.source}, ${a.ts})${a.body ? `\n  ${a.body.replace(/\n/g, "\n  ")}` : ""}`).join("\n");
    const digest: Alert = { severity: which === "hourly" ? "medium" : "low", title: subject, source: "notifier" };
    return this.deliver(digest, ["telegram", "email", "webhook"], { subject, text, severity: digest.severity });
  }

  private async deliver(alert: Alert, targets: string[], msg: Message): Promise<DeliveryResult[]> {
    const all = targets.includes("*");
    let chosen = this.channels.filter((c) => all || targets.includes(c.name));
    // If none of the route's channels is set up, use whatever is, so no alert is lost.
    if (chosen.length === 0) chosen = this.channels;
    const results = await Promise.all(
      chosen.map(async (c): Promise<DeliveryResult> => {
        try {
          await c.send(msg);
          return { channel: c.name, ok: true };
        } catch (err) {
          return { channel: c.name, ok: false, error: redactText(String((err as Error).message ?? err)) };
        }
      }),
    );
    this.opts.onDelivery?.(alert, results);
    return results;
  }

  private prune(t: number): void {
    if (this.seen.size < 5000) return;
    for (const [k, v] of this.seen) if (t - v.at > this.dedupeMs) this.seen.delete(k);
  }
}

export function formatAlert(a: Alert): Message {
  const subject = `[Sentinel] ${severityLabel(a.severity)}: ${a.title}`;
  const text = [a.body, tr("Source: {source}", { source: a.source }), tr("Time: {ts}", { ts: a.ts })].filter(Boolean).join("\n");
  return { subject, text, severity: a.severity };
}

const SEVERITY_WORD: Record<string, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW" };

/** CRITICAL, HIGH… in the chosen language. */
export function severityLabel(s: string): string {
  const w = SEVERITY_WORD[s];
  return w ? tr(w) : s.toUpperCase();
}
