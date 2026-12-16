// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Delivery channels. Each one sends an already-redacted message and throws on failure. */
import { createHmac } from "node:crypto";
import { checkEndpoint } from "../transport.js";
import nodemailer from "nodemailer";
import type { NotifyConfig } from "../config.js";

export interface Message {
  subject: string;
  text: string;
  severity: string;
}

export interface Channel {
  name: string;
  send(m: Message): Promise<void>;
}

const TIMEOUT_MS = 10_000;

async function post(url: string, body: string, headers: Record<string, string>): Promise<void> {
  checkEndpoint(url);
  const res = await fetch(url, { redirect: "error", method: "POST", body, headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
}

export function telegramChannel(cfg: NonNullable<NotifyConfig["telegram"]>): Channel | undefined {
  if (!cfg.bot_token || !cfg.chat_id) return undefined;
  const token = cfg.bot_token;
  const chat = cfg.chat_id;
  return {
    name: "telegram",
    async send(m) {
      const text = `${m.subject}\n\n${m.text}`.slice(0, 4000);
      await post(`https://api.telegram.org/bot${token}/sendMessage`, JSON.stringify({ chat_id: chat, text, disable_web_page_preview: true }), {
        "content-type": "application/json",
      });
    },
  };
}

export function emailChannel(cfg: NonNullable<NotifyConfig["email"]>): Channel | undefined {
  if (!cfg.smtp_url || !cfg.to) return undefined;
  checkEndpoint(cfg.smtp_url, true);
  const transport = nodemailer.createTransport(cfg.smtp_url);
  const from = cfg.from ?? "Sentinel <sentinel@localhost>";
  const to = cfg.to;
  return {
    name: "email",
    async send(m) {
      await transport.sendMail({ from, to, subject: m.subject, text: m.text });
    },
  };
}

/** Generic JSON webhook. With a secret, adds X-Sentinel-Signature: sha256=<hmac of body>. */
export function webhookChannel(cfg: NonNullable<NotifyConfig["webhook"]>): Channel | undefined {
  if (!cfg.url) return undefined;
  const url = cfg.url;
  checkEndpoint(url);
  const secret = cfg.secret;
  return {
    name: "webhook",
    async send(m) {
      const body = JSON.stringify({ subject: m.subject, text: m.text, severity: m.severity, ts: new Date().toISOString() });
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (secret) headers["x-sentinel-signature"] = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
      await post(url, body, headers);
    },
  };
}

/** WhatsApp through the Meta WhatsApp Cloud API (text message). */
export function whatsappChannel(cfg: NonNullable<NotifyConfig["whatsapp"]>): Channel | undefined {
  if (!cfg.phone_number_id || !cfg.access_token || !cfg.to) return undefined;
  const { phone_number_id, access_token, to } = cfg;
  return {
    name: "whatsapp",
    async send(m) {
      const body = JSON.stringify({
        messaging_product: "whatsapp",
        to,
        type: "text",
        text: { body: `${m.subject}\n\n${m.text}`.slice(0, 4000) },
      });
      await post(`https://graph.facebook.com/v21.0/${encodeURIComponent(phone_number_id)}/messages`, body, {
        "content-type": "application/json",
        authorization: `Bearer ${access_token}`,
      });
    },
  };
}

export function buildChannels(cfg: NotifyConfig): Channel[] {
  return [
    cfg.telegram && telegramChannel(cfg.telegram),
    cfg.email && emailChannel(cfg.email),
    cfg.webhook && webhookChannel(cfg.webhook),
    cfg.whatsapp && whatsappChannel(cfg.whatsapp),
  ].filter((c): c is Channel => !!c);
}
