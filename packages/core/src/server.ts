// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * HTTP Decision API. Binds to 127.0.0.1 by default.
 *
 *   GET  /v1/health                      no auth
 *   POST /v1/events                      adapter token -> Decision
 *   POST /v1/alerts                      adapter token -> raise an alert (used by modules)
 *   GET  /v1/approvals/:id               adapter token -> approval status
 *   GET  /v1/status                      admin token
 *   POST /v1/kill   {engaged, reason}    admin token
 *   GET  /v1/approvals?status=pending    admin token
 *   POST /v1/approvals/:id {approve}     admin token
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AdapterToken } from "./config.js";
import { Gateway, ValidationError, validateEvent } from "./gateway.js";
import type { Alert, Severity } from "./types.js";
import { VERSION } from "./version.js";

const MAX_BODY = 1024 * 1024;

export interface ServerOptions {
  gateway: Gateway;
  adminToken?: string;
  adapters: AdapterToken[];
  modules?: Record<string, boolean>;
}

function digest(s: string): Buffer {
  return createHash("sha256").update(s).digest();
}

export function tokenEquals(a: string, b: string): boolean {
  return timingSafeEqual(digest(a), digest(b));
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function readBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, "body too large (max 1 MB)"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new HttpError(400, "body is not valid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const s = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(s);
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function createApiServer(o: ServerOptions): Server {
  const adapterTokens = o.adapters.filter((a) => a.token);
  const ids = adapterTokens.map(a => a.id);
  const credentials = adapterTokens.map(a => a.token);
  if (ids.some(id => !id || id === "admin") || new Set(ids).size !== ids.length ||
      new Set(credentials).size !== credentials.length || credentials.includes(o.adminToken))
    throw new Error("Each adapter needs a distinct identity and token");

  const bearer = (req: IncomingMessage): string | undefined => {
    const h = req.headers.authorization;
    return h?.startsWith("Bearer ") ? h.slice(7).trim() : undefined;
  };
  const isAdmin = (req: IncomingMessage) => {
    const t = bearer(req);
    return !!t && !!o.adminToken && tokenEquals(t, o.adminToken);
  };
  const adapterId = (req: IncomingMessage): string | undefined => {
    const t = bearer(req);
    if (!t) return undefined;
    return adapterTokens.find((a) => tokenEquals(t, a.token!))?.id;
  };
  const requireAdapter = (req: IncomingMessage) => {
    const id = adapterId(req) ?? (isAdmin(req) ? "admin" : undefined);
    if (!id) throw new HttpError(401, "missing or invalid token");
    return id;
  };
  const requireAdmin = (req: IncomingMessage) => {
    if (!isAdmin(req)) throw new HttpError(401, "admin token required");
  };

  return createServer(async (req, res) => {
    if (req.headers.origin) return send(res, 403, { error: "Use a server-side client" });
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const m = req.method ?? "GET";
      const g = o.gateway;

      if (m === "GET" && path === "/v1/health") return send(res, 200, { ok: true, version: VERSION });

      if (m === "POST" && path === "/v1/events") {
        const adapter = requireAdapter(req);
        const event = validateEvent(await readBody(req));
        const decision = await g.evaluateAsync(event);
        return send(res, 200, { ...decision, eventId: event.id, adapter });
      }

      if (m === "POST" && path === "/v1/alerts") {
        const adapter = requireAdapter(req);
        const b = (await readBody(req)) as Partial<Alert>;
        if (!b || typeof b !== "object") throw new HttpError(400, "Expected an object");
        if (!b.title || typeof b.title !== "string") throw new HttpError(400, "title is required");
        const severity = SEVERITIES.includes(b.severity as Severity) ? (b.severity as Severity) : "medium";
        await g.alert({
          severity,
          title: b.title.slice(0, 300),
          body: typeof b.body === "string" ? b.body.slice(0, 4000) : undefined,
          source: adapter,
          dedupeKey: typeof b.dedupeKey === "string" ? b.dedupeKey.slice(0, 300) : undefined,
        });
        return send(res, 202, { ok: true });
      }

      const appr = path.match(/^\/v1\/approvals\/([0-9a-f-]{36})$/);
      if (m === "GET" && appr) {
        requireAdapter(req);
        const a = g.getApproval(appr[1]!);
        return a ? send(res, 200, isAdmin(req) ? a : { status: a.status }) : send(res, 404, { error: "not found" });
      }

      if (m === "GET" && path === "/v1/status") {
        requireAdmin(req);
        return send(res, 200, {
          version: VERSION,
          kill: g.killState,
          sessions: g.sessionCount,
          pendingApprovals: g.listApprovals("pending").length,
          audit: g.audit.head,
          modules: o.modules ?? {},
          channels: g.notifier?.channels.map((c) => c.name) ?? [],
        });
      }

      if (m === "POST" && path === "/v1/kill") {
        requireAdmin(req);
        const b = (await readBody(req)) as { engaged?: unknown; reason?: unknown };
        if (!b || typeof b.engaged !== "boolean") throw new HttpError(400, "engaged must be true or false");
        return send(res, 200, g.setKill(b.engaged, typeof b.reason === "string" ? b.reason.slice(0, 500) : ""));
      }

      if (m === "GET" && path === "/v1/approvals") {
        requireAdmin(req);
        const st = url.searchParams.get("status");
        return send(res, 200, g.listApprovals(st === "pending" || st === "approved" || st === "denied" ? st : undefined));
      }

      if (m === "POST" && appr) {
        requireAdmin(req);
        const b = (await readBody(req)) as { approve?: unknown };
        if (!b || typeof b.approve !== "boolean") throw new HttpError(400, "approve must be true or false");
        const a = g.decideApproval(appr[1]!, b.approve);
        return a ? send(res, 200, a) : send(res, 404, { error: "not found" });
      }

      send(res, 404, { error: "not found" });
    } catch (err) {
      if (err instanceof HttpError) return send(res, err.status, { error: err.message });
      if (err instanceof ValidationError) return send(res, 400, { error: err.message });
      send(res, 500, { error: "internal error" });
    }
  });
}
