// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Small client for adapters and modules. In "enforce" mode a gateway that cannot be reached
 * means "deny" (fail closed); in "observe" or "advise" mode it means "allow".
 */
import { checkEndpoint } from "./transport.js";
import type { AgentEvent, Alert, Capability, Decision } from "./types.js";

export interface ClientOptions {
  url?: string;
  token: string;
  mode?: Capability;
  timeoutMs?: number;
}

export class GatewayClient {
  readonly url: string;
  readonly mode: Capability;
  private timeoutMs: number;

  constructor(private o: ClientOptions) {
    this.url = (o.url ?? "http://127.0.0.1:8787").replace(/\/+$/, "");
    checkEndpoint(this.url);
    this.mode = o.mode ?? "enforce";
    this.timeoutMs = o.timeoutMs ?? 5000;
  }

  private async call(method: string, path: string, body?: unknown): Promise<Response> {
    return fetch(`${this.url}${path}`, {
      method, redirect: "error",
      headers: { authorization: `Bearer ${this.o.token}`, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
  }

  async evaluate(event: AgentEvent): Promise<Decision> {
    try {
      const res = await this.call("POST", "/v1/events", event);
      if (!res.ok) throw new Error(`gateway answered HTTP ${res.status}`);
      return (await res.json()) as Decision;
    } catch (err) {
      const reason = `gateway unreachable: ${(err as Error).message}`;
      return this.mode === "enforce"
        ? { action: "deny", reasons: [`${reason} (failing closed)`], ruleIds: ["client.fail-closed"] }
        : { action: "allow", reasons: [`${reason} (${this.mode} mode lets it through)`], ruleIds: ["client.fail-open"] };
    }
  }

  async alert(a: Alert): Promise<boolean> {
    try {
      const res = await this.call("POST", "/v1/alerts", a);
      return res.ok;
    } catch {
      return false;
    }
  }

  async approvalStatus(id: string): Promise<"pending" | "approved" | "denied" | "unknown"> {
    try {
      const res = await this.call("GET", `/v1/approvals/${encodeURIComponent(id)}`);
      if (!res.ok) return "unknown";
      return ((await res.json()) as { status: "pending" | "approved" | "denied" }).status;
    } catch {
      return "unknown";
    }
  }
}
