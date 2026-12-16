// Modified for the public source edition, 2026-12-16. See NOTICE.
import { childEnvironment } from "@sentinel-guard/core";
/**
 * MCP stdio proxy. It starts the real MCP server as a child process and sits between it and the
 * agent (Claude Desktop, Claude Code, Cursor, Codex, Windsurf, VS Code...):
 *
 *   agent <-> sentinel agent mcp-proxy --name github -- npx -y @modelcontextprotocol/server-github
 *
 * Every tools/call is checked before it reaches the server; a denied call gets an error result and
 * never runs. Every tool result and resources/read result is checked before the agent sees it:
 * prompt injections are withheld and personal data is masked when the policy says so.
 * Messages are newline-delimited JSON-RPC, as in the MCP stdio transport.
 */
import { spawn, type ChildProcess } from "node:child_process";

import type { Readable, Writable } from "node:stream";
import type { Decision } from "@sentinel-guard/core";
import { AgentGuard, withheldNotice } from "../sdk.js";

interface RpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: unknown;
}

interface Pending {
  kind: "tool" | "resource";
  name: string;
  args: Record<string, unknown>;
}

export function mcpToolName(server: string, tool: string): string {
  return `mcp__${server}__${tool}`;
}

/** Text the agent will read from a tools/call or resources/read result. */
export function resultText(result: Record<string, unknown> | undefined): string {
  if (!result) return "";
  const parts: string[] = [];
  const items = [...((result.content as unknown[]) ?? []), ...((result.contents as unknown[]) ?? [])];
  for (const c of items) {
    const o = c as Record<string, unknown>;
    if (typeof o?.text === "string") parts.push(o.text);
    else if (o?.type === "resource" && typeof (o.resource as Record<string, unknown>)?.text === "string") parts.push(String((o.resource as Record<string, unknown>).text));
  }
  if (result.structuredContent !== undefined) parts.push(JSON.stringify(result.structuredContent));
  return parts.join("\n");
}

function errorResult(id: RpcMessage["id"], text: string): RpcMessage {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

/**
 * Splits a stream into lines and calls fn for each. In serial mode lines are handled one at a time,
 * in order; otherwise each starts at once (a call waiting for approval doesn't hold up the rest).
 */
function lines(stream: Readable, fn: (line: string) => Promise<void>, serial: boolean): Promise<void> {
  return new Promise((resolve) => {
    let buf = "";
    let chain = Promise.resolve();
    const running = new Set<Promise<void>>();
    const handle = (line: string) => {
      if (!line.trim()) return;
      if (serial) {
        chain = chain.then(() => fn(line)).catch(() => undefined);
      } else {
        const p = fn(line).catch(() => undefined);
        running.add(p);
        void p.then(() => running.delete(p));
      }
    };
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      buf += chunk;
      let i: number;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, "");
        buf = buf.slice(i + 1);
        handle(line);
      }
    });
    stream.on("end", () => {
      handle(buf);
      void chain.then(() => Promise.all(running)).then(() => resolve());
    });
  });
}

export interface McpProxyOptions {
  server: string;
  guard: AgentGuard;
  /** Where the agent talks to us (default process.stdin / process.stdout). */
  input?: Readable;
  output?: Writable;
  /** The real server's streams. When missing, `command` is started. */
  child?: { stdin: Writable; stdout: Readable };
  command?: string[];
  log?: (msg: string) => void;
}

export class McpProxy {
  private pending = new Map<string, Pending>();
  private proc?: ChildProcess;
  private out: Writable;
  private toServer!: Writable;
  private log: (msg: string) => void;
  blocked = 0;
  withheld = 0;

  constructor(private o: McpProxyOptions) {
    this.out = o.output ?? process.stdout;
    this.log = o.log ?? ((m) => process.stderr.write(`[sentinel mcp-proxy ${o.server}] ${m}\n`));
  }

  private send(w: Writable, msg: RpcMessage | string): void {
    w.write((typeof msg === "string" ? msg : JSON.stringify(msg)) + "\n");
  }

  /** Starts the proxy; resolves with the child's exit code when either side closes. */
  async run(): Promise<number> {
    let childOut: Readable;
    let exit: Promise<number>;
    if (this.o.child) {
      this.toServer = this.o.child.stdin;
      childOut = this.o.child.stdout;
      exit = Promise.resolve(0);
    } else {
      const [cmd, ...args] = this.o.command ?? [];
      if (!cmd) throw new Error("no MCP server command given (put it after --)");
      // Use a native executable and a separate argument array on all platforms.
      this.proc = spawn(cmd, args, { env: childEnvironment(), stdio: ["pipe", "pipe", "inherit"], shell: false });
      this.toServer = this.proc.stdin!;
      childOut = this.proc.stdout!;
      exit = new Promise((res) => {
        this.proc!.on("exit", (code) => res(code ?? 0));
        this.proc!.on("error", (err) => {
          this.log(`could not start the MCP server: ${err.message}`);
          res(127);
        });
      });
    }
    const input = this.o.input ?? process.stdin;
    const fromAgent = lines(input, (l) => this.fromAgent(l), false);
    const fromServer = lines(childOut, (l) => this.fromServer(l), true);
    void fromAgent.then(() => this.toServer.end());
    await fromServer;
    return exit;
  }

  stop(): void {
    this.proc?.kill();
  }

  async fromAgent(line: string): Promise<void> {
    let msg: RpcMessage;
    try {
      msg = JSON.parse(line) as RpcMessage;
    } catch {
      this.send(this.toServer, line);
      return;
    }
    const key = msg.id === undefined || msg.id === null ? undefined : JSON.stringify(msg.id);
    if (msg.method === "tools/call" && key) {
      const name = mcpToolName(this.o.server, String(msg.params?.name ?? ""));
      const args = (msg.params?.arguments as Record<string, unknown>) ?? {};
      let d: Decision;
      try {
        d = await this.o.guard.check({ kind: "tool_call", tool: { name, args } });
      } catch (err) {
        d = { action: "deny", reasons: [`check failed: ${(err as Error).message}`], ruleIds: ["client.fail-closed"] };
      }
      if (d.action === "deny" || d.action === "quarantine") {
        this.blocked++;
        this.log(`blocked ${name}: ${d.reasons.join("; ")}`);
        this.send(this.out, errorResult(msg.id, `Sentinel blocked this tool call: ${d.reasons.join("; ") || d.action}`));
        return;
      }
      this.pending.set(key, { kind: "tool", name, args });
    } else if (msg.method === "resources/read" && key) {
      const uri = String(msg.params?.uri ?? "");
      this.pending.set(key, { kind: "resource", name: mcpToolName(this.o.server, "resources/read"), args: { uri } });
    }
    this.send(this.toServer, msg);
  }

  async fromServer(line: string): Promise<void> {
    let msg: RpcMessage;
    try {
      msg = JSON.parse(line) as RpcMessage;
    } catch {
      this.send(this.out, line);
      return;
    }
    const key = msg.id === undefined || msg.id === null || msg.method ? undefined : JSON.stringify(msg.id);
    const p = key ? this.pending.get(key) : undefined;
    if (!p || !key) {
      this.send(this.out, msg);
      return;
    }
    this.pending.delete(key);
    const text = resultText(msg.result);
    if (!msg.result || !text) {
      this.send(this.out, msg);
      return;
    }
    let d: Decision;
    try {
      d = await this.o.guard.check({ kind: "tool_result", tool: { name: p.name, args: p.args }, content: text });
    } catch (err) {
      d = { action: "deny", reasons: [`check failed: ${(err as Error).message}`], ruleIds: ["client.fail-closed"] };
    }
    if (d.action === "deny" || d.action === "quarantine") {
      this.withheld++;
      this.log(`withheld output of ${p.name}: ${d.reasons.join("; ")}`);
      this.send(this.out, errorResult(msg.id, withheldNotice(d)));
      return;
    }
    if (d.action === "redact" && d.rewritten !== undefined) {
      const masked: Record<string, unknown> =
        p.kind === "resource"
          ? { contents: [{ uri: String(p.args.uri ?? ""), mimeType: "text/plain", text: d.rewritten }] }
          : { content: [{ type: "text", text: d.rewritten }], isError: msg.result.isError === true };
      this.send(this.out, { ...msg, result: masked });
      return;
    }
    this.send(this.out, msg);
  }
}

export interface McpConfigFile {
  mcpServers?: Record<string, Record<string, unknown>>;
  servers?: Record<string, Record<string, unknown>>;
  [k: string]: unknown;
}

export const PROXY_MARK = "mcp-proxy";

/**
 * Routes each stdio server in an MCP config (Claude Desktop, Claude Code .mcp.json, Cursor,
 * Windsurf, VS Code) through the proxy. Remote (url) servers are left alone and reported.
 */
export function wrapMcpConfig(
  cfg: McpConfigFile,
  proxy: { node: string; bin: string; config: string },
  only?: string[],
): { config: McpConfigFile; wrapped: string[]; skipped: string[] } {
  const out: McpConfigFile = structuredClone(cfg);
  const wrapped: string[] = [];
  const skipped: string[] = [];
  for (const key of ["mcpServers", "servers"] as const) {
    const servers = out[key];
    if (!servers || typeof servers !== "object") continue;
    for (const [name, s] of Object.entries(servers)) {
      if (only?.length && !only.includes(name)) continue;
      const args = Array.isArray(s.args) ? (s.args as unknown[]).map(String) : [];
      if (typeof s.command !== "string") {
        skipped.push(`${name} (remote server: route it with an HTTP proxy instead)`);
        continue;
      }
      if (args.includes(PROXY_MARK) && args.includes("--")) {
        skipped.push(`${name} (already protected)`);
        continue;
      }
      servers[name] = { ...s, command: proxy.node, args: [proxy.bin, "agent", PROXY_MARK, "--name", name, "--config", proxy.config, "--", s.command, ...args] };
      wrapped.push(name);
    }
  }
  return { config: out, wrapped, skipped };
}

export function unwrapMcpConfig(cfg: McpConfigFile): { config: McpConfigFile; restored: string[] } {
  const out: McpConfigFile = structuredClone(cfg);
  const restored: string[] = [];
  for (const key of ["mcpServers", "servers"] as const) {
    const servers = out[key];
    if (!servers) continue;
    for (const [name, s] of Object.entries(servers)) {
      const args = Array.isArray(s.args) ? (s.args as unknown[]).map(String) : [];
      const sep = args.indexOf("--");
      if (!args.includes(PROXY_MARK) || sep < 0 || sep === args.length - 1) continue;
      servers[name] = { ...s, command: args[sep + 1], args: args.slice(sep + 2) };
      restored.push(name);
    }
  }
  return { config: out, restored };
}
