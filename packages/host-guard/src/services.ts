/**
 * Known services and harmless, read-only probes that tell whether a local service answers
 * without a password. Probes only ever connect to this machine (127.0.0.1 / ::1).
 */
import type { Severity } from "@sentinel-guard/core";
import { Socket } from "node:net";

export interface ServiceInfo {
  name: string;
  /** Severity when it listens on the network (not just this machine). */
  exposedSeverity: Severity;
  why: string;
  probe?: "redis" | "memcached" | "http-json";
  /** For http-json probes: the path that only answers 200 when no auth is set. */
  path?: string;
}

export const KNOWN_PORTS: Record<number, ServiceInfo> = {
  21: { name: "FTP", exposedSeverity: "high", why: "FTP sends passwords in plain text" },
  23: { name: "Telnet", exposedSeverity: "critical", why: "Telnet sends everything, including passwords, in plain text" },
  445: { name: "SMB file sharing", exposedSeverity: "high", why: "file sharing is a common way in for ransomware" },
  1433: { name: "SQL Server", exposedSeverity: "high", why: "databases should not be reachable from other machines" },
  2375: { name: "Docker API (no TLS)", exposedSeverity: "critical", why: "anyone who reaches it can run containers as root", probe: "http-json", path: "/version" },
  3000: { name: "Development server", exposedSeverity: "medium", why: "dev servers often have debug features and no auth" },
  3306: { name: "MySQL / MariaDB", exposedSeverity: "high", why: "databases should not be reachable from other machines" },
  3389: { name: "Remote Desktop", exposedSeverity: "high", why: "RDP is a top target for password guessing" },
  4200: { name: "Development server", exposedSeverity: "medium", why: "dev servers often have debug features and no auth" },
  5000: { name: "Development server", exposedSeverity: "medium", why: "dev servers often have debug features and no auth" },
  5173: { name: "Vite dev server", exposedSeverity: "medium", why: "dev servers can serve any file in your project" },
  5432: { name: "PostgreSQL", exposedSeverity: "high", why: "databases should not be reachable from other machines" },
  5601: { name: "Kibana", exposedSeverity: "high", why: "dashboards expose your log data" },
  5900: { name: "VNC", exposedSeverity: "critical", why: "remote screen access is often weakly protected" },
  5984: { name: "CouchDB", exposedSeverity: "high", why: "may allow admin access without a password", probe: "http-json", path: "/_all_dbs" },
  6379: { name: "Redis", exposedSeverity: "critical", why: "Redis without a password can be taken over", probe: "redis" },
  8000: { name: "Development server", exposedSeverity: "medium", why: "dev servers often have debug features and no auth" },
  8080: { name: "Web / proxy server", exposedSeverity: "medium", why: "check that it is meant to be public" },
  8086: { name: "InfluxDB", exposedSeverity: "high", why: "databases should not be reachable from other machines" },
  8888: { name: "Jupyter", exposedSeverity: "critical", why: "Jupyter without a token lets anyone run code", probe: "http-json", path: "/api/kernels" },
  9200: { name: "Elasticsearch", exposedSeverity: "critical", why: "open Elasticsearch leaks all indexed data", probe: "http-json", path: "/_cat/indices?format=json" },
  9229: { name: "Node.js debugger", exposedSeverity: "critical", why: "an open debugger lets anyone run code in your app", probe: "http-json", path: "/json/version" },
  11211: { name: "Memcached", exposedSeverity: "high", why: "memcached has no auth and leaks cached data", probe: "memcached" },
  11434: { name: "Ollama", exposedSeverity: "high", why: "anyone who reaches it can use your models and machine", probe: "http-json", path: "/api/tags" },
  15672: { name: "RabbitMQ management", exposedSeverity: "high", why: "admin UI for your message queue" },
  27017: { name: "MongoDB", exposedSeverity: "critical", why: "databases should not be reachable from other machines" },
};

function rawProbe(host: string, port: number, send: string, timeoutMs: number): Promise<string | undefined> {
  return new Promise((resolve) => {
    const s = new Socket();
    let buf = "";
    const done = (v: string | undefined) => {
      s.destroy();
      resolve(v);
    };
    s.setTimeout(timeoutMs, () => done(buf || undefined));
    s.once("error", () => done(undefined));
    s.connect(port, host, () => s.write(send));
    s.on("data", (d) => {
      buf += d.toString("utf8");
      if (buf.includes("\n")) done(buf);
    });
  });
}

export type ProbeResult = "open" | "protected" | "unknown";

/** Checks whether a service on this machine answers without credentials. */
export async function probeNoAuth(info: ServiceInfo, port: number, host = "127.0.0.1", timeoutMs = 1500): Promise<ProbeResult> {
  if (!/^(127\.|::1$)/.test(host)) throw new Error("probes only run against this machine");
  if (info.probe === "redis") {
    const r = await rawProbe(host, port, "PING\r\n", timeoutMs);
    if (!r) return "unknown";
    if (r.startsWith("+PONG")) return "open";
    if (/NOAUTH|WRONGPASS|Authentication required/i.test(r)) return "protected";
    return "unknown";
  }
  if (info.probe === "memcached") {
    const r = await rawProbe(host, port, "version\r\n", timeoutMs);
    return r?.startsWith("VERSION") ? "open" : r ? "protected" : "unknown";
  }
  if (info.probe === "http-json" && info.path) {
    try {
      const res = await fetch(`http://${host.includes(":") ? `[${host}]` : host}:${port}${info.path}`, {
        signal: AbortSignal.timeout(timeoutMs),
        redirect: "manual",
      });
      if (res.status === 401 || res.status === 403) return "protected";
      if (res.ok && (res.headers.get("content-type") ?? "").includes("json")) return "open";
      return "unknown";
    } catch {
      return "unknown";
    }
  }
  return "unknown";
}
