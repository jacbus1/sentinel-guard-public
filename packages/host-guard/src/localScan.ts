/** One pass over this machine: listening ports, unprotected services, Docker and project folders. */
import { tr } from "@sentinel-guard/core";
import { listDockerPublished, type PublishedPort } from "./docker.js";
import { exposureOf, listListeningPorts, type ListeningPort } from "./ports.js";
import { checkProject } from "./projects.js";
import { KNOWN_PORTS, probeNoAuth, type ProbeResult } from "./services.js";
import { findingId, type Finding } from "./types.js";

export interface LocalScanOptions {
  projects?: string[];
  /** Ports you expect to be reachable from the network (e.g. 22, 443); they are not reported. */
  allowed_exposed_ports?: number[];
  probe?: boolean;
  /** Injection points for tests. */
  listPorts?: () => Promise<ListeningPort[]>;
  listDocker?: () => Promise<PublishedPort[] | undefined>;
  probeFn?: typeof probeNoAuth;
}

export interface LocalScanResult {
  at: string;
  ports: ListeningPort[];
  docker?: PublishedPort[];
  findings: Finding[];
}

const SEVERITY_DOWN = { critical: "high", high: "medium", medium: "low", low: "low" } as const;

export async function scanLocal(o: LocalScanOptions = {}): Promise<LocalScanResult> {
  const ports = await (o.listPorts ?? listListeningPorts)();
  const findings: Finding[] = [];
  const allowed = new Set(o.allowed_exposed_ports ?? []);
  const probe = o.probeFn ?? probeNoAuth;
  const probed = new Map<number, ProbeResult>();

  for (const p of ports) {
    const info = KNOWN_PORTS[p.port];
    const exposure = exposureOf(p.address);
    const who = p.process ? ` (${p.process}${p.pid ? `, pid ${p.pid}` : ""})` : "";
    const target = `${p.address}:${p.port}`;
    if (exposure === "network" && !allowed.has(p.port)) {
      if (info) {
        findings.push({
          id: findingId("exposed-service", target),
          rule: "exposed-service",
          severity: info.exposedSeverity,
          title: tr("{name} on port {port} is reachable from the network{who}", { name: tr(info.name), port: p.port, who }),
          detail: tr(info.why),
          target,
          fix: tr("Bind it to 127.0.0.1, or block port {port} in your firewall if other machines do not need it.", { port: p.port }),
        });
      } else if (p.port < 49152) {
        findings.push({
          id: findingId("exposed-port", target),
          rule: "exposed-port",
          severity: "low",
          title: tr("Port {port} is open to the network{who}", { port: p.port, who }),
          target,
          fix: tr("If nothing outside this computer needs it, bind it to 127.0.0.1 or block it. If it should be open, add {port} to allowed_exposed_ports.", { port: p.port }),
        });
      }
    }
    if (info?.probe && o.probe !== false && !probed.has(p.port)) {
      const r = await probe(info, p.port, "127.0.0.1").catch(() => "unknown" as ProbeResult);
      probed.set(p.port, r);
      if (r === "open") {
        const sev = exposure === "network" ? "critical" : SEVERITY_DOWN[info.exposedSeverity];
        findings.push({
          id: findingId("no-auth", `localhost:${p.port}`),
          rule: "no-auth",
          severity: sev,
          title: tr("{name} on port {port} answers without a password{who}", { name: tr(info.name), port: p.port, who }),
          detail: exposure === "network" ? tr("It is also reachable from other machines.") : tr("Any program or website script on this machine can use it."),
          target: `localhost:${p.port}`,
          fix: tr("Turn on authentication for {name}.", { name: tr(info.name) }),
        });
      }
    }
  }

  const docker = await (o.listDocker ?? listDockerPublished)();
  for (const d of docker ?? []) {
    if (exposureOf(d.hostIp) !== "network" || allowed.has(d.hostPort)) continue;
    const info = KNOWN_PORTS[d.containerPort] ?? KNOWN_PORTS[d.hostPort];
    findings.push({
      id: findingId("docker-published", `${d.container}:${d.hostPort}`),
      rule: "docker-published",
      severity: info ? info.exposedSeverity : "medium",
      title: tr("Container {container} publishes port {port} on every interface{service}", { container: d.container, port: d.hostPort, service: info ? ` (${tr(info.name)})` : "" }),
      detail: tr("Docker opens published ports in the firewall itself, so ufw or firewalld rules may not protect them."),
      target: `${d.container}:${d.hostPort}`,
      fix: tr("Publish it as {binding} instead.", { binding: `127.0.0.1:${d.hostPort}:${d.containerPort}` }),
    });
  }

  for (const dir of o.projects ?? []) findings.push(...(await checkProject(dir)));

  const unique = new Map(findings.map((f) => [f.id, f]));
  return { at: new Date().toISOString(), ports, docker, findings: [...unique.values()] };
}
