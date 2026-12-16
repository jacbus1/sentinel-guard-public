/** Finds Docker containers that publish ports on every network interface. */
import { run } from "./exec.js";

export interface PublishedPort {
  container: string;
  image: string;
  hostIp: string;
  hostPort: number;
  containerPort: number;
}

/** Parses the Ports column of `docker ps`, e.g. "0.0.0.0:5432->5432/tcp, :::5432->5432/tcp". */
export function parseDockerPorts(container: string, image: string, ports: string): PublishedPort[] {
  const out: PublishedPort[] = [];
  for (const part of ports.split(",")) {
    const m = part.trim().match(/^(.*):(\d+)(?:-\d+)?->(\d+)(?:-\d+)?\/tcp$/);
    if (!m) continue;
    out.push({ container, image, hostIp: m[1]! || "0.0.0.0", hostPort: Number(m[2]), containerPort: Number(m[3]) });
  }
  return out;
}

export function parseDockerPs(text: string): PublishedPort[] {
  const out: PublishedPort[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const j = JSON.parse(line) as { Names?: string; Image?: string; Ports?: string };
      out.push(...parseDockerPorts(j.Names ?? "?", j.Image ?? "?", j.Ports ?? ""));
    } catch {
      /* skip */
    }
  }
  return out;
}

export async function listDockerPublished(): Promise<PublishedPort[] | undefined> {
  const out = await run("docker", ["ps", "--format", "{{json .}}"], 8000);
  return out === undefined ? undefined : parseDockerPs(out);
}
