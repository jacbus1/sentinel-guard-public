import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AgentEvent } from "../src/types.js";

export function tmp(): string {
  return mkdtempSync(join(tmpdir(), "sentinel-test-"));
}

// Fake credentials are built from pieces so secret scanners do not flag this file.
export const FAKE = {
  aws: "AKIA" + "Z7XQ4ABCDEFGHIJK",
  github: "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
  telegram: "123456789" + ":" + "AAH" + "x".repeat(32),
};

let n = 0;
export function ev(partial: Partial<AgentEvent>): AgentEvent {
  return { id: `e${++n}`, sessionId: "s1", agentId: "agent", harness: "test", kind: "tool_call", ...partial };
}
