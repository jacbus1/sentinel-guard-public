// Modified for the public source edition, 2026-12-16. See NOTICE.
/**
 * Agent Guard as a Sentinel module. With `sentinel start` it adds its checks to the gateway:
 * prompt-injection and personal-data checks on every event, the outside classifiers and policy
 * services you configure, and trace export. Harness adapters (hooks, MCP proxy, SDK) send their
 * events to the same gateway, so every agent gets the same protection.
 */
import { VERSION, type Gateway, type SentinelConfig } from "@sentinel-guard/core";
import { buildClassifier, type Fetch } from "./classifiers.js";
import { parseAgentGuardConfig, type AgentGuardConfig } from "./config.js";
import { defaultIsOutbound, injectionInspector, piiInspector } from "./inspectors.js";
import { TraceExporter } from "./otel.js";

export interface ModuleContext {
  config: SentinelConfig;
  gateway: Pick<Gateway, "audit"> &
    Partial<Pick<Gateway, "addInspector" | "addAsyncInspector" | "onDecision" | "alert">> & { engine?: { isOutbound(e: unknown): boolean } };
  fetch?: Fetch;
}

export interface AgentGuardHandle {
  config: AgentGuardConfig;
  exporter?: TraceExporter;
  stop(): Promise<void>;
}

const LOCAL = /^https?:\/\/(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;

export async function start(ctx: ModuleContext): Promise<AgentGuardHandle> {
  const cfg = parseAgentGuardConfig(ctx.config.sections.agent_guard);
  const g = ctx.gateway;
  const removers: (() => void)[] = [];
  const isOutbound = g.engine ? (e: Parameters<typeof defaultIsOutbound>[0]) => g.engine!.isOutbound(e) : defaultIsOutbound;

  if (g.addInspector) {
    removers.push(g.addInspector("agent-guard.injection", injectionInspector(cfg.injection)));
    removers.push(g.addInspector("agent-guard.pii", piiInspector(cfg.pii, isOutbound)));
  }
  for (const c of cfg.classifiers) {
    if (!g.addAsyncInspector) break;
    if (!LOCAL.test(c.url) && !c.url.startsWith("https://")) {
      console.warn(`  agent_guard: ${c.name} uses plain http to another machine; event data travels unencrypted`);
    }
    removers.push(
      g.addAsyncInspector(`agent-guard.${c.name}`, buildClassifier(c, () => cfg.pii.outbound, ctx.fetch), { timeoutMs: c.timeout_ms, onError: c.on_error }),
    );
  }

  let exporter: TraceExporter | undefined;
  if (cfg.telemetry.enabled && g.onDecision) {
    exporter = new TraceExporter(cfg.telemetry, VERSION, ctx.fetch);
    exporter.start();
    removers.push(g.onDecision((e, d) => exporter!.add(e, d)));
  }

  g.audit.append("agent_guard_start", {
    injection: cfg.injection.enabled,
    pii: cfg.pii.enabled ? cfg.pii.kinds : false,
    classifiers: cfg.classifiers.map((c) => ({ name: c.name, type: c.type, on_error: c.on_error })),
    telemetry: exporter ? new URL(cfg.telemetry.endpoint).origin : false,
  });

  return {
    config: cfg,
    exporter,
    async stop() {
      for (const r of removers) r();
      await exporter?.stop();
    },
  };
}
