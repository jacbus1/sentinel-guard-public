// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Files written by `sentinel init`. Secrets go to .env, never into sentinel.yaml. */

export interface InitModules {
  host_guard: boolean;
  code_scan: boolean;
  agent_guard: boolean;
}

export function configTemplate(m: InitModules, language = "en"): string {
  return `# Sentinel configuration. Values written as env:NAME are read from .env or the environment.
version: 1
language: ${language}   # en (English) or zh-Hant (Traditional Chinese) for commands and alerts

# Turn modules on or off. Combine them freely; the core always runs.
modules:
  host_guard: ${m.host_guard}    # localhost-first protection for hosts and websites
  code_scan: ${m.code_scan}     # scan every piece of new code
  agent_guard: ${m.agent_guard}   # gateway for AI agents and harnesses

server:
  host: 127.0.0.1   # keep the API on this machine; public edition uses loopback by default
  port: 8787
  admin_token: env:SENTINEL_ADMIN_TOKEN
  adapters:
    - id: default
      token: env:SENTINEL_ADAPTER_TOKEN

data_dir: ./sentinel-data
policy_file: ./policies/default.yaml

notify:
  dedupe_minutes: 10
  telegram:
    bot_token: env:TELEGRAM_BOT_TOKEN
    chat_id: env:TELEGRAM_CHAT_ID
  email:
    smtp_url: env:SMTP_URL          # e.g. smtps://user:app-password@smtp.example.org:465
    from: env:ALERT_FROM
    to: env:ALERT_EMAIL
  webhook:
    url: env:ALERT_WEBHOOK_URL
    secret: env:ALERT_WEBHOOK_SECRET
  whatsapp:                         # Meta WhatsApp Cloud API
    phone_number_id: env:WHATSAPP_PHONE_NUMBER_ID
    access_token: env:WHATSAPP_ACCESS_TOKEN
    to: env:WHATSAPP_TO
  routes:
    critical: ["*"]                 # every configured channel, right away
    high: [telegram, email]         # right away
    medium: hourly                  # one grouped message per hour
    low: daily                      # one daily digest

# Host Guard (used when modules.host_guard is true)
host_guard:
  scan_interval_minutes: 60         # localhost scan: open ports, services without a password, Docker, projects
  allowed_exposed_ports: []         # ports meant to be reachable from the network, e.g. [22, 443]
  probe_local_services: false        # ask local Redis, Elasticsearch, Docker API... whether they need a password
  projects: []                      # folders to check for exposed .env files, debug mode, CORS, keys
  websites_interval_minutes: 15     # websites added with: sentinel assets add https://your-site.com
  logs: []                          # e.g. [/var/log/nginx/access.log, /var/log/auth.log]
  detection:
    bruteforce_threshold: 10        # failed logins from one IP in 5 minutes
  blocking:
    mode: dry_run                   # off | dry_run | enforce (enforce needs admin rights)
    backend: auto                   # auto | ufw | iptables | pf | windows | command
    duration_minutes: 60
    allowlist: []                   # IPs or CIDRs never to block, e.g. your office
  integrity:
    interval_minutes: 15
    paths: []                       # files or folders to watch, e.g. [/etc/ssh/sshd_config, ./public]

# Code Scan (used when modules.code_scan is true)
code_scan:
  projects: []                      # folders scanned on a schedule, e.g. [~/code/my-app]
  interval_hours: 24
  dependencies: false                # check lock files against osv.dev (sends package names and versions only)
  models: true                      # look inside pickle / PyTorch / Keras / NumPy model files
  external_tools: "off"              # also use Gitleaks, TruffleHog, Semgrep, OSV-Scanner, Trivy, ModelScan, ModelAudit if installed
  semgrep_config: p/default
  ignore: []                        # extra globs to skip (each project can also have a .sentinelignore)
  fail_on: high                     # lowest severity that fails "sentinel code scan" and the git hook
  agent_writes:                     # what to do when an agent is about to write code with...
    enabled: true
    secrets: deny
    critical: deny
    high: require_approval
    medium: allow                   # allowed, but noted in the decision and audit log
    low: allow

# Agent Guard (used when modules.agent_guard is true). Connect agents with:
#   sentinel agent install claude-code | cursor     sentinel agent wrap-mcp <mcp.json>
agent_guard:
  injection:                        # prompt-injection check on tool output, file reads, untrusted prompts
    enabled: true
    medium: allow                   # noted in the audit log and marks the session as tainted
    high: require_approval
    critical: deny
  pii:                              # personal data: email, phone, card, IBAN, SSN, SIN, HKID
    enabled: true
    outbound: redact                # data an agent sends out is masked (tool arguments need approval)
    model_output: allow
  approval_wait_seconds: 120        # MCP proxy and SDK wait this long for your approval
  classifiers: []                   # optional second opinions, best kept on this machine:
  #  - type: prompt_guard            # Prompt Guard 2 / PIGuard behind HTTP
  #    url: http://127.0.0.1:8001/classify
  #  - type: presidio                # Microsoft Presidio Analyzer
  #    url: http://127.0.0.1:5002
  #  - type: webhook                 # LlamaFirewall, NeMo Guardrails or your own service
  #    url: http://127.0.0.1:8002/check
  #  - type: opa                     # Open Policy Agent
  #    url: http://127.0.0.1:8181
  #    path: sentinel/decision
  #  - type: cedar                   # Cedar via cedar-agent
  #    url: http://127.0.0.1:8180/v1/is_authorized
  telemetry: {}                     # OpenTelemetry traces, e.g. { preset: langfuse } or { preset: phoenix }

`;
}

export const POLICY_TEMPLATE = `# Sentinel policy. The most restrictive matching outcome wins:
# allow < redact < require_approval < deny < quarantine
version: 1

defaults:
  unknown_tools: require_approval   # tools not covered by a role or the high-risk list

# Denied unless an agent role lists them in allow_tools or require_approval.
high_risk_tools: [shell.exec, Bash, files.delete, db.write, "payments.*", email.send]

# Taint rule: a session that read untrusted content AND private data needs approval to send data out.
taint:
  enabled: true
  action: require_approval

secrets:
  block_egress: true     # deny outbound requests that carry secrets
  redact_output: true    # redact secrets in model output

# Roles by agentId. "*" applies to agents without their own entry.
agents:
  "*":
    require_approval: [Bash, shell.exec]
  researcher:
    allow_tools: [web.fetch, WebFetch, WebSearch, files.read, Read]
    deny_tools: [shell.exec, Bash]
    network:
      allow_domains: [docs.example.com]
  builder:
    allow_tools: [files.read, files.write, Read, Write, Edit, shell.exec, Bash]
    files:
      write_paths: ["./workspace/**"]
    require_approval: [shell.exec, Bash]

# Custom rules. Conditions: event.kind, event.tool, event.harness, event.path, event.host,
# event.outbound, agent.id, session.tainted, session.private_access, content.has_secret, content.matches
rules:
  - id: no-curl-pipe-shell
    description: Downloading and running a script in one step
    when:
      event.tool: [Bash, shell.exec]
      content.matches: "(curl|wget)[^|]*\\\\|\\\\s*(sudo\\\\s+)?(ba|z)?sh"
    action: deny
`;

export function envTemplate(adminToken: string, adapterToken: string): string {
  return `# Sentinel secrets. Keep this file out of git.
SENTINEL_ADMIN_TOKEN=${adminToken}
SENTINEL_ADAPTER_TOKEN=${adapterToken}

# Telegram: create a bot with @BotFather, then send it a message and read your chat id.
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=

# Email over SMTP
SMTP_URL=
ALERT_FROM=
ALERT_EMAIL=

# Optional webhook (Slack, Discord, n8n, your SIEM...)
ALERT_WEBHOOK_URL=
ALERT_WEBHOOK_SECRET=

# Optional WhatsApp Cloud API
WHATSAPP_PHONE_NUMBER_ID=
WHATSAPP_ACCESS_TOKEN=
WHATSAPP_TO=
`;
}

export const ENV_EXAMPLE = envTemplate("<generated by sentinel init>", "<generated by sentinel init>");
