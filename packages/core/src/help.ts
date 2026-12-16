// Modified for the public source edition, 2026-12-16. See NOTICE.
/** English help text. Translations live in i18n/zh-Hant.ts, keyed by these strings. */

export const HELP = `Sentinel {version}: defensive security for localhost, websites, code and AI agents.

Usage: sentinel <command> [options]

Setup
  init [--all | --host-guard --code-scan --agent-guard] [--dir <path>] [--force]
      Write sentinel.yaml, policies/default.yaml and a .env with fresh tokens.
      With no module flags, every module is turned on.

Run
  start [--config sentinel.yaml] [--env-file .env] [--host 127.0.0.1] [--port 8787]
      Start the gateway and every enabled module.
  status                      Show gateway status (needs the admin token)
  kill on|off [--reason txt]  Engage or release the kill switch
  approvals [list | approve <id> | deny <id>]

Checks
  audit verify [--file <audit.jsonl>]   Check the audit log's hash chain
  notify test [--severity high]         Send a test alert to every configured channel
  policy check <event.json>             Evaluate one event offline against the policy

  version | help

Language: add --lang zh-Hant (or set SENTINEL_LANG, or language: in sentinel.yaml) for Traditional Chinese.

Common options:
  --config <file>    default: $SENTINEL_CONFIG, ./sentinel.yaml, or ./sentinel/sentinel.yaml
  --env-file <file>  default: .env next to the config
`;

export const NEXT_STEPS = `Next steps:
  1. Optional: configure alerts in .env. Gateway tokens have been generated.
  2. Start it:    sentinel start
  3. Test alerts:  sentinel notify test
  (From a clone of the repo: npm start, and npm run sentinel -- notify test)
  Keep .env private; it holds your tokens.`;
