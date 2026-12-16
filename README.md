# Sentinel Guard

[繁體中文](README.zh-Hant.md)

Sentinel Guard is a local policy gateway for AI tools. It combines approval decisions, an audit trail, optional host monitoring and offline source checks. Start with a single trusted user and synthetic inputs.

## Start with Agent Guard

Use an up-to-date Node.js 22 or 24 installation and npm. Extract the complete archive into a trusted directory. Run the following commands from its root.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm run sentinel -- init --agent-guard --dir sentinel --lang en
npm start
```

In a second terminal in the same folder, run `npm run sentinel -- status`. Review `sentinel/sentinel.yaml` and `sentinel/policies/default.yaml` before connecting any tool. Keep the generated `sentinel/.env` private. Use the adapter token only for integrations. The admin token controls approvals and the kill switch.

## Try a local workflow

| Task | Command |
|---|---|
| Inspect available commands | `npm run sentinel -- help --lang en` |
| Review pending actions | `npm run sentinel -- approvals list` |
| Verify the audit chain | `npm run sentinel -- audit verify` |
| Check a trusted local folder offline | `npm run sentinel -- code scan examples --offline --no-tools` |
| Stop agent actions | `npm run sentinel -- kill on` |
| Resume after review | `npm run sentinel -- kill off` |

Stop the server with Ctrl+C. To add modules, edit the matching booleans under `modules` and restart. Initialising with no module flags enables all three. Use a new directory for a new configuration. Preserve existing secrets and review config changes before any upgrade.

- **Agent Guard** checks events supplied by integrations. The client defaults to enforcement. Observe and advise modes can allow work when the gateway is unavailable. Windows MCP launchers must be native executables. Pass scripts as arguments to their runtime.
- **Code Scan** uses built-in local checks. Dependency lookups and external tools require explicit settings. Use the lockfile to reproduce the build.
- **Host Guard** reads local machine state. Service probes are opt-in. Blocking starts in dry-run mode. Limit monitoring to machines and services you administer.

For development, run `npm run typecheck` and `npm test`. The optional Compose configuration publishes port 8787 on loopback. Container checks see the container environment. Keep the container network private and never mount the Docker socket. The local CLI is the tested path.

[Security and privacy](SECURITY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [SBOM](sbom.cdx.json)
