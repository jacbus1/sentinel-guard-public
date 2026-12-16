# Security and privacy

[繁體中文](SECURITY.zh-Hant.md)

## Private reports

Use Security → Report a vulnerability on the project repository. If unavailable, ask the maintainer for a private channel without disclosing details. Keep credentials, personal information and full logs out of public issues. Include the version, operating system, expected behaviour and minimal sanitised reproduction steps.

## Deployment boundary

- Use a trusted single-user environment without elevated privileges. Restrict access to configuration, logs, adapter tokens and backups. Rotate credentials regularly. Never load .env files, policies, hooks or executables from an untrusted folder.
- Event producers must be trusted and enforce the returned decision. Decision logs retain identifiers and rule metadata that may still be sensitive. Limit retention and keep an independent protected copy of the audit head. A hash chain alone cannot stop a writer from replacing the entire log.
- OSV receives package names and versions when enabled. Classifiers may receive raw content, notification services receive alerts, and telemetry may include hosts and identifiers. Review recipients first. Remote web endpoints require HTTPS and remote mail requires SMTPS. External tools have their own configuration and terms.
- If a credential leaks, stop the gateway and integrations, revoke or rotate affected credentials and review relevant events and notifications.
