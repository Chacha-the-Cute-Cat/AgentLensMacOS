# Security Policy

AgentLensMacOS is currently a **security research prototype** and is not
production-ready EDR software.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Report it
privately to the repository maintainer through GitHub Security Advisories
("Report a vulnerability" in the repository Security tab). Include:

- affected commit or version;
- macOS version, architecture, and SDK;
- reproduction steps or a minimal proof of concept;
- impact and any known mitigations.

## Prototype limitations

- Endpoint Security and Network Extension entitlements are not included. The
  repository cannot grant them, and GitHub-hosted runners do not provide a
  usable production signing identity.
- A successful GitHub Actions build only proves source compatibility with the
  selected SDK. It does not prove entitlement approval, System Extension
  activation, TCC/Full Disk Access behavior, or runtime safety.
- AUTH enforcement is disabled by default in the default rule set. The
  `--esf-enforce` path is intended for isolated test machines only.
- AUTH callbacks evaluate compiled in-memory rules synchronously. Do not add
  network, database, UI, full-file hashing, or code-signing verification work to
  that path.
- Network Extension sources are metadata-only scaffolding. Do not export network
  payloads or bypass the content-filter sandbox.
- Self-protection is not guaranteed against a local administrator. Use MDM,
  extension pre-approval, Full Disk Access/PPPC profiles, and remote health
  monitoring when moving beyond the prototype stage.
