# Network Extension scaffold

These Swift sources provide the metadata-only foundation for an optional
`NEFilterDataProvider` System Extension:

- `FilterProvider.swift` subclasses `NEFilterDataProvider` and currently allows flows.
- `NetworkMonitor.swift` extracts bounded flow metadata, including
  `sourceAppAuditToken` / `sourceProcessAuditToken` and URL host/port/scheme.

The files are syntax/type-checked by the macOS CI workflow. They are **not** a
complete installable extension bundle: a signed Xcode System Extension target,
Network Extension entitlement, provisioning profile, host app activation flow,
and MDM pre-approval are still required. The content-filter sandbox does not
allow exporting arbitrary payload bytes; AgentLensMacOS intentionally records
metadata only.
