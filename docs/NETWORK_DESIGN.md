# Network Extension Design

## 1. Why a separate network component?

Endpoint Security covers process execution and filesystem activity, but it does not provide complete network flow visibility or connection blocking. AgentLensMacOS therefore reserves a separate macOS Network Extension integration point for network metadata and, optionally, future policy enforcement.

The v0.1 repository includes a **Swift source scaffold**, not a signed installable extension:

```text
platform/macos/network_extension/
├── FilterProvider.swift                  # NEFilterDataProvider subclass (observe-only)
├── NetworkMonitor.swift                  # flow metadata extraction
├── Info.plist                            # NEFilterDataProvider extension template
└── AgentLensNetworkExtension.entitlements
```

## 2. Current scaffold behavior

`AgentLensFilterProvider` subclasses `NEFilterDataProvider` and overrides `handleNewFlow(_:)`:

- records bounded metadata about each new flow;
- returns `NEFilterNewFlowVerdict.allow()`;
- never inspects or exports payload bytes.

`NetworkMonitor` extracts:

- `flow.identifier` (UUID string);
- `flow.sourceAppAuditToken` (hex) — available on macOS 10.15+;
- `flow.sourceProcessAuditToken` (hex) — available on macOS 13+;
- `flow.url?.host`, `.port`, `.scheme` when present;
- `flow.direction` (`inbound`, `outbound`, `any`, or unknown);
- observation timestamp in Unix nanoseconds.

The `sourceAppIdentifier` property is intentionally not used because it is not available on macOS for `NEFilterFlow`; process correlation relies on audit tokens and the host-side lineage table.

The scaffold is type-checked by `macos-build.yml` with `swiftc -typecheck -swift-version 5` targeting macOS 15.0.

## 3. Privacy and content-filter sandbox constraints

Apple's content-filter provider runs in a restricted sandbox intended to prevent network content from being extracted. Therefore:

- full payload bytes, TLS plaintext, or arbitrary HTTP bodies are **not** available by design;
- `url.host`/port/scheme availability depends on flow type and protocol;
- TLS inspection requires an enterprise trust chain and explicit proxy deployment, and is affected by certificate pinning and QUIC;
- v0.1 does not enable TLS interception and does not claim full URL or payload visibility.

The network component should be treated as a source of flow attribution, DNS metadata, and allow/block decisions — not as a packet capture engine.

## 4. Correlation with Endpoint Security

The intended correlation key is the source process audit token:

1. Network Extension emits a metadata record containing `sourceAppAuditToken` / `sourceProcessAuditToken`.
2. A future host bridge maps the audit token to a process instance in `ProcessLineage`.
3. The flow record is merged into/reported alongside ESF process and file events.
4. Rules can correlate agent tool calls → spawned processes → network connections.

Until an XPC/App Group bridge exists, `NetworkMonitor`'s sink is an in-process closure. A packaged extension should forward records to the host service through a narrowly scoped XPC interface or a protected App Group container, with bounded message sizes and no payload data.

## 5. Deployment requirements

Deploying a real system content filter requires:

- a separate Network Extension / System Extension target;
- the Network Extension entitlement
  (`com.apple.developer.networking.networkextension` with `content-filter-provider-systemextension`);
- a provisioning profile and Developer ID signature;
- host app activation via `OSSystemExtensionManager` / `NEVPNManager` flows appropriate to the extension type;
- user or MDM approval as required by Apple's Network Extension deployment rules (TN3134);
- notarization and update handling.

`Info.plist` and entitlements in this repository are templates only. Bundle identifiers and provisioning must be adapted to the signing team and deployment model.

## 6. Future roadmap

### v0.2/v0.3 — metadata bridge

- Add a host app + System Extension Xcode target.
- Forward `NetworkFlowRecord` over XPC into the host pipeline.
- Add a `network_extension` collector adapter in Core (`NEFilterFlow`-derived metadata → `EventType::NetworkConnect` / `NetworkFlowState`).
- Correlate flows with process lineage by audit token.
- Define retention limits and redaction for hostnames/URLs.

### DNS metadata

A `NEDNSProxyProvider` or DNS flow metadata path can supply query names and resolutions. Because DNS is privacy-sensitive, enrich locally and make cloud export of query names an explicit policy decision.

### Controlled blocking

Before enabling `NEFilterNewFlowVerdict.drop()` or data-flow verdicts:

- define a small, in-memory rule set (domain/IP/user/process/agent context);
- decide default allow vs block and fail-open behavior;
- ensure rule updates do not stall the provider;
- add an emergency bypass and health telemetry;
- pilot with a small allowlist/blocklist and MDM-managed configuration.

A packet tunnel provider is a heavier alternative if full traffic control is later required; it is not part of the initial architecture.

## 7. Why content filtering comes after ESF

The project's first priority is a reliable host event model and process lineage. Network events without a trustworthy process identity are hard to act on; adding a second privileged extension before the ESF pipeline is stable would multiply signing, activation, and debugging complexity. The scaffold keeps the contract visible without pretending the extension is production-ready.
