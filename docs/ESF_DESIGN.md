# Endpoint Security Design

## 1. Role of Endpoint Security

AgentLensMacOS uses Apple's Endpoint Security framework for host-level process and file visibility and for narrow pre-execution authorization. It deliberately avoids kernel extensions, process injection, private hooks, and direct parsing of protected system databases.

The platform source lives in `platform/macos/endpoint_security/`:

| File | Responsibility |
| --- | --- |
| `ESClient.hpp/.mm` | Opaque client lifecycle, subscription, error mapping, self-event helpers, macOS 27 guards |
| `ESMessageConverter.hpp/.mm` | Converts `es_message_t` / `es_process_t` / `es_file_t` into portable events |
| `ProcessMonitor.hpp/.mm` | NOTIFY client for process lifecycle events |
| `FileMonitor.hpp/.mm` | NOTIFY client for file and mount events |
| `Authorization.hpp/.mm` | Dedicated AUTH client for synchronous allow/deny decisions |

## 2. Separate AUTH and NOTIFY clients

Apple delivers callbacks for an Endpoint Security client sequentially. A slow callback blocks subsequent messages for that client. AgentLensMacOS therefore uses three clients:

1. **Process NOTIFY** — `EXEC`, `FORK`, `EXIT`, optional `SIGNAL`.
2. **File NOTIFY** — optional `OPEN`, plus `WRITE`, `CREATE`, `RENAME`, `UNLINK`, `TRUNCATE`, `MOUNT`.
3. **AUTH** — `AUTH_EXEC` by default; `AUTH_OPEN`, `AUTH_RENAME`, and `AUTH_UNLINK` are opt-in.

NOTIFY clients only normalize the message and enqueue it into the bounded, non-blocking pipeline. The pipeline consumer performs policy evaluation, lineage resolution, JSON serialization, and disk I/O.

The AUTH client never waits for the pipeline, disk, network, UI, or a database. It evaluates compiled in-memory rules via `PolicyEngine::evaluate_authorization()` and responds immediately with `cache = false`.

If an operator chooses to log a denied AUTH attempt, the CLI enqueues a non-blocking copy of the AUTH event. The pipeline records it as an authorization audit event but does **not** treat it as an execution: it skips lineage mutation, detection rules, and sequence-gap tracking for AUTH-phase records.

## 3. Subscribed events

### Process monitor

| Native event | Normalized event | Notes |
| --- | --- | --- |
| `ES_EVENT_TYPE_NOTIFY_EXEC` | `process.exec` | Uses `event.exec.target`, captures bounded argv |
| `ES_EVENT_TYPE_NOTIFY_FORK` | `process.fork` | Uses `event.fork.child` |
| `ES_EVENT_TYPE_NOTIFY_EXIT` | `process.exit` | Records `event.exit.stat` as `result.exit_code` |
| `ES_EVENT_TYPE_NOTIFY_SIGNAL` | `process.signal` | Records signal number and target PID in `attributes` |

### File monitor

| Native event | Normalized event | Default |
| --- | --- | --- |
| `ES_EVENT_TYPE_NOTIFY_OPEN` | `file.open` | **Off** (high volume) |
| `ES_EVENT_TYPE_NOTIFY_WRITE` | `file.write` | On |
| `ES_EVENT_TYPE_NOTIFY_CREATE` | `file.create` | On |
| `ES_EVENT_TYPE_NOTIFY_RENAME` | `file.rename` | On |
| `ES_EVENT_TYPE_NOTIFY_UNLINK` | `file.delete` | On |
| `ES_EVENT_TYPE_NOTIFY_TRUNCATE` | `file.truncate` | On |
| `ES_EVENT_TYPE_NOTIFY_MOUNT` | `file.mount` | On |

All file notifications are selectable through `ESFileMonitorOptions`. Production pilots should measure event volume before enabling `OPEN` globally.

### Authorization monitor

| Native event | Default | Response API |
| --- | --- | --- |
| `ES_EVENT_TYPE_AUTH_EXEC` | On | `es_respond_auth_result` with `ALLOW`/`DENY` |
| `ES_EVENT_TYPE_AUTH_OPEN` | Off | `es_respond_flags_result` with requested `FFLAG` bits or 0 |
| `ES_EVENT_TYPE_AUTH_RENAME` | Off | `es_respond_auth_result` |
| `ES_EVENT_TYPE_AUTH_UNLINK` | Off | `es_respond_auth_result` |

## 4. AUTH callback safety contract

The AUTH handler is a security-critical execution boundary. The implementation follows these rules:

- **Always respond.** Every subscribed AUTH message receives exactly one response, including on internal errors.
- **Self-events are immediately allowed.** If the sending process is the daemon's own PID, the handler responds allow without invoking policy. This prevents a stalled callback queue from deadlocking the daemon's own log writes.
- **No blocking work.** Rule lookup is in-memory; no file hashing, code-signing verification, process inspection, or cloud lookup occurs in the callback.
- **Precomputed rules only.** Rules are parsed and validated before the ES client starts.
- **No stale ES decision cache.** Responses pass `cache = false`, so changing policy or re-enabling a rule takes effect on the next event.
- **Explicit failure mode.** If the evaluator throws, the default is fail-open. `ESAuthorizationMonitorOptions::fail_closed_on_error` can switch to fail-closed only after an explicit availability review.
- **Defense in depth.** Even with `--esf-enforce`, the default rules file contains no enabled deny rules. Deny rules must be enabled intentionally.

### Why `AUTH_OPEN` is special

`AUTH_OPEN` is not a simple boolean result. It returns an FFLAG mask (`FREAD`, `FWRITE`, etc.). The adapter responds with `message->event.open.fflag` when allowed and `0` when denied. Because open events are high-volume, `authorize_open` defaults to `false`.

## 5. Process and file identity conversion

### Process identity

The converter maps `es_process_t` to `ProcessRecord`:

- PID: `audit_token_to_pid(process->audit_token)`;
- UID/GID: `audit_token_to_euid()` / `audit_token_to_egid()`;
- `ppid`: `process->ppid`;
- `start_time_ns`: `process->start_time` (`timeval`) converted to Unix epoch nanoseconds;
- `audit_token`: all 8 `val[]` words retained and formatted as `xxxxxxxx:...`;
- `exe`/`comm`: executable path token and basename;
- signature: `team_id`, `signing_id`, 20-byte `cdhash` (empty when all zero), `codesigning_flags`, `is_platform_binary`.

PID + `start_time_ns` is the in-memory lineage key; `boot_id` is attached to every event for cross-boot uniqueness. Paths are never used as process identity.

### File identity

`es_file_t` maps to path, truncation flag, and `stat` fields (`st_ino`, `st_dev`, `st_mode`, `st_uid`, `st_gid`). For create/rename events, destination paths are reconstructed from `destination_type`:

- `ES_DESTINATION_TYPE_EXISTING_FILE`: use `destination.existing_file`;
- `ES_DESTINATION_TYPE_NEW_PATH`: join `new_path.dir` and `new_path.filename`.

All ES string tokens are length-delimited and not assumed NUL-terminated. Path and argv copies are bounded (4096 bytes per token, 64 argv entries).

## 6. macOS 27 capabilities

macOS 27 adds capabilities that matter to enforcement and scoped monitoring. All code is guarded at both compile time and runtime.

### Deadline miss mode

`ESClient` can call `es_set_deadline_miss_mode()` when compiled with a macOS 27 SDK and running on macOS 27+:

- `DeadlineMissMode::Kill` → `ES_DEADLINE_MISS_MODE_KILL` (Apple default behavior when the client misses a deadline);
- `DeadlineMissMode::FailClosed` → `ES_DEADLINE_MISS_MODE_FAIL_CLOSED` (deny the original operation);
- `DeadlineMissMode::FailOpen` → `ES_DEADLINE_MISS_MODE_FAIL_OPEN` (allow the original operation).

`DeadlineMissMode::Unset` leaves the platform default unchanged. `FAIL_CLOSED` turns a security-component outage into a business outage; it must be piloted with an emergency bypass and explicit rollback plan. Per-event min/max deadline tuning can be added later without changing the Core model.

### Descendants-only client

`ESClient::start(..., descendants_only = true, ...)` calls `es_new_descendants_client()` on macOS 27+. This is intended for scoped, high-risk task/job monitors and sandboxed code execution services. The default host monitors use `es_new_client()`; a descendants client is not a replacement for host-wide coverage of launchd and system services.

### Future event coverage

New TCC modification and XPC/bootstrap notifications in macOS 27 are valuable for permission-tampering and IPC detection. They should be added behind the same SDK/runtime guards with explicit event-volume thresholds and tests on macOS 27 hardware before becoming defaults.

## 7. Self-event suppression and feedback prevention

Writing `events.jsonl` and `alerts.jsonl` generates file activity. Without suppression, the daemon could observe its own writes and repeatedly generate more events.

- Process and file NOTIFY handlers drop messages whose sending process PID equals `getpid()`.
- AUTH handlers respond allow immediately for the daemon's own PID.
- A future version should additionally mute the host service's audit token with `es_mute_process()` and cover spawned helper processes or use a dedicated isolated writer.

## 8. Deployment and entitlement requirements

The repository does not grant or include:

- `com.apple.developer.endpoint-security.client`;
- an Apple Developer Team provisioning profile;
- a Developer ID signing identity;
- notarization credentials;
- a System Extension bundle;
- MDM configuration profiles.

A deployable ESF product normally requires:

1. Apple approval for the Endpoint Security entitlement.
2. A signed host app and System Extension (or approved privileged deployment model).
3. Developer ID signing and notarization.
4. Full Disk Access / PPPC approval where protected data is accessed.
5. MDM pre-approval for extension activation, where applicable.
6. An update and rollback mechanism for the privileged component.

The raw `agentlensd --esf` target is a development/research entry point. On a machine without entitlement, Apple's framework rejects `es_new_client()` with `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`; the adapter reports that error verbatim.

## 9. Scaling and sampling guidance

- Keep `AUTH_EXEC` in-memory and narrow. Avoid `AUTH_OPEN` unless a concrete high-value use case justifies it.
- Use NOTIFY for file telemetry first.
- Do not enable `NOTIFY_OPEN` globally without benchmarking.
- Aggregate high-frequency events or filter by path at the collection edge before the queue.
- Monitor `queue_dropped`, `write_errors`, and `telemetry.gap`. An EDR that silently loses telemetry is worse than an EDR that reports its blind spots.
- Avoid placing document parsers, script interpreters, or binary analyzers inside the privileged extension; move parsing to a lower-privilege worker.

## 10. Known limitations of v0.1

- No System Extension target or activation flow is included.
- No Full Disk Access/PPPC installer or MDM profile is included.
- No event-rate benchmark on real hardware is included yet.
- File events are not sampled or aggregated beyond `OPEN` being opt-in.
- The daemon suppresses only its own PID, not yet a separate uploader/helper process tree.
- macOS 27 APIs are compile-guarded here; validate their runtime behavior in a real macOS 27 environment.
- Authorization only evaluates single-event rules; multi-step correlation is detection-only.
