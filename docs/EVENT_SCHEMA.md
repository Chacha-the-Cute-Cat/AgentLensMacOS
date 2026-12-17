# Event and Alert Schema

AgentLensMacOS emits newline-delimited UTF-8 JSON. Each line is a complete object.

- Event schema: `agentlens.event.v1`
- Alert schema: `agentlens.alert.v1`
- JSON object keys are serialized in deterministic lexicographic order.
- Consumers should ignore unknown fields for forward compatibility.

## 1. Event envelope (`agentlens.event.v1`)

Example (macOS Endpoint Security process execution with inherited agent context):

```json
{
  "agent": {
    "conversation_id": 3001,
    "correlation_id": 2001,
    "framework": "agentlens-demo",
    "session_id": 1001,
    "tool_call_id": 1,
    "tool_name": "shell"
  },
  "event_id": "01MA1VJKKJ70VKRT2WKKSHAC77",
  "event_type": "process.exec",
  "flags": 0,
  "host": {
    "architecture": "arm64",
    "boot_id": "8E9C5D39-9B4B-4B74-A94D-43C2B8F3B2E1",
    "hostname": "mac-lab-01",
    "kernel": "Darwin 24.6.0",
    "os_build": "24G231",
    "os_name": "macOS",
    "os_version": "15.6"
  },
  "process": {
    "argv": [
      "/private/tmp/agentlens-demo/payload",
      "--beacon"
    ],
    "audit_token": "00001006:00001005:00000000:000001f5:00000014:00000000:00000001:00000000",
    "comm": "payload",
    "exe": "/private/tmp/agentlens-demo/payload",
    "gid": 20,
    "lineage": [
      {
        "audit_token": "00001005:00000fa0:00000000:000001f5:00000014:00000000:00000001:00000000",
        "comm": "zsh",
        "exe": "/bin/zsh",
        "gid": 20,
        "pid": 4101,
        "ppid": 4000,
        "signature": {
          "cdhash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "flags": 0,
          "platform_binary": true,
          "signing_id": "com.apple.zsh",
          "team_id": ""
        },
        "start_time_ns": 2000000000000,
        "uid": 501
      },
      {
        "comm": "AgentRunner",
        "exe": "/Applications/AgentRunner.app/Contents/MacOS/AgentRunner",
        "gid": 20,
        "pid": 4000,
        "ppid": 1,
        "signature": {
          "cdhash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "flags": 0,
          "platform_binary": false,
          "signing_id": "com.example.AgentRunner",
          "team_id": "AGENTLENS01"
        },
        "start_time_ns": 1000000000000,
        "uid": 501
      }
    ],
    "pid": 4102,
    "ppid": 4101,
    "signature": {
      "cdhash": "",
      "flags": 0,
      "platform_binary": false,
      "signing_id": "",
      "team_id": ""
    },
    "start_time_ns": 3000000000000,
    "uid": 501
  },
  "result": {
    "errno": 0
  },
  "schema": "agentlens.event.v1",
  "sequence": 6,
  "source": {
    "client": "demo-notify",
    "collector": "demo",
    "native_event": "ES_EVENT_TYPE_NOTIFY_EXEC",
    "phase": "notification",
    "source_sequence": 6,
    "version": 1
  },
  "time": {
    "monotonic_ns": 1234567890123,
    "realtime_ns": 1766000000000000000,
    "utc": "2025-12-17T19:33:20.000000000Z"
  }
}
```

### Common fields

| Field | Type | Description |
| --- | --- | --- |
| `schema` | string | Always `agentlens.event.v1` |
| `event_id` | string | 26-character ULID assigned by the pipeline |
| `event_type` | string | Normalized event type |
| `sequence` | uint64 | Per-output-stream monotonic sequence assigned by the pipeline |
| `flags` | uint64 | Event flags (reserved; zero in v0.1) |
| `host` | object | Host and OS identity |
| `time` | object | Real-time ns, monotonic ns, RFC 3339 UTC string |
| `process` | object | Primary process associated with the event |
| `file` | object | Present for file events |
| `network` | object | Present for network events |
| `agent` | object | Present when an active AI agent tool-call context resolves |
| `result` | object | `errno`, optional `exit_code`, optional `outcome` |
| `source` | object | Collector, phase, client, native event, native sequence |
| `authorization` | object | Present on recorded authorization decisions (`decision`, optional `rule_id`) |
| `gap` | object | Present on `telemetry.gap` events |
| `attributes` | object | Extension fields; omitted when empty |

### Host object

| Field | Description |
| --- | --- |
| `hostname` | Host name |
| `boot_id` | Linux boot ID or macOS boot session UUID (`kern.bootsessionuuid`) |
| `os_name` | `macOS`, distribution pretty name on Linux, etc. |
| `os_version` | Product version (`kern.osproductversion` on macOS) |
| `os_build` | OS build (`kern.osversion` on macOS); may be empty on Linux |
| `kernel` | `Darwin <release>` on macOS, kernel release on Linux |
| `architecture` | `arm64`, `x86_64`, etc. |

### Process object

| Field | Type | Description |
| --- | --- | --- |
| `pid`, `ppid` | int | Process and parent process IDs |
| `uid`, `gid` | uint | Effective user/group ID |
| `start_time_ns` | uint64 | macOS ES `start_time` converted to Unix epoch nanoseconds; combined with `boot_id` for PID-reuse-safe identity |
| `audit_token` | string | macOS audit token as 8 colon-separated 32-bit hex words; omitted when unavailable |
| `comm` | string | Executable basename / command |
| `exe` | string | Executable path |
| `argv` | array | Captured argument strings (bounded; omitted when empty) |
| `signature` | object | Code-signing metadata |
| `lineage` | array | Immediate parent first, bounded to 16 ancestors; each entry uses the compact process shape without `argv` |

### Signature object

| Field | Description |
| --- | --- |
| `team_id` | Apple Team ID when present |
| `signing_id` | Signing identifier |
| `cdhash` | 20-byte lowercase hex CDHash; empty for unsigned processes |
| `platform_binary` | Whether ES reports the process as an Apple platform binary |
| `flags` | ES `codesigning_flags` |

A valid signature is a trust signal, not a guarantee of benign behavior.

### File object

Fields: `path`, `old_path`, `new_path`, `volume_id`, `path_truncated`, `inode`, `device`, `mode`, `uid`, `gid`, `flags`, `offset`, `length`, and optional `has_stat`.

For rename events, `old_path` is the source, `new_path` is the destination, and `path` is the destination. For mount events, `path` is the mount point, `volume_id` is the mounted source when available, and `flags` contains the ES mount disposition.

### Network object

Fields: `family`, `protocol`, `local_ip`, `local_port`, `remote_ip`, `remote_port`, `state`, `bytes`, `dns_name`.

Network Extension scaffold records are not yet wired into the EventPipeline in v0.1; this shape is the intended correlation contract.

### Agent object

Optional fields: `session_id`, `correlation_id`, `conversation_id`, `tool_call_id`, `framework`, `tool_name`. Fields are omitted when unknown.

### Source object

| Field | Description |
| --- | --- |
| `collector` | `demo`, `synthetic`, `endpoint_security_notify`, `endpoint_security_auth`, or `network_extension` |
| `phase` | `notification` or `authorization` |
| `client` | Logical ES/collector stream name |
| `native_event` | Native event name, e.g. `ES_EVENT_TYPE_NOTIFY_EXEC` |
| `source_sequence` | Native message sequence (`es_message_t.seq_num`); 0 means unavailable |
| `version` | Source schema version (1) |

## 2. Normalized event types

| Event type | Meaning |
| --- | --- |
| `process.exec` | Process executed a new image |
| `process.fork` | Process forked a child |
| `process.exit` | Process exited |
| `process.signal` | Signal delivered |
| `file.open` | File open (opt-in via `ESFileMonitorOptions::include_open`) |
| `file.create` | File created |
| `file.write` | File write |
| `file.rename` | File renamed |
| `file.delete` | File unlinked |
| `file.truncate` | File truncated |
| `file.mount` | Filesystem mounted |
| `net.connect` | Outbound network connection metadata (future NE bridge/demo) |
| `net.flow_state` | Flow state change (future) |
| `net.dns_query` | DNS metadata (future) |
| `telemetry.gap` | Detected missing native sequence range |

## 3. Telemetry gaps

When `EventPipeline` sees a jump in `source.source_sequence` for the same collector/client stream, it writes a `telemetry.gap` record before the triggering event:

```json
{
  "attributes": {"triggering_event_type": "process.exec"},
  "event_id": "01MA1VJKKJDDH0S293X6DEHWCJ",
  "event_type": "telemetry.gap",
  "flags": 0,
  "gap": {
    "expected_source_sequence": 5,
    "missing": 1,
    "received_source_sequence": 6
  },
  "host": {"...": "..."},
  "process": {
    "gid": 0,
    "pid": 0,
    "ppid": 0,
    "signature": {
      "cdhash": "",
      "flags": 0,
      "platform_binary": false,
      "signing_id": "",
      "team_id": ""
    },
    "start_time_ns": 0,
    "uid": 0
  },
  "result": {"errno": 0},
  "schema": "agentlens.event.v1",
  "sequence": 5,
  "source": {
    "client": "demo-notify",
    "collector": "demo",
    "native_event": "telemetry.gap",
    "phase": "notification",
    "source_sequence": 6,
    "version": 1
  },
  "time": {"...": "..."}
}
```

`source_sequence == 0` means the collector does not provide sequence numbers and disables gap tracking for that event. Smaller-than-expected values are counted as `sequence_regressions` and do not generate gaps. AUTH-phase records (`source.phase == "authorization"`) are sparse audit copies and do not participate in gap tracking, lineage updates, or detection rules.

## 4. Alert envelope (`agentlens.alert.v1`)

```json
{
  "alert_id": "01MA1VJKKJ70VKRT2WKKSHAC77:agent_temporary_execution",
  "agent": {
    "framework": "agentlens-demo",
    "session_id": 1001,
    "tool_call_id": 1,
    "tool_name": "shell"
  },
  "event_id": "01MA1VJKKJ70VKRT2WKKSHAC77",
  "event_type": "process.exec",
  "host": {"...": "..."},
  "message": "A process launched within an active AI agent tool call executed a binary from a temporary directory.",
  "process": {"...": "..."},
  "related_event_ids": [],
  "rule_id": "agent_temporary_execution",
  "rule_name": "Agent tool executed a temporary binary",
  "rule_version": 1,
  "schema": "agentlens.alert.v1",
  "sequence": 6,
  "severity": "high",
  "source": {"...": "..."},
  "tags": ["agent_temporary_execution"],
  "time": {"...": "..."}
}
```

`alert_id` is `<event_id>:<rule_id>`. For a sequence rule, `event_id` is the final triggering event and `related_event_ids` contains prior matching event IDs in step order. Alerts inherit the process, agent context, time, sequence, and source of the triggering event.

## 5. Conversion rules in the ESF adapter

- `es_process_t` → `ProcessRecord`: PID from `audit_token_to_pid`, UID/GID from `audit_token_to_euid` / `audit_token_to_egid`, `start_time` from `timeval`, executable path and basename, signature metadata, and full 8-word audit token.
- `exec` notify/auth events use `message.event.exec.target` as the event process and capture argv with `es_exec_arg_count` / `es_exec_arg` (capped at 64 arguments and 4096 bytes per token).
- `fork` events use `message.event.fork.child` as the child and retain `message.process` as an internal parent hint for exact lineage linking; `exit` and `signal` use `message.process` (signal target PID is stored in `attributes`).
- Path tokens are length-bounded copies; `es_file_t.path_truncated` is preserved.
- `create` and `rename` resolve `ES_DESTINATION_TYPE_NEW_PATH` by joining directory path + filename token, and `ES_DESTINATION_TYPE_EXISTING_FILE` from the existing file.
- The daemon suppresses notifications produced by its own PID and immediately allows its own AUTH events to avoid feedback loops.
