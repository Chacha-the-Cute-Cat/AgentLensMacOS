# Policy Rule Schema

AgentLensMacOS uses a strict JSON rule format:

- Schema: `agentlens.rules.v1`
- Document version: `1`
- The default rule file is `config/rules.json` and is also embedded into the binary at build time.

Rules are compiled at load time. Unknown fields, duplicate JSON object keys, duplicate rule IDs, unknown fields/operators/events, invalid literal types, and conflicting actions are rejected with a descriptive error.

## 1. Document shape

```json
{
  "schema": "agentlens.rules.v1",
  "version": 1,
  "rules": [
    {
      "id": "unique_rule_id",
      "name": "Human-readable name",
      "description": "Alert message and documentation",
      "enabled": true,
      "severity": "high",
      "version": 1,
      "effect": "alert",
      "match": {
        "event": "process.exec",
        "where": {
          "process.exe": {"prefix": ["/private/tmp/"]}
        }
      },
      "actions": ["alert", "tag:temporary_execution"]
    }
  ]
}
```

### Top-level fields

| Field | Required | Description |
| --- | --- | --- |
| `schema` | No | Must be `agentlens.rules.v1` when present |
| `version` | No | Must be `1` |
| `rules` | Yes | Array of rule objects (may be empty for an allow-all policy) |

## 2. Rule fields

| Field | Required | Description |
| --- | --- | --- |
| `id` | Yes | Unique identifier, 1–128 chars from `[A-Za-z0-9_.-]` |
| `name` | No | Defaults to `id` |
| `description` | No | Human-readable description; used as alert message |
| `enabled` | No | Defaults to `true` |
| `severity` | No | `info`, `low`, `medium` (default), `high`, or `critical` |
| `version` | No | Rule version uint32, default `1` |
| `effect` | No | `alert` (default), `allow`, or `deny` |
| `match` | XOR with `sequence` | Single-event condition |
| `sequence` | XOR with `match` | Ordered list of at least two conditions |
| `window_seconds` | No | Sequence time window; default `30`, max `604800` (7 days); invalid with `match` |
| `actions` | No | Array of `alert`, `log`, `allow`, `deny`, or `tag:<name>` |
| `tags` | No | Additional string tags |

### Effects

- `alert`: evaluated by `PolicyEngine::evaluate_detection()` and produces `agentlens.alert.v1` records.
- `deny`: evaluated only by in-memory `evaluate_authorization()`; deny rules take precedence over allow rules.
- `allow`: evaluated only by `evaluate_authorization()`; if no allow rule matches, default allow still applies.
- Authorization rules (`allow`/`deny`) cannot use `sequence`.
- `evaluate_detection()` never emits alerts for `allow`/`deny` rules.

### Actions and tags

- `tag:<name>` adds `<name>` to the rule's alert tags (deduplicated).
- `tags: ["a", "b"]` also adds alert tags.
- Actions must be consistent with the effect: an alert rule cannot declare `deny`/`allow`; a deny rule cannot declare `alert`/`allow`; an allow rule cannot declare `alert`/`deny`.

## 3. Conditions: `match` and `sequence`

A single condition object has:

```json
{
  "event": "process.exec",
  "where": {
    "process.exe": {"prefix": ["/private/tmp/"]}
  }
}
```

- `event` is required: a normalized event name or an array of names (OR).
- `where` is optional. An empty `where` object matches every event of the listed type(s).
- `where` keys are field names, mapped to an object of one or more operators.

### Semantics

- **Different fields are ANDed.** Every field in `where` must match.
- **Operators under the same field are ORed.** For example, `contains` plus `suffix` matches if either operator matches.
- **Values under one operator are ORed.**
- **Missing fields never satisfy ordinary operators or `not_in`.** Use `{"exists": false}` to test absence explicitly.
- Wildcards are not supported. Use `prefix`, `suffix`, and `contains`.

### Sequence semantics

```json
{
  "window_seconds": 60,
  "sequence": [
    {"event": "process.exec", "where": {"process.exe": {"prefix": ["/private/tmp/"]}}},
    {"event": "net.connect"}
  ]
}
```

- Steps must match in order.
- All steps must belong to the same process tree (same root of the event's process lineage).
- The final step must occur within `window_seconds` of the first step.
- Partial matches are bounded to 1024 per rule; expired partials are pruned on evaluation.
- The generated alert uses the final event as `event_id`; `related_event_ids` lists prior step event IDs in order.
- Sequence state is detection-only and thread-safe via the engine's detection mutex.

## 4. Operators

| Operator | Allowed field types | Semantics |
| --- | --- | --- |
| `equals` | string, string-list, bool, numeric | Any literal equals the field (or an element for string-list) |
| `not_equals` | same | No literal equals the field (or no element for string-list) |
| `prefix` | string, string-list | Any value starts with any string literal |
| `suffix` | string, string-list | Any value ends with any string literal |
| `contains` | string, string-list | Substring match for strings; any element substring for string-list |
| `in` | string, string-list, bool, numeric | Match any literal (same as `equals` with membership intent) |
| `not_in` | same | No literal matches |
| `exists` | any field | Exactly one boolean literal: `true` = field exists, `false` = absent |
| `gt`, `gte`, `lt`, `lte` | numeric | Ordered numeric comparison against any literal |

All operator values may be a scalar or a non-empty array of scalars. Literal types must match the field category. There is no regex operator and no wildcard glob.

### Numeric comparison details

Signed, unsigned, and double literals are compared using exact signed/unsigned integer comparison where possible and `long double` for mixed floating comparisons. Booleans are not treated as numbers.

## 5. Supported fields

### Process

- `process.pid` (int)
- `process.ppid` (int)
- `process.uid` (uint)
- `process.gid` (uint)
- `process.start_time_ns` (uint)
- `process.comm` (string, optional)
- `process.exe` (string, optional)
- `process.argv` (string-list; `prefix`/`suffix`/`contains`/`equals`/`in`/`not_in`)
- `process.audit_token` (string, optional; colon-separated hex)
- `process.lineage_depth` (uint; number of ancestors injected into `event.lineage`)
- `process.signature.team_id` (string, optional)
- `process.signature.signing_id` (string, optional)
- `process.signature.cdhash` (string, optional; absent for unsigned/zero cdhash)
- `process.signature.platform_binary` (bool)
- `process.signature.flags` (uint)

### Agent

- `agent.present` (bool)
- `agent.session_id` (uint, optional)
- `agent.correlation_id` (uint, optional)
- `agent.conversation_id` (uint, optional)
- `agent.tool_call_id` (uint, optional)
- `agent.tool_name` (string, optional)
- `agent.framework` (string, optional)

### File

- `file.path` (string, optional)
- `file.old_path` (string, optional)
- `file.new_path` (string, optional)
- `file.volume_id` (string, optional)
- `file.inode`, `file.device`, `file.mode`, `file.uid`, `file.gid`, `file.flags`, `file.offset`, `file.length` (uint, when a file object is present)
- `file.path_truncated`, `file.has_stat` (bool, when a file object is present)

### Network

- `network.family`, `network.protocol`, `network.local_ip`, `network.remote_ip`, `network.state`, `network.dns_name` (string, optional)
- `network.local_port`, `network.remote_port`, `network.bytes` (uint, when a network object is present)

### Result, event, and source

- `result.errno` (int)
- `result.exit_code` (int, optional)
- `result.outcome` (string, optional)
- `event.flags`, `event.sequence` (uint)
- `event.id` (string)
- `event.phase` (`notification` or `authorization`)
- `event.collector` (`demo`, `synthetic`, `endpoint_security_notify`, `endpoint_security_auth`, `network_extension`)
- `source.client` (string, optional)
- `source.native_event` (string, optional)
- `source.source_sequence` (uint)

## 6. Authorization evaluation

`PolicyEngine::evaluate_authorization(event)` is `const`, in-memory, and does not update sequence state or touch I/O:

1. All enabled `deny` single-event rules are checked. The first match returns `Deny`.
2. All enabled `allow` single-event rules are checked. The first match returns `Allow` with `matched=true`.
3. Otherwise the result is `Allow`, `matched=false`, `reason="default allow"`.

Because deny rules always take precedence, ordering cannot accidentally allow a denied action. Keep deny rules disabled until the signing, rollout, and failure-mode plan is complete.

## 7. Default rules

`config/rules.json` defines nine rules (eight enabled detection rules plus one disabled deny example):

| Rule ID | Effect | Severity | Signal |
| --- | --- | --- | --- |
| `temporary_unsigned_execution` | alert | high | Unsigned executable executed from `/tmp`, `/private/tmp`, `/var/tmp`, `/private/var/tmp`, or `/Users/Shared` |
| `agent_temporary_execution` | alert | high | Agent-bound process executed from a temporary/shared location |
| `agent_shell_execution` | alert | medium | Agent-bound process executed `zsh`, `bash`, `sh`, `python3`, or `osascript` |
| `persistence_location_write` | alert | high | Write/create/rename under LaunchAgents, LaunchDaemons, StartupItems, periodic, or `authorized_keys` |
| `agent_persistence_write` | alert | critical | Agent-bound process wrote to LaunchAgents or LaunchDaemons |
| `sensitive_keychain_access` | alert | medium | Agent-bound process opened a keychain database path |
| `unsigned_temp_then_network` | alert | high | Unsigned temp execution followed by `net.connect` in the same process tree within 60s |
| `persistence_write_then_exec` | alert | critical | Persistence-location write followed by execution from that location in the same process tree within 120s |
| `deny_blocked_research_payload` | deny (disabled) | critical | Example AUTH_EXEC deny for `/private/tmp/agentlens-blocked` |

The default configuration enables **no** deny rules.

## 8. Validation examples

Rejected at load time:

- unknown top-level/rule/condition/where keys;
- duplicate rule IDs or duplicate JSON object keys;
- unsupported event names (e.g. `process.invalid`);
- unsupported fields (e.g. `nope`) or operators (e.g. `regex`);
- wrong literal types (numeric literal for `prefix`, string literal for `gt`);
- `match` and `sequence` together, or neither;
- `sequence` with fewer than two steps;
- `window_seconds` with `match`, or `<= 0`;
- `allow`/`deny` rules with `sequence`;
- actions conflicting with `effect`;
- invalid severity.

Validate a file from the CLI:

```bash
./build/agentlensctl check-rules config/rules.json
./build/agentlensctl policy-test --rules config/rules.json --event build/demo-events.jsonl
```
