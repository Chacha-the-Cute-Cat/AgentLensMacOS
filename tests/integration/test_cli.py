#!/usr/bin/env python3
"""End-to-end smoke test for the cross-platform AgentLensMacOS CLIs."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile


def run(command: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def load_jsonl(path: pathlib.Path) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise AssertionError(f"{path}:{line_number}: invalid JSON: {error}") from error
    return rows


def assert_success(result: subprocess.CompletedProcess[str], label: str) -> None:
    if result.returncode != 0:
        raise AssertionError(
            f"{label} failed with exit code {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: test_cli.py AGENTLENSD AGENTLENSCTL RULES_JSON", file=sys.stderr)
        return 2

    daemon = pathlib.Path(sys.argv[1])
    control = pathlib.Path(sys.argv[2])
    rules = pathlib.Path(sys.argv[3]).resolve()

    version = run([str(control), "version"])
    assert_success(version, "agentlensctl version")
    assert "agentlensctl" in version.stdout
    has_esf = "endpoint_security=yes" in version.stdout

    platform_result = run([str(control), "platform"])
    assert_success(platform_result, "agentlensctl platform")
    platform = json.loads(platform_result.stdout)
    assert platform["project"] == "AgentLensMacOS"
    assert platform["host"]["os_name"]
    assert platform["schemas"]["event"] == "agentlens.event.v1"

    checked = run([str(control), "check-rules", str(rules)])
    assert_success(checked, "agentlensctl check-rules")
    rules_summary = json.loads(checked.stdout)
    assert rules_summary["ok"] is True
    assert rules_summary["rules"] == 9
    assert rules_summary["enabled"] == 8

    with tempfile.TemporaryDirectory(prefix="agentlens-cli-test-") as directory:
        work = pathlib.Path(directory)
        events_path = work / "events.jsonl"
        alerts_path = work / "alerts.jsonl"

        demo = run(
            [
                str(daemon),
                "--demo",
                "--rules",
                str(rules),
                "--events",
                str(events_path),
                "--alerts",
                str(alerts_path),
                "--quiet",
            ],
            cwd=work,
        )
        assert_success(demo, "agentlensd --demo")

        events = load_jsonl(events_path)
        alerts = load_jsonl(alerts_path)
        assert len(events) == 9, f"expected 9 event lines including gap, got {len(events)}"
        assert len(alerts) == 7, f"expected 7 alerts, got {len(alerts)}"
        assert [row["sequence"] for row in events] == list(range(1, 10))
        assert all(row["schema"] == "agentlens.event.v1" for row in events)
        assert all(row["schema"] == "agentlens.alert.v1" for row in alerts)

        gap_rows = [row for row in events if row["event_type"] == "telemetry.gap"]
        assert len(gap_rows) == 1
        assert gap_rows[0]["gap"] == {
            "expected_source_sequence": 5,
            "received_source_sequence": 6,
            "missing": 1,
        }

        payload_rows = [
            row
            for row in events
            if row["event_type"] == "process.exec"
            and row["process"]["exe"] == "/private/tmp/agentlens-demo/payload"
        ]
        assert len(payload_rows) == 1
        payload = payload_rows[0]
        assert payload["agent"]["tool_name"] == "shell"
        assert payload["agent"]["session_id"] == 1001
        assert [item["pid"] for item in payload["process"]["lineage"]] == [4101, 4000]

        rule_ids = [row["rule_id"] for row in alerts]
        expected_rules = {
            "agent_shell_execution",
            "persistence_location_write",
            "agent_persistence_write",
            "temporary_unsigned_execution",
            "agent_temporary_execution",
            "unsigned_temp_then_network",
            "sensitive_keychain_access",
        }
        assert expected_rules.issubset(set(rule_ids)), rule_ids
        sequence_alert = next(
            row for row in alerts if row["rule_id"] == "unsigned_temp_then_network"
        )
        assert sequence_alert["related_event_ids"] == [payload["event_id"]]

        policy_test = run(
            [str(control), "policy-test", "--rules", str(rules), "--event", str(events_path)]
        )
        assert_success(policy_test, "agentlensctl policy-test")
        evaluated = [json.loads(line) for line in policy_test.stdout.splitlines() if line.strip()]
        assert len(evaluated) == len(events)
        replayed_rules = {
            alert["rule_id"]
            for row in evaluated
            for alert in row["alerts"]
        }
        assert expected_rules.issubset(replayed_rules), replayed_rules
        assert all(row["authorization"]["decision"] == "allow" for row in evaluated)

        bad_rules = work / "bad-rules.json"
        bad_rules.write_text('{"rules":[{"id":"broken"}]}', encoding="utf-8")
        invalid = run([str(control), "check-rules", str(bad_rules)])
        assert invalid.returncode != 0
        assert "failed" in invalid.stderr.lower()

        if not has_esf:
            esf_attempt = run(
                [str(daemon), "--esf", "--quiet", "--events", str(work / "esf-events.jsonl"),
                 "--alerts", str(work / "esf-alerts.jsonl")],
                cwd=work,
            )
            assert esf_attempt.returncode != 0
            assert "macOS build" in esf_attempt.stderr

    print("agentlens CLI integration test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
