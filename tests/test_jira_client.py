"""Unit tests for SLA-aware JIRA alerting, ADF payloads, and cooldown deduplication."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alerting.jira_client import JiraAlertClient
from core.models import CheckResult, CheckStatus, Severity


def _make_check(
    check_id: str = "http:https://api.example.com",
    status: CheckStatus = CheckStatus.CRITICAL,
    severity: Severity = Severity.P1_CRITICAL,
    summary: str = "HTTP 503 returned",
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        category="network",
        target="API Gateway",
        status=status,
        severity=severity,
        summary=summary,
        details={"status_code": 503, "ttfb_ms": 120.5},
        runbook_steps=["Check upstream Nginx logs.", "Restart unhealthy pods."],
    )


def test_jira_dry_run_creates_deduplicates_and_resolves(tmp_path: Path):
    state_file = tmp_path / "incident_cache.json"
    cfg = {
        "enabled": True,
        "cooldown_seconds": 1800,
        "state_file": str(state_file),
        "jira": {"project_key": "OPS", "issue_type": "Incident"},
    }

    client = JiraAlertClient(cfg, dry_run=True, environment="staging")
    failing_check = _make_check()

    # First failure -> creates new ticket
    actions_1 = client.process_results([failing_check])
    assert len(actions_1) == 1
    assert actions_1[0]["action"] == "created"
    assert actions_1[0]["ticket_key"] == "OPS-1001"
    assert actions_1[0]["payload"]["fields"]["priority"]["name"] == "Highest"
    assert state_file.exists()

    # Immediate repeat failure -> suppressed within cooldown
    actions_2 = client.process_results([failing_check])
    assert len(actions_2) == 1
    assert actions_2[0]["action"] == "suppressed"
    assert actions_2[0]["ticket_key"] == "OPS-1001"
    assert actions_2[0]["occurrence_count"] == 2

    # Recovery -> marked RESOLVED
    ok_check = _make_check(status=CheckStatus.OK, severity=Severity.NONE, summary="HTTP 200 OK")
    actions_3 = client.process_results([ok_check])
    assert len(actions_3) == 1
    assert actions_3[0]["action"] == "resolved"
    assert actions_3[0]["ticket_key"] == "OPS-1001"

    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["incidents"][failing_check.check_id]["status"] == "RESOLVED"


def test_jira_severity_escalation_bypasses_cooldown_and_comments_live(tmp_path: Path, monkeypatch):
    state_file = tmp_path / "incident_cache.json"
    cfg = {
        "enabled": True,
        "cooldown_seconds": 3600,
        "state_file": str(state_file),
        "jira": {
            "base_url": "https://demo.atlassian.net",
            "email": "bot@example.com",
            "api_token": "secret-token",
            "project_key": "OPS",
            "issue_type": "Incident",
        },
    }

    posted_calls = []

    class FakeHttpResponse:
        def __init__(self, json_data):
            self._data = json_data

        def raise_for_status(self):
            return None

        def json(self):
            return self._data

    def fake_post(url, **kwargs):
        posted_calls.append((url, kwargs["json"]))
        if url.endswith("/rest/api/3/issue"):
            return FakeHttpResponse({"key": "OPS-42"})
        return FakeHttpResponse({"id": "comment-99"})

    monkeypatch.setattr("alerting.jira_client.requests.post", fake_post)

    client = JiraAlertClient(cfg, dry_run=False, environment="prod")

    # 1. Initial P3 Medium warning creates OPS-42
    warn_check = _make_check(status=CheckStatus.WARNING, severity=Severity.P3_MEDIUM, summary="Slow TTFB")
    res_1 = client.process_results([warn_check])
    assert res_1[0]["action"] == "created"
    assert res_1[0]["ticket_key"] == "OPS-42"

    # 2. Escalation to P1 Critical bypasses cooldown and adds a comment on OPS-42
    crit_check = _make_check(status=CheckStatus.CRITICAL, severity=Severity.P1_CRITICAL, summary="503 Outage")
    res_2 = client.process_results([crit_check])
    assert res_2[0]["action"] == "updated"
    assert res_2[0]["escalated"] is True
    assert res_2[0]["ticket_key"] == "OPS-42"
    assert len(posted_calls) == 2
    assert posted_calls[1][0].endswith("/rest/api/3/issue/OPS-42/comment")


def test_jira_cooldown_expired_updates_existing_ticket(tmp_path: Path):
    state_file = tmp_path / "incident_cache.json"
    old_time = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    state_file.write_text(
        json.dumps(
            {
                "incidents": {
                    "host:srv:disk:/": {
                        "fingerprint": "host:srv:disk:/",
                        "ticket_key": "OPS-77",
                        "severity": "P2 High",
                        "status": "OPEN",
                        "first_seen": old_time,
                        "last_alerted": old_time,
                        "last_seen": old_time,
                        "occurrence_count": 1,
                        "summary": "Disk at 85%",
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    cfg = {
        "enabled": True,
        "cooldown_seconds": 1800,
        "state_file": str(state_file),
        "jira": {"project_key": "OPS"},
    }
    client = JiraAlertClient(cfg, dry_run=True, environment="prod")
    disk_check = _make_check(
        check_id="host:srv:disk:/",
        status=CheckStatus.WARNING,
        severity=Severity.P2_HIGH,
        summary="Disk at 87%",
    )
    actions = client.process_results([disk_check])
    assert actions[0]["action"] == "updated"
    assert actions[0]["ticket_key"] == "OPS-77"
    assert actions[0]["occurrence_count"] == 2
