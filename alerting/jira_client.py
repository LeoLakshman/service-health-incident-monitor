"""SLA-aware JIRA REST API v3 alerting client with state-based deduplication."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from core.models import CheckResult, CheckStatus, IncidentRecord, Severity, utc_now_iso

logger = logging.getLogger(__name__)

SEVERITY_RANK = {
    Severity.NONE.value: 0,
    Severity.P3_MEDIUM.value: 1,
    Severity.P2_HIGH.value: 2,
    Severity.P1_CRITICAL.value: 3,
}


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class JiraAlertClient:
    """Routes failing checks to JIRA REST API v3 with cooldown deduplication and dry-run support."""

    def __init__(
        self,
        alerting_config: dict[str, Any],
        *,
        dry_run: bool = False,
        environment: str = "production",
    ) -> None:
        self.config = alerting_config
        self.environment = environment
        self.cooldown_seconds = int(alerting_config.get("cooldown_seconds", 1800))
        self.state_file = Path(alerting_config.get("state_file", "state/incident_cache.json"))

        jira_cfg = alerting_config.get("jira", {})
        self.base_url = str(jira_cfg.get("base_url", "")).rstrip("/")
        self.email = str(jira_cfg.get("email", ""))
        self.api_token = str(jira_cfg.get("api_token", ""))
        self.project_key = str(jira_cfg.get("project_key", "OPS"))
        self.issue_type = str(jira_cfg.get("issue_type", "Incident"))

        self.has_live_credentials = bool(self.base_url and self.email and self.api_token)
        if not dry_run and not self.has_live_credentials:
            logger.warning(
                "JIRA credentials (JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN) not configured; "
                "falling back to local dry-run mode."
            )
            self.dry_run = True
        else:
            self.dry_run = dry_run

        self._cache: dict[str, IncidentRecord] = self._load_cache()

    def _load_cache(self) -> dict[str, IncidentRecord]:
        if not self.state_file.exists():
            return {}
        try:
            with self.state_file.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
            return {
                fp: IncidentRecord.from_dict(record)
                for fp, record in raw.get("incidents", {}).items()
            }
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            logger.warning("Failed to load incident cache %s: %s", self.state_file, exc)
            return {}

    def _save_cache(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": utc_now_iso(),
            "incidents": {fp: rec.to_dict() for fp, rec in self._cache.items()},
        }
        with self.state_file.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

    def _next_mock_ticket_key(self) -> str:
        existing_nums = []
        for rec in self._cache.values():
            if rec.ticket_key.startswith(f"{self.project_key}-"):
                suffix = rec.ticket_key.split("-")[-1]
                if suffix.isdigit():
                    existing_nums.append(int(suffix))
        next_num = (max(existing_nums) + 1) if existing_nums else 1001
        return f"{self.project_key}-{next_num}"

    @staticmethod
    def build_adf_description(check: CheckResult, environment: str) -> dict[str, Any]:
        """Build Atlassian Document Format (ADF) payload with root cause, diagnostics, and runbook."""
        runbook_items = [
            {
                "type": "listItem",
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": step}],
                    }
                ],
            }
            for step in (check.runbook_steps or ["Investigate service logs and host telemetry."])
        ]

        diagnostic_json = json.dumps(check.details, indent=2, default=str)

        return {
            "version": 1,
            "type": "doc",
            "content": [
                {
                    "type": "heading",
                    "attrs": {"level": 3},
                    "content": [{"type": "text", "text": "Incident Root-Cause Summary"}],
                },
                {
                    "type": "paragraph",
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"[{check.severity.value}] ({check.severity.sla_window} SLA) | "
                                f"Environment: {environment} | Category: {check.category}\n"
                                f"{check.summary}"
                            ),
                        }
                    ],
                },
                {
                    "type": "heading",
                    "attrs": {"level": 3},
                    "content": [{"type": "text", "text": "Diagnostic Payload"}],
                },
                {
                    "type": "codeBlock",
                    "attrs": {"language": "json"},
                    "content": [{"type": "text", "text": diagnostic_json}],
                },
                {
                    "type": "heading",
                    "attrs": {"level": 3},
                    "content": [{"type": "text", "text": "Recommended Tier 2/3 Runbook Steps"}],
                },
                {
                    "type": "bulletList",
                    "content": runbook_items,
                },
            ],
        }

    def build_issue_payload(self, check: CheckResult) -> dict[str, Any]:
        """Construct a JIRA REST API v3 issue creation payload."""
        summary_text = f"[{check.severity.value}] [{self.environment}] {check.target}: {check.summary}"
        return {
            "fields": {
                "project": {"key": self.project_key},
                "issuetype": {"name": self.issue_type},
                "summary": summary_text[:250],
                "priority": {"name": check.severity.jira_priority},
                "labels": [
                    "automated-triage",
                    f"env-{self.environment}",
                    f"category-{check.category}",
                    check.severity.value.lower().replace(" ", "-"),
                ],
                "description": self.build_adf_description(check, self.environment),
            }
        }

    @staticmethod
    def build_comment_payload(check: CheckResult, occurrence_count: int) -> dict[str, Any]:
        """Construct a JIRA REST API v3 comment payload for recurring/escalated incidents."""
        diagnostic_json = json.dumps(check.details, indent=2, default=str)
        return {
            "body": {
                "version": 1,
                "type": "doc",
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"Recurring failure detected (occurrence #{occurrence_count}) "
                                    f"at {check.timestamp}. Severity: {check.severity.value}. "
                                    f"Summary: {check.summary}"
                                ),
                            }
                        ],
                    },
                    {
                        "type": "codeBlock",
                        "attrs": {"language": "json"},
                        "content": [{"type": "text", "text": diagnostic_json}],
                    },
                ],
            }
        }

    def process_results(self, results: list[CheckResult]) -> list[dict[str, Any]]:
        """Evaluate all CheckResults, open/update/deduplicate incidents, and return alert actions."""
        if not self.config.get("enabled", True):
            return []

        actions: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        for check in results:
            fp = check.check_id
            existing = self._cache.get(fp)

            if not check.is_failing:
                if existing and existing.status == "OPEN":
                    existing.status = "RESOLVED"
                    existing.last_seen = now_iso
                    actions.append(
                        {
                            "action": "resolved",
                            "fingerprint": fp,
                            "ticket_key": existing.ticket_key,
                            "severity": check.severity.value,
                            "summary": f"Recovered: {check.summary}",
                            "dry_run": self.dry_run,
                        }
                    )
                continue

            # Check is failing (WARNING or CRITICAL)
            if existing and existing.status == "OPEN":
                existing.last_seen = now_iso
                existing.occurrence_count += 1

                last_alert_dt = _parse_iso(existing.last_alerted)
                elapsed = (now - last_alert_dt).total_seconds()
                escalated = SEVERITY_RANK.get(check.severity.value, 0) > SEVERITY_RANK.get(
                    existing.severity, 0
                )

                if elapsed < self.cooldown_seconds and not escalated:
                    actions.append(
                        {
                            "action": "suppressed",
                            "fingerprint": fp,
                            "ticket_key": existing.ticket_key,
                            "severity": check.severity.value,
                            "cooldown_remaining_s": round(self.cooldown_seconds - elapsed, 1),
                            "occurrence_count": existing.occurrence_count,
                            "dry_run": self.dry_run,
                        }
                    )
                    continue

                comment_payload = self.build_comment_payload(check, existing.occurrence_count)
                self._post_comment(existing.ticket_key, comment_payload)
                existing.last_alerted = now_iso
                existing.severity = check.severity.value
                existing.summary = check.summary
                actions.append(
                    {
                        "action": "updated",
                        "fingerprint": fp,
                        "ticket_key": existing.ticket_key,
                        "severity": check.severity.value,
                        "escalated": escalated,
                        "occurrence_count": existing.occurrence_count,
                        "payload": comment_payload,
                        "dry_run": self.dry_run,
                    }
                )
            else:
                issue_payload = self.build_issue_payload(check)
                ticket_key = self._create_issue(issue_payload)
                self._cache[fp] = IncidentRecord(
                    fingerprint=fp,
                    ticket_key=ticket_key,
                    severity=check.severity.value,
                    status="OPEN",
                    first_seen=now_iso,
                    last_alerted=now_iso,
                    last_seen=now_iso,
                    occurrence_count=1,
                    summary=check.summary,
                )
                actions.append(
                    {
                        "action": "created",
                        "fingerprint": fp,
                        "ticket_key": ticket_key,
                        "severity": check.severity.value,
                        "sla_window": check.severity.sla_window,
                        "payload": issue_payload,
                        "dry_run": self.dry_run,
                    }
                )

        self._save_cache()
        return actions

    def _create_issue(self, payload: dict[str, Any]) -> str:
        if self.dry_run:
            mock_key = self._next_mock_ticket_key()
            logger.info("[DRY-RUN] Would create JIRA issue %s: %s", mock_key, payload["fields"]["summary"])
            return mock_key

        url = f"{self.base_url}/rest/api/3/issue"
        response = requests.post(
            url,
            auth=(self.email, self.api_token),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            json=payload,
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()
        return str(data["key"])

    def _post_comment(self, ticket_key: str, payload: dict[str, Any]) -> None:
        if self.dry_run:
            logger.info("[DRY-RUN] Would add comment to JIRA issue %s", ticket_key)
            return

        url = f"{self.base_url}/rest/api/3/issue/{ticket_key}/comment"
        response = requests.post(
            url,
            auth=(self.email, self.api_token),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            json=payload,
            timeout=10,
        )
        response.raise_for_status()
