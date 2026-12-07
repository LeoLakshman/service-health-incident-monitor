"""Domain models for monitoring checks, severities, and incident state."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class CheckStatus(str, Enum):
    """Health evaluation status for an individual monitor check."""

    OK = "OK"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class Severity(str, Enum):
    """SLA-aligned incident severity levels for Tier 2/3 alerting."""

    NONE = "None"
    P3_MEDIUM = "P3 Medium"
    P2_HIGH = "P2 High"
    P1_CRITICAL = "P1 Critical"

    @property
    def jira_priority(self) -> str:
        """Map internal severity to standard JIRA priority names."""
        mapping = {
            Severity.P1_CRITICAL: "Highest",
            Severity.P2_HIGH: "High",
            Severity.P3_MEDIUM: "Medium",
            Severity.NONE: "Low",
        }
        return mapping[self]

    @property
    def sla_window(self) -> str:
        """Return target SLA acknowledgement window for the severity."""
        mapping = {
            Severity.P1_CRITICAL: "15 minutes",
            Severity.P2_HIGH: "1 hour",
            Severity.P3_MEDIUM: "4 hours",
            Severity.NONE: "N/A",
        }
        return mapping[self]


@dataclass
class CheckResult:
    """Normalized diagnostic result produced by any monitor module."""

    check_id: str
    category: str
    target: str
    status: CheckStatus
    severity: Severity
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    runbook_steps: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)

    @property
    def is_failing(self) -> bool:
        """Return True when the check requires operator attention or alerting."""
        return self.status in {CheckStatus.WARNING, CheckStatus.CRITICAL}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the CheckResult into a JSON-compatible dictionary."""
        data = asdict(self)
        data["status"] = self.status.value
        data["severity"] = self.severity.value
        return data


@dataclass
class IncidentRecord:
    """Tracked incident state persisted for cooldown-based deduplication."""

    fingerprint: str
    ticket_key: str
    severity: str
    status: str
    first_seen: str
    last_alerted: str
    last_seen: str
    occurrence_count: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the IncidentRecord into a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "IncidentRecord":
        """Rehydrate an IncidentRecord from a JSON dictionary."""
        return cls(
            fingerprint=payload["fingerprint"],
            ticket_key=payload["ticket_key"],
            severity=payload["severity"],
            status=payload.get("status", "OPEN"),
            first_seen=payload["first_seen"],
            last_alerted=payload["last_alerted"],
            last_seen=payload["last_seen"],
            occurrence_count=int(payload.get("occurrence_count", 1)),
            summary=payload.get("summary", ""),
        )
