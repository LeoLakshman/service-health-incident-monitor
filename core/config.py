"""Configuration loader and schema defaults for targets.yaml and env vars."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


DEFAULT_CONFIG: dict[str, Any] = {
    "environment": "production",
    "host": {
        "enabled": True,
        "cpu_warn_pct": 80.0,
        "cpu_crit_pct": 95.0,
        "mem_warn_pct": 80.0,
        "mem_crit_pct": 95.0,
        "disk_warn_pct": 80.0,
        "disk_crit_pct": 90.0,
        "inode_warn_pct": 80.0,
        "inode_crit_pct": 90.0,
        "disk_paths": ["/"],
        "services": {
            "linux": ["ssh"],
            "windows": ["EventLog"],
            "darwin": ["com.apple.syslogd"],
        },
    },
    "network": {
        "enabled": True,
        "dns": [],
        "tcp": [],
        "http": [],
        "ssl": [],
    },
    "docker": {
        "enabled": True,
        "containers": [],
        "log_tail_lines": 100,
        "error_patterns": [
            r"\bERROR\b",
            r"\bCRITICAL\b",
            r"\bFATAL\b",
            r"Timeout|timed out",
            r"Traceback \(most recent call last\)",
            r"OOMKilled|OutOfMemoryError",
        ],
    },
    "alerting": {
        "enabled": True,
        "cooldown_seconds": 1800,
        "state_file": "state/incident_cache.json",
        "report_file": "reports/latest_health.json",
        "jira": {
            "base_url": "",
            "email": "",
            "api_token": "",
            "project_key": "OPS",
            "issue_type": "Incident",
        },
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override dictionary onto a copy of base."""
    merged: dict[str, Any] = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


@dataclass
class MonitorConfig:
    """Validated runtime configuration merged from YAML and environment variables."""

    raw: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_CONFIG))

    @property
    def environment(self) -> str:
        return str(self.raw.get("environment", "production"))

    @property
    def host(self) -> dict[str, Any]:
        return self.raw["host"]

    @property
    def network(self) -> dict[str, Any]:
        return self.raw["network"]

    @property
    def docker(self) -> dict[str, Any]:
        return self.raw["docker"]

    @property
    def alerting(self) -> dict[str, Any]:
        return self.raw["alerting"]


def load_config(config_path: str | Path) -> MonitorConfig:
    """Load YAML monitoring configuration and apply environment variable overrides."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}

    if not isinstance(loaded, dict):
        raise ValueError(f"Configuration root in {path} must be a YAML mapping.")

    merged = _deep_merge(DEFAULT_CONFIG, loaded)

    # Apply environment variable overrides for JIRA credentials and cooldown
    jira_cfg = merged["alerting"]["jira"]
    jira_cfg["base_url"] = os.getenv("JIRA_BASE_URL", jira_cfg.get("base_url", ""))
    jira_cfg["email"] = os.getenv("JIRA_EMAIL", jira_cfg.get("email", ""))
    jira_cfg["api_token"] = os.getenv("JIRA_API_TOKEN", jira_cfg.get("api_token", ""))
    jira_cfg["project_key"] = os.getenv("JIRA_PROJECT_KEY", jira_cfg.get("project_key", "OPS"))
    jira_cfg["issue_type"] = os.getenv("JIRA_ISSUE_TYPE", jira_cfg.get("issue_type", "Incident"))

    cooldown_env = os.getenv("ALERT_COOLDOWN_SECONDS")
    if cooldown_env:
        merged["alerting"]["cooldown_seconds"] = int(cooldown_env)

    return MonitorConfig(raw=merged)
