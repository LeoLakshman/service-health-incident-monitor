"""Unit tests for configuration loading and CLI orchestration."""

from __future__ import annotations

import json
from pathlib import Path

import main as cli_main
from core.config import load_config
from core.models import CheckResult, CheckStatus, Severity


def test_load_config_and_env_overrides(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "targets.yaml"
    cfg_file.write_text(
        "environment: test-env\nalerting:\n  cooldown_seconds: 600\n  jira:\n    project_key: SRE\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("JIRA_BASE_URL", "https://override.atlassian.net")
    monkeypatch.setenv("ALERT_COOLDOWN_SECONDS", "900")

    cfg = load_config(cfg_file)
    assert cfg.environment == "test-env"
    assert cfg.alerting["cooldown_seconds"] == 900
    assert cfg.alerting["jira"]["base_url"] == "https://override.atlassian.net"
    assert cfg.alerting["jira"]["project_key"] == "SRE"


def test_cli_once_dry_run_exports_json_report(tmp_path: Path, monkeypatch):
    report_file = tmp_path / "reports" / "latest_health.json"
    state_file = tmp_path / "state" / "incident_cache.json"
    cfg_file = tmp_path / "targets.yaml"
    cfg_file.write_text(
        f"""
environment: unit-test
host:
  enabled: false
network:
  enabled: false
docker:
  enabled: false
alerting:
  enabled: true
  cooldown_seconds: 1800
  state_file: "{state_file}"
  report_file: "{report_file}"
  jira:
    project_key: "OPS"
""",
        encoding="utf-8",
    )

    sample_check = CheckResult(
        check_id="ssl:test.local:443",
        category="ssl",
        target="TLS test.local",
        status=CheckStatus.CRITICAL,
        severity=Severity.P1_CRITICAL,
        summary="TLS cert expires in 2 days",
        runbook_steps=["Renew certificate immediately."],
    )
    monkeypatch.setattr("main.execute_checks", lambda cfg: [sample_check])

    exit_code = cli_main.main(["--config", str(cfg_file), "--dry-run", "--once"])
    assert exit_code == 0
    assert report_file.exists()

    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert report["environment"] == "unit-test"
    assert report["summary"]["critical"] == 1
    assert report["alert_actions"][0]["action"] == "created"


def test_cli_missing_config_returns_exit_code_2(tmp_path: Path):
    exit_code = cli_main.main(["--config", str(tmp_path / "missing.yaml"), "--once"])
    assert exit_code == 2
