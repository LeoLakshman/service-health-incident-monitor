"""Unit tests for Docker container state and log triage monitor."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

from docker.errors import DockerException

from core.models import CheckStatus, Severity
from monitors.docker_logs import DockerLogsMonitor


class FakeContainer:
    def __init__(self, name: str, status: str, oom_killed: bool, exit_code: int, log_text: str):
        self.name = name
        self.status = status
        self.attrs = {
            "RestartCount": 2 if status == "restarting" else 0,
            "State": {
                "Status": status,
                "OOMKilled": oom_killed,
                "ExitCode": exit_code,
            },
        }
        self._log_bytes = log_text.encode("utf-8")

    def logs(self, tail: int = 100) -> bytes:
        return self._log_bytes


def test_docker_sdk_detects_oom_exited_and_log_errors(monkeypatch):
    healthy = FakeContainer("lab-nginx", "running", False, 0, "GET / HTTP/1.1 200 OK\n")
    failing = FakeContainer(
        "lab-failing-worker",
        "exited",
        True,
        137,
        "[ERROR] Upstream Timeout after 3000ms\nTraceback (most recent call last):\n[CRITICAL] Abort\n",
    )

    fake_client = SimpleNamespace(
        containers=SimpleNamespace(list=lambda all=True: [healthy, failing]),
        close=lambda: None,
    )
    monkeypatch.setattr("monitors.docker_logs.docker.from_env", lambda: fake_client)

    monitor = DockerLogsMonitor({"enabled": True, "log_tail_lines": 50})
    results = monitor.run()
    by_target = {r.details["container"]: r for r in results}

    assert by_target["lab-nginx"].status == CheckStatus.OK
    assert by_target["lab-failing-worker"].status == CheckStatus.CRITICAL
    assert by_target["lab-failing-worker"].severity == Severity.P1_CRITICAL
    assert by_target["lab-failing-worker"].details["oom_killed"] is True
    assert by_target["lab-failing-worker"].details["matched_log_count"] == 3


def test_docker_cli_fallback_when_sdk_unavailable(monkeypatch):
    monkeypatch.setattr(
        "monitors.docker_logs.docker.from_env",
        lambda: (_ for _ in ()).throw(DockerException("Docker socket error")),
    )

    def fake_subprocess_run(cmd, **kwargs):
        if cmd[:3] == ["docker", "ps", "-a"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="worker-api\n", stderr="")
        if cmd[:2] == ["docker", "inspect"]:
            payload = [
                {
                    "RestartCount": 0,
                    "State": {"Status": "running", "OOMKilled": False, "ExitCode": 0},
                }
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        if cmd[:2] == ["docker", "logs"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="INFO booted\nERROR database connection Timeout\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("monitors.docker_logs.subprocess.run", fake_subprocess_run)

    monitor = DockerLogsMonitor({"enabled": True, "log_tail_lines": 50})
    results = monitor.run()
    assert len(results) == 1
    assert results[0].details["source"] == "docker-cli"
    assert results[0].status == CheckStatus.WARNING
    assert results[0].severity == Severity.P3_MEDIUM
    assert results[0].details["matched_log_count"] == 1
