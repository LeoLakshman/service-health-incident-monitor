"""Docker container state and log-triage monitor (Docker SDK with CLI fallback)."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

import docker
from docker.errors import DockerException

from core.models import CheckResult, CheckStatus, Severity


DEFAULT_PATTERNS = [
    r"\bERROR\b",
    r"\bCRITICAL\b",
    r"\bFATAL\b",
    r"Timeout|timed out",
    r"Traceback \(most recent call last\)",
    r"OOMKilled|OutOfMemoryError",
]


class DockerLogsMonitor:
    """Inspects Docker container lifecycle states and scans recent logs with regex rules."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.tail_lines = int(config.get("log_tail_lines", 100))
        self.target_containers = set(config.get("containers") or [])
        raw_patterns = config.get("error_patterns") or DEFAULT_PATTERNS
        self.compiled_patterns = [re.compile(pattern) for pattern in raw_patterns]

    def run(self) -> list[CheckResult]:
        """Inspect containers using Docker SDK first, falling back to Docker CLI."""
        if not self.config.get("enabled", True):
            return []

        try:
            return self._run_via_sdk()
        except (DockerException, OSError, Exception) as sdk_exc:  # noqa: BLE001
            try:
                return self._run_via_cli()
            except (OSError, subprocess.SubprocessError, ValueError) as cli_exc:
                return [
                    CheckResult(
                        check_id="docker:daemon",
                        category="docker",
                        target="Docker Engine",
                        status=CheckStatus.UNKNOWN,
                        severity=Severity.P3_MEDIUM,
                        summary=f"Docker inspection unavailable (SDK: {sdk_exc}; CLI: {cli_exc})",
                        details={"sdk_error": str(sdk_exc), "cli_error": str(cli_exc)},
                        runbook_steps=[
                            "Verify Docker daemon is running (`docker info`).",
                            "Ensure user has permissions to access `/var/run/docker.sock`.",
                        ],
                    )
                ]

    def _run_via_sdk(self) -> list[CheckResult]:
        client = docker.from_env()
        try:
            containers = client.containers.list(all=True)
            results: list[CheckResult] = []
            for container in containers:
                name = container.name
                if self.target_containers and name not in self.target_containers:
                    continue

                attrs = container.attrs or {}
                state_obj = attrs.get("State", {})
                status_str = str(state_obj.get("Status", container.status)).lower()
                oom_killed = bool(state_obj.get("OOMKilled", False))
                exit_code = state_obj.get("ExitCode", 0)
                health_status = (state_obj.get("Health") or {}).get("Status")
                restart_count = int(attrs.get("RestartCount", 0))

                raw_logs = container.logs(tail=self.tail_lines).decode("utf-8", errors="replace")
                results.append(
                    self._evaluate_container(
                        name=name,
                        status_str=status_str,
                        oom_killed=oom_killed,
                        exit_code=exit_code,
                        health_status=health_status,
                        restart_count=restart_count,
                        log_text=raw_logs,
                        source="docker-sdk",
                    )
                )
            return results
        finally:
            client.close()

    def _run_via_cli(self) -> list[CheckResult]:
        ps_proc = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        names = [line.strip() for line in ps_proc.stdout.splitlines() if line.strip()]
        results: list[CheckResult] = []

        for name in names:
            if self.target_containers and name not in self.target_containers:
                continue

            inspect_proc = subprocess.run(
                ["docker", "inspect", name],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            inspect_data = json.loads(inspect_proc.stdout)[0]
            state_obj = inspect_data.get("State", {})
            status_str = str(state_obj.get("Status", "unknown")).lower()
            oom_killed = bool(state_obj.get("OOMKilled", False))
            exit_code = state_obj.get("ExitCode", 0)
            health_status = (state_obj.get("Health") or {}).get("Status")
            restart_count = int(inspect_data.get("RestartCount", 0))

            logs_proc = subprocess.run(
                ["docker", "logs", "--tail", str(self.tail_lines), name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            log_text = (logs_proc.stdout or "") + "\n" + (logs_proc.stderr or "")
            results.append(
                self._evaluate_container(
                    name=name,
                    status_str=status_str,
                    oom_killed=oom_killed,
                    exit_code=exit_code,
                    health_status=health_status,
                    restart_count=restart_count,
                    log_text=log_text,
                    source="docker-cli",
                )
            )
        return results

    def _scan_logs(self, log_text: str) -> list[str]:
        """Return deduplicated matching log lines for configured error/timeout/stacktrace patterns."""
        matches: list[str] = []
        for line in log_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if any(pattern.search(stripped) for pattern in self.compiled_patterns):
                matches.append(stripped)
        return matches

    def _evaluate_container(
        self,
        *,
        name: str,
        status_str: str,
        oom_killed: bool,
        exit_code: int,
        health_status: str | None,
        restart_count: int,
        log_text: str,
        source: str,
    ) -> CheckResult:
        matched_lines = self._scan_logs(log_text)
        unhealthy_states = {"exited", "restarting", "dead", "paused"}

        reasons: list[str] = []
        status = CheckStatus.OK
        severity = Severity.NONE

        if oom_killed:
            reasons.append("OOMKilled=true")
            status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL

        if status_str in unhealthy_states:
            reasons.append(f"state={status_str} (exit_code={exit_code})")
            status = CheckStatus.CRITICAL
            severity = Severity.P1_CRITICAL

        if health_status == "unhealthy":
            reasons.append("health=unhealthy")
            status = CheckStatus.CRITICAL
            if severity != Severity.P1_CRITICAL:
                severity = Severity.P2_HIGH

        if matched_lines:
            reasons.append(f"{len(matched_lines)} error/timeout log match(es)")
            if status == CheckStatus.OK:
                has_critical_term = any(
                    re.search(r"\b(CRITICAL|FATAL)\b|OOMKilled|Traceback", line)
                    for line in matched_lines
                )
                if has_critical_term:
                    status, severity = CheckStatus.CRITICAL, Severity.P2_HIGH
                else:
                    status, severity = CheckStatus.WARNING, Severity.P3_MEDIUM

        summary = (
            f"Container '{name}' issue: {', '.join(reasons)}"
            if reasons
            else f"Container '{name}' is {status_str} with 0 error log matches"
        )

        return CheckResult(
            check_id=f"docker:{name}",
            category="docker",
            target=f"Container {name}",
            status=status,
            severity=severity,
            summary=summary,
            details={
                "container": name,
                "state": status_str,
                "oom_killed": oom_killed,
                "exit_code": exit_code,
                "health_status": health_status,
                "restart_count": restart_count,
                "matched_log_count": len(matched_lines),
                "sample_log_matches": matched_lines[-5:],
                "source": source,
            },
            runbook_steps=[
                f"Inspect container events & OOM status (`docker inspect {name} --format '{{{{json .State}}}}'`).",
                f"Tail full logs (`docker logs --tail 200 {name}`).",
                "Check container memory/CPU limits and upstream dependency connectivity.",
            ]
            if status != CheckStatus.OK
            else [],
        )
