"""Cross-platform host diagnostics monitor (CPU, memory, disk, inodes, and services)."""

from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
from abc import ABC, abstractmethod
from typing import Any

import psutil

from core.models import CheckResult, CheckStatus, Severity


def _run_cmd(cmd: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
    """Execute a system diagnostic command safely without raising on non-zero exit."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def parse_df_output(output: str) -> dict[str, Any] | None:
    """Parse standard POSIX `df -h` or `df -i` output (GNU and BSD formats)."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        return None

    header = lines[0].lower()
    is_inode = "iuse" in header or "inodes" in header
    # Handle wrapped lines in df output by joining remaining lines into tokens
    data_tokens = " ".join(lines[1:]).split()
    pct_tokens = [tok for tok in data_tokens if tok.endswith("%")]
    if not pct_tokens:
        return None

    # BSD `df -i` includes both Capacity (%) and %iused (%); take the last % for inode checks
    pct_token = pct_tokens[-1] if is_inode else pct_tokens[0]

    try:
        use_pct = float(pct_token.rstrip("%"))
    except ValueError:
        return None

    return {
        "filesystem": data_tokens[0] if data_tokens else "unknown",
        "use_pct": use_pct,
        "mount": data_tokens[-1] if data_tokens else "/",
        "is_inode": is_inode,
        "raw": lines[-1],
    }


class HostPlatformAdapter(ABC):
    """Platform-specific adapter interface for inode and system service checks."""

    platform_name: str = "generic"

    @abstractmethod
    def check_inodes(self, path: str) -> dict[str, Any]:
        """Collect inode utilization metrics for the given filesystem path."""

    @abstractmethod
    def check_service(self, service_name: str) -> tuple[bool, str]:
        """Return (is_active, detail_message) for a named OS service."""

    def collect_df_human(self, path: str) -> dict[str, Any] | None:
        """Run `df -h <path>` on POSIX hosts to capture human-readable filesystem stats."""
        try:
            proc = _run_cmd(["df", "-h", path])
            if proc.returncode == 0:
                return parse_df_output(proc.stdout)
        except OSError:
            return None
        return None


class LinuxHostAdapter(HostPlatformAdapter):
    """Linux host adapter using `df -i`, `statvfs`, and `systemctl`."""

    platform_name = "linux"

    def check_inodes(self, path: str) -> dict[str, Any]:
        try:
            proc = _run_cmd(["df", "-i", path])
            if proc.returncode == 0:
                parsed = parse_df_output(proc.stdout)
                if parsed is not None:
                    return {
                        "supported": True,
                        "use_pct": parsed["use_pct"],
                        "source": "df -i",
                        "raw": parsed["raw"],
                    }
        except OSError:
            pass

        # Fallback to os.statvfs
        if hasattr(os, "statvfs"):
            vfs = os.statvfs(path)
            if vfs.f_files > 0:
                used = vfs.f_files - vfs.f_favail
                use_pct = round((used / vfs.f_files) * 100.0, 2)
                return {
                    "supported": True,
                    "use_pct": use_pct,
                    "total_inodes": vfs.f_files,
                    "free_inodes": vfs.f_favail,
                    "source": "statvfs",
                }
        return {"supported": False, "reason": "Inode statistics unavailable"}

    def check_service(self, service_name: str) -> tuple[bool, str]:
        try:
            proc = _run_cmd(["systemctl", "is-active", service_name])
            state = proc.stdout.strip() or proc.stderr.strip()
            if proc.returncode == 0 and state == "active":
                return True, f"systemd unit '{service_name}' is active"
            if state in {"inactive", "failed", "activating", "deactivating"}:
                return False, f"systemd unit '{service_name}' state is '{state}'"
        except OSError:
            pass

        # Fallback: process table scan when running in containers without systemd
        for proc_info in psutil.process_iter(attrs=["name", "cmdline"]):
            name = (proc_info.info.get("name") or "").lower()
            cmdline = " ".join(proc_info.info.get("cmdline") or []).lower()
            if service_name.lower() in name or service_name.lower() in cmdline:
                return True, f"Process matching '{service_name}' is running"
        return False, f"Service '{service_name}' is not active"


class WindowsHostAdapter(HostPlatformAdapter):
    """Windows host adapter using `psutil.win_service_get` and `sc query`."""

    platform_name = "windows"

    def collect_df_human(self, path: str) -> dict[str, Any] | None:
        return None

    def check_inodes(self, path: str) -> dict[str, Any]:
        return {
            "supported": False,
            "reason": "NTFS allocates MFT records dynamically; POSIX inode limits do not apply",
        }

    def check_service(self, service_name: str) -> tuple[bool, str]:
        if hasattr(psutil, "win_service_get"):
            try:
                svc = psutil.win_service_get(service_name)
                status = svc.status()
                if status == "running":
                    return True, f"Windows service '{service_name}' is running"
                return False, f"Windows service '{service_name}' status is '{status}'"
            except Exception as exc:  # noqa: BLE001
                return False, f"Windows service '{service_name}' lookup failed: {exc}"

        try:
            proc = _run_cmd(["sc", "query", service_name])
            if proc.returncode == 0 and "RUNNING" in proc.stdout:
                return True, f"Windows service '{service_name}' is RUNNING"
            return False, f"Windows service '{service_name}' is not running"
        except OSError as exc:
            return False, f"Failed to query Windows service '{service_name}': {exc}"


class DarwinHostAdapter(HostPlatformAdapter):
    """macOS host adapter using `df -i` and `launchctl` / process lookup."""

    platform_name = "darwin"

    def check_inodes(self, path: str) -> dict[str, Any]:
        try:
            proc = _run_cmd(["df", "-i", path])
            if proc.returncode == 0:
                parsed = parse_df_output(proc.stdout)
                if parsed is not None:
                    return {
                        "supported": True,
                        "use_pct": parsed["use_pct"],
                        "source": "df -i",
                        "raw": parsed["raw"],
                    }
        except OSError:
            pass
        return {"supported": False, "reason": "Unable to read macOS inode metrics"}

    def check_service(self, service_name: str) -> tuple[bool, str]:
        try:
            proc = _run_cmd(["launchctl", "list", service_name])
            if proc.returncode == 0:
                return True, f"launchd service '{service_name}' is loaded"
        except OSError:
            pass

        for proc_info in psutil.process_iter(attrs=["name", "cmdline"]):
            name = (proc_info.info.get("name") or "").lower()
            cmdline = " ".join(proc_info.info.get("cmdline") or []).lower()
            if service_name.lower() in name or service_name.lower() in cmdline:
                return True, f"Process matching '{service_name}' is running"
        return False, f"Service '{service_name}' is not active"


def get_host_adapter(system_name: str | None = None) -> HostPlatformAdapter:
    """Return the appropriate HostPlatformAdapter for the detected OS."""
    os_name = (system_name or platform.system()).lower()
    if os_name == "linux":
        return LinuxHostAdapter()
    if os_name == "windows":
        return WindowsHostAdapter()
    if os_name == "darwin":
        return DarwinHostAdapter()
    return LinuxHostAdapter()


class HostHealthMonitor:
    """Collects cross-platform CPU, memory, disk, inode, and service health checks."""

    def __init__(self, config: dict[str, Any], adapter: HostPlatformAdapter | None = None) -> None:
        self.config = config
        self.adapter = adapter or get_host_adapter()
        self.hostname = socket.gethostname()

    def run(self) -> list[CheckResult]:
        """Execute all configured host diagnostic checks."""
        if not self.config.get("enabled", True):
            return []

        results: list[CheckResult] = []
        results.append(self._check_cpu())
        results.append(self._check_memory())

        for path in self.config.get("disk_paths", ["/"]):
            results.append(self._check_disk(path))
            inode_result = self._check_inodes(path)
            if inode_result is not None:
                results.append(inode_result)

        services_by_os = self.config.get("services", {})
        platform_services = services_by_os.get(self.adapter.platform_name, [])
        for svc in platform_services:
            results.append(self._check_service(svc))

        return results

    def _check_cpu(self) -> CheckResult:
        warn_pct = float(self.config.get("cpu_warn_pct", 80.0))
        crit_pct = float(self.config.get("cpu_crit_pct", 95.0))
        cpu_pct = float(psutil.cpu_percent(interval=0.2))
        load_avg = os.getloadavg() if hasattr(os, "getloadavg") else None

        if cpu_pct >= crit_pct:
            status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL
        elif cpu_pct >= warn_pct:
            status, severity = CheckStatus.WARNING, Severity.P3_MEDIUM
        else:
            status, severity = CheckStatus.OK, Severity.NONE

        return CheckResult(
            check_id=f"host:{self.hostname}:cpu",
            category="host",
            target=f"{self.hostname} CPU",
            status=status,
            severity=severity,
            summary=f"CPU utilization at {cpu_pct:.1f}% (warn={warn_pct}%, crit={crit_pct}%)",
            details={
                "hostname": self.hostname,
                "platform": self.adapter.platform_name,
                "cpu_percent": cpu_pct,
                "cpu_count": psutil.cpu_count(logical=True),
                "load_avg": list(load_avg) if load_avg else None,
            },
            runbook_steps=[
                "Run `top -H` or `htop` (or Task Manager on Windows) to identify top CPU consumers.",
                "Inspect recent deployments or runaway worker threads.",
                "Capture thread dumps (`pstack` / `py-spy` / `jstack`) before restarting impacted workers.",
            ]
            if status != CheckStatus.OK
            else [],
        )

    def _check_memory(self) -> CheckResult:
        warn_pct = float(self.config.get("mem_warn_pct", 85.0))
        crit_pct = float(self.config.get("mem_crit_pct", 95.0))
        mem = psutil.virtual_memory()
        mem_pct = float(mem.percent)

        if mem_pct >= crit_pct:
            status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL
        elif mem_pct >= warn_pct:
            status, severity = CheckStatus.WARNING, Severity.P2_HIGH
        else:
            status, severity = CheckStatus.OK, Severity.NONE

        total_gb = round(mem.total / (1024**3), 2)
        avail_gb = round(mem.available / (1024**3), 2)

        return CheckResult(
            check_id=f"host:{self.hostname}:memory",
            category="host",
            target=f"{self.hostname} Memory",
            status=status,
            severity=severity,
            summary=f"Memory usage at {mem_pct:.1f}% ({avail_gb} GiB free / {total_gb} GiB total)",
            details={
                "hostname": self.hostname,
                "mem_percent": mem_pct,
                "total_gb": total_gb,
                "available_gb": avail_gb,
            },
            runbook_steps=[
                "Sort processes by RSS (`ps aux --sort=-%mem | head -n 15`).",
                "Check `dmesg -T | grep -i oom` for recent kernel OOM killer invocations.",
                "Review container memory limits and heap sizing before scaling or restarting.",
            ]
            if status != CheckStatus.OK
            else [],
        )

    def _check_disk(self, path: str) -> CheckResult:
        warn_pct = float(self.config.get("disk_warn_pct", 80.0))
        crit_pct = float(self.config.get("disk_crit_pct", 90.0))

        try:
            usage = psutil.disk_usage(path)
        except OSError as exc:
            return CheckResult(
                check_id=f"host:{self.hostname}:disk:{path}",
                category="host",
                target=f"{self.hostname} Disk ({path})",
                status=CheckStatus.UNKNOWN,
                severity=Severity.P3_MEDIUM,
                summary=f"Failed to inspect disk usage for '{path}': {exc}",
                details={"path": path, "error": str(exc)},
                runbook_steps=[f"Verify mount point '{path}' is mounted and accessible (`mount | grep {path}`)."],
            )

        used_pct = float(usage.percent)
        df_info = self.adapter.collect_df_human(path)
        if used_pct >= crit_pct:
            status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL
        elif used_pct >= warn_pct:
            status, severity = CheckStatus.WARNING, Severity.P2_HIGH
        else:
            status, severity = CheckStatus.OK, Severity.NONE

        free_gb = round(usage.free / (1024**3), 2)
        total_gb = round(usage.total / (1024**3), 2)

        return CheckResult(
            check_id=f"host:{self.hostname}:disk:{path}",
            category="host",
            target=f"{self.hostname} Disk ({path})",
            status=status,
            severity=severity,
            summary=f"Disk '{path}' at {used_pct:.1f}% ({free_gb} GiB free / {total_gb} GiB total)",
            details={
                "hostname": self.hostname,
                "path": path,
                "used_percent": used_pct,
                "free_gb": free_gb,
                "total_gb": total_gb,
                "df_human": df_info,
            },
            runbook_steps=[
                f"Locate largest directories under '{path}' (`du -xh --max-depth=2 {path} | sort -hr | head -n 20`).",
                "Check for unlinked open files holding disk space (`lsof +L1`).",
                "Rotate/prune stale logs in `/var/log` or run `docker system prune` if safe.",
            ]
            if status != CheckStatus.OK
            else [],
        )

    def _check_inodes(self, path: str) -> CheckResult | None:
        warn_pct = float(self.config.get("inode_warn_pct", 80.0))
        crit_pct = float(self.config.get("inode_crit_pct", 90.0))
        inode_info = self.adapter.check_inodes(path)

        if not inode_info.get("supported"):
            return CheckResult(
                check_id=f"host:{self.hostname}:inodes:{path}",
                category="host",
                target=f"{self.hostname} Inodes ({path})",
                status=CheckStatus.OK,
                severity=Severity.NONE,
                summary=inode_info.get("reason", "Inode check skipped on this platform"),
                details={"path": path, **inode_info},
            )

        use_pct = float(inode_info["use_pct"])
        if use_pct >= crit_pct:
            status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL
        elif use_pct >= warn_pct:
            status, severity = CheckStatus.WARNING, Severity.P2_HIGH
        else:
            status, severity = CheckStatus.OK, Severity.NONE

        return CheckResult(
            check_id=f"host:{self.hostname}:inodes:{path}",
            category="host",
            target=f"{self.hostname} Inodes ({path})",
            status=status,
            severity=severity,
            summary=f"Inode usage on '{path}' at {use_pct:.1f}% (warn={warn_pct}%, crit={crit_pct}%)",
            details={"hostname": self.hostname, "path": path, **inode_info},
            runbook_steps=[
                f"Identify directories with excessive small files (`find {path} -xdev -printf '%h\\n' | sort | uniq -c | sort -rn | head`).",
                "Clean stale session, spool, or temp files in `/tmp` or `/var/spool`.",
            ]
            if status != CheckStatus.OK
            else [],
        )

    def _check_service(self, service_name: str) -> CheckResult:
        is_active, detail = self.adapter.check_service(service_name)
        if is_active:
            status, severity = CheckStatus.OK, Severity.NONE
        else:
            status, severity = CheckStatus.CRITICAL, Severity.P2_HIGH

        return CheckResult(
            check_id=f"host:{self.hostname}:service:{service_name}",
            category="host",
            target=f"{self.hostname} Service ({service_name})",
            status=status,
            severity=severity,
            summary=detail,
            details={
                "hostname": self.hostname,
                "platform": self.adapter.platform_name,
                "service": service_name,
                "active": is_active,
            },
            runbook_steps=[
                f"Inspect service logs (`journalctl -u {service_name} -n 100 --no-pager` on Linux or Event Viewer on Windows).",
                f"Verify unit/service configuration and restart (`systemctl restart {service_name}`).",
            ]
            if not is_active
            else [],
        )
