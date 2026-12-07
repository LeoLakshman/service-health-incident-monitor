"""Unit tests for cross-platform host diagnostics."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

from core.models import CheckStatus, Severity
from monitors.host_health import (
    HostHealthMonitor,
    LinuxHostAdapter,
    WindowsHostAdapter,
    parse_df_output,
)


def test_parse_df_output_gnu_and_bsd():
    gnu_df_h = (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        50G   46G  4.0G  92% /\n"
    )
    parsed_h = parse_df_output(gnu_df_h)
    assert parsed_h is not None
    assert parsed_h["use_pct"] == 92.0
    assert parsed_h["is_inode"] is False

    bsd_df_i = (
        "Filesystem 512-blocks Used Avail Capacity iused ifree %iused Mounted on\n"
        "/dev/disk3s1 1942700360 22000 1942678360 1% 450000 50000 90% /\n"
    )
    parsed_i = parse_df_output(bsd_df_i)
    assert parsed_i is not None
    assert parsed_i["use_pct"] == 90.0


def test_high_disk_and_memory_triggers_critical(monkeypatch):
    monkeypatch.setattr("monitors.host_health.psutil.cpu_percent", lambda interval=0.2: 22.5)
    monkeypatch.setattr(
        "monitors.host_health.psutil.virtual_memory",
        lambda: SimpleNamespace(percent=96.4, total=16 * 1024**3, available=512 * 1024**2),
    )
    monkeypatch.setattr(
        "monitors.host_health.psutil.disk_usage",
        lambda path: SimpleNamespace(percent=93.5, free=3 * 1024**3, total=100 * 1024**3),
    )

    adapter = LinuxHostAdapter()
    monkeypatch.setattr(
        adapter,
        "collect_df_human",
        lambda path: {"filesystem": "/dev/sda1", "use_pct": 93.5, "mount": path},
    )
    monkeypatch.setattr(
        adapter,
        "check_inodes",
        lambda path: {"supported": True, "use_pct": 84.0, "source": "df -i"},
    )
    monkeypatch.setattr(
        adapter,
        "check_service",
        lambda svc: (False, f"systemd unit '{svc}' state is 'failed'"),
    )

    cfg = {
        "enabled": True,
        "cpu_warn_pct": 80.0,
        "cpu_crit_pct": 95.0,
        "mem_warn_pct": 85.0,
        "mem_crit_pct": 95.0,
        "disk_warn_pct": 80.0,
        "disk_crit_pct": 90.0,
        "inode_warn_pct": 80.0,
        "inode_crit_pct": 90.0,
        "disk_paths": ["/"],
        "services": {"linux": ["nginx"]},
    }

    results = HostHealthMonitor(cfg, adapter=adapter).run()
    by_id = {r.check_id.split(":")[-1]: r for r in results}

    assert by_id["cpu"].status == CheckStatus.OK
    assert by_id["memory"].status == CheckStatus.CRITICAL
    assert by_id["memory"].severity == Severity.P1_CRITICAL

    disk_check = next(r for r in results if ":disk:" in r.check_id)
    inode_check = next(r for r in results if ":inodes:" in r.check_id)
    svc_check = next(r for r in results if ":service:" in r.check_id)

    assert disk_check.status == CheckStatus.CRITICAL
    assert disk_check.severity == Severity.P1_CRITICAL
    assert disk_check.details["df_human"]["use_pct"] == 93.5
    assert inode_check.status == CheckStatus.WARNING
    assert inode_check.severity == Severity.P2_HIGH
    assert svc_check.status == CheckStatus.CRITICAL
    assert svc_check.severity == Severity.P2_HIGH


def test_windows_adapter_service_and_inodes(monkeypatch):
    monkeypatch.setattr(
        "monitors.host_health.psutil.win_service_get",
        lambda name: SimpleNamespace(status=lambda: "running" if name == "EventLog" else "stopped"),
        raising=False,
    )

    win = WindowsHostAdapter()
    inode_info = win.check_inodes("C:\\")
    assert inode_info["supported"] is False

    ok_active, _ = win.check_service("EventLog")
    ok_stopped, msg = win.check_service("WinRM")
    assert ok_active is True
    assert ok_stopped is False
    assert "stopped" in msg


def test_linux_adapter_systemctl_parsing(monkeypatch):
    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
        if cmd[:2] == ["df", "-i"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 1000 950 50 95% /\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr("monitors.host_health._run_cmd", fake_run)
    linux = LinuxHostAdapter()
    active, _ = linux.check_service("ssh")
    inodes = linux.check_inodes("/")
    assert active is True
    assert inodes["supported"] is True
    assert inodes["use_pct"] == 95.0
