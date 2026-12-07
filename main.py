"""CLI entrypoint for the Cross-Platform Service Health & Incident Monitor."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from alerting.jira_client import JiraAlertClient
from core.config import MonitorConfig, load_config
from core.models import CheckResult, CheckStatus, utc_now_iso
from monitors.docker_logs import DockerLogsMonitor
from monitors.host_health import HostHealthMonitor
from monitors.network_ssl import NetworkSSLMonitor

console = Console()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI flags for monitoring configuration, dry-run mode, and loop interval."""
    parser = argparse.ArgumentParser(
        prog="service-health-incident-monitor",
        description="Tier 2/3 infrastructure monitoring and automated JIRA incident triage CLI.",
    )
    parser.add_argument(
        "--config",
        default="config/targets.yaml",
        help="Path to YAML targets configuration file (default: config/targets.yaml)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run JIRA alerting in mock/dry-run mode without calling live JIRA APIs.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Execute a single monitoring cycle and exit.",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Polling interval in seconds when running continuously (default: 60).",
    )
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Python logger verbosity level (default: WARNING).",
    )
    return parser.parse_args(argv)


def execute_checks(cfg: MonitorConfig) -> list[CheckResult]:
    """Run all configured host, network/SSL, and Docker monitors."""
    results: list[CheckResult] = []
    results.extend(HostHealthMonitor(cfg.host).run())
    results.extend(NetworkSSLMonitor(cfg.network).run())
    results.extend(DockerLogsMonitor(cfg.docker).run())
    return results


def export_report(
    report_path: str | Path,
    environment: str,
    results: list[CheckResult],
    alert_actions: list[dict[str, Any]],
) -> Path:
    """Write structured JSON health report to disk."""
    path = Path(report_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    counts = {
        "total": len(results),
        "ok": sum(1 for r in results if r.status == CheckStatus.OK),
        "warning": sum(1 for r in results if r.status == CheckStatus.WARNING),
        "critical": sum(1 for r in results if r.status == CheckStatus.CRITICAL),
        "unknown": sum(1 for r in results if r.status == CheckStatus.UNKNOWN),
    }

    payload = {
        "generated_at": utc_now_iso(),
        "environment": environment,
        "summary": counts,
        "checks": [r.to_dict() for r in results],
        "alert_actions": alert_actions,
    }
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return path


def render_dashboard(
    results: list[CheckResult],
    alert_actions: list[dict[str, Any]],
    report_path: Path,
    dry_run: bool,
    environment: str,
) -> None:
    """Render Rich terminal diagnostics table and alerting summary."""
    table = Table(
        title=f"Service Health & Incident Monitor ({environment})",
        show_lines=False,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("Category", style="bold", no_wrap=True)
    table.add_column("Target", ratio=1)
    table.add_column("Status", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Summary", ratio=2)

    status_styles = {
        CheckStatus.OK: "[bold green]OK[/bold green]",
        CheckStatus.WARNING: "[bold yellow]WARNING[/bold yellow]",
        CheckStatus.CRITICAL: "[bold red]CRITICAL[/bold red]",
        CheckStatus.UNKNOWN: "[bold magenta]UNKNOWN[/bold magenta]",
    }

    for item in results:
        table.add_row(
            item.category.upper(),
            item.target,
            status_styles.get(item.status, item.status.value),
            item.severity.value,
            item.summary,
        )

    console.print(table)

    ok_count = sum(1 for r in results if r.status == CheckStatus.OK)
    warn_count = sum(1 for r in results if r.status == CheckStatus.WARNING)
    crit_count = sum(1 for r in results if r.status == CheckStatus.CRITICAL)
    unk_count = sum(1 for r in results if r.status == CheckStatus.UNKNOWN)

    mode_label = "DRY-RUN (Mock JIRA)" if dry_run else "LIVE JIRA API"
    summary_lines = [
        f"Checks: {len(results)} total | [green]{ok_count} OK[/green] | "
        f"[yellow]{warn_count} WARNING[/yellow] | [red]{crit_count} CRITICAL[/red] | "
        f"[magenta]{unk_count} UNKNOWN[/magenta]",
        f"Alerting Mode: [bold]{mode_label}[/bold] | Report: [cyan]{report_path}[/cyan]",
    ]

    if alert_actions:
        summary_lines.append("")
        summary_lines.append("[bold]JIRA Triage Actions:[/bold]")
        for act in alert_actions:
            action_name = act["action"].upper()
            ticket = act["ticket_key"]
            fp = act["fingerprint"]
            if act["action"] == "suppressed":
                summary_lines.append(
                    f"  - [dim]{action_name}[/dim] {ticket} ({fp}) | "
                    f"cooldown remaining: {act['cooldown_remaining_s']}s "
                    f"(occurrences={act['occurrence_count']})"
                )
            else:
                summary_lines.append(
                    f"  - [bold]{action_name}[/bold] {ticket} ({fp}) [{act.get('severity', '')}]"
                )
    else:
        summary_lines.append("JIRA Triage Actions: No active incidents or state transitions.")

    console.print(Panel("\n".join(summary_lines), title="Triage Summary", border_style="blue"))

    if dry_run:
        emitted = [a for a in alert_actions if a["action"] in {"created", "updated"} and "payload" in a]
        if emitted:
            preview = {
                act["ticket_key"]: act["payload"]
                for act in emitted[:2]
            }
            console.print(
                Panel(
                    json.dumps(preview, indent=2),
                    title="Dry-Run JIRA Payload Preview (first 2 actions)",
                    border_style="yellow",
                )
            )


def run_cycle(config_path: str | Path, *, dry_run: bool = False) -> tuple[list[CheckResult], list[dict[str, Any]]]:
    """Execute one end-to-end monitoring, alerting, and reporting cycle."""
    cfg = load_config(config_path)
    results = execute_checks(cfg)
    jira_client = JiraAlertClient(
        cfg.alerting,
        dry_run=dry_run,
        environment=cfg.environment,
    )
    alert_actions = jira_client.process_results(results)
    report_path = export_report(
        cfg.alerting.get("report_file", "reports/latest_health.json"),
        cfg.environment,
        results,
        alert_actions,
    )
    render_dashboard(
        results,
        alert_actions,
        report_path,
        dry_run=jira_client.dry_run,
        environment=cfg.environment,
    )
    return results, alert_actions


def main(argv: list[str] | None = None) -> int:
    """CLI main entrypoint."""
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        if args.once:
            run_cycle(args.config, dry_run=args.dry_run)
            return 0

        while True:
            run_cycle(args.config, dry_run=args.dry_run)
            console.print(f"[dim]Sleeping {args.interval}s before next check cycle (Ctrl+C to stop)...[/dim]")
            time.sleep(max(1, args.interval))
    except FileNotFoundError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitor stopped by user.[/yellow]")
        return 0


if __name__ == "__main__":
    sys.exit(main())
