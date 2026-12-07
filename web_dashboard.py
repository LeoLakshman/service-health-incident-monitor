"""Lightweight HTTP dashboard wrapping the Service Health & Incident Monitor for live Render visualization."""

from __future__ import annotations

import json
import os
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from alerting.jira_client import JiraAlertClient
from core.config import load_config
from core.models import CheckResult, CheckStatus, Severity
from main import execute_checks, export_report

SCAN_LOCK = threading.Lock()

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Service Health &amp; Incident Triage Monitor</title>
  <style>
    :root { --bg:#0b1120; --surface:#111827; --border:#1f2937; --text:#f3f4f6; --muted:#9ca3af; --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; --accent:#38bdf8; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
    .wrap { max-width:1120px; margin:0 auto; padding:2rem 1.25rem; }
    header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:1rem; margin-bottom:1.5rem; }
    h1 { margin:0; font-size:1.65rem; }
    .sub { color:var(--muted); margin:0.2rem 0 0; font-size:0.92rem; }
    .btns { display:flex; gap:0.65rem; flex-wrap:wrap; }
    button { background:#0284c7; color:#fff; border:none; border-radius:8px; padding:0.55rem 1rem; font-weight:600; cursor:pointer; }
    button:hover { background:#0369a1; }
    button.warn-btn { background:#b45309; }
    button.warn-btn:hover { background:#92400e; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:1rem; margin-bottom:1.5rem; }
    .card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1rem; }
    .lbl { font-size:0.76rem; color:var(--muted); text-transform:uppercase; font-weight:700; }
    .val { font-size:1.55rem; font-weight:700; margin-top:0.2rem; }
    table { width:100%; border-collapse:collapse; font-size:0.9rem; }
    th, td { text-align:left; padding:0.7rem 0.6rem; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-size:0.78rem; text-transform:uppercase; }
    .pill { display:inline-block; padding:0.15rem 0.55rem; border-radius:999px; font-weight:700; font-size:0.76rem; }
    .OK { background:#14532d; color:#86efac; }
    .WARNING { background:#78350f; color:#fde68a; }
    .CRITICAL { background:#7f1d1d; color:#fecaca; }
    .UNKNOWN { background:#3b0764; color:#e9d5ff; }
    pre { background:#030712; border:1px solid var(--border); border-radius:8px; padding:1rem; overflow-x:auto; font-size:0.82rem; max-height:360px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Service Health &amp; Incident Triage Monitor</h1>
        <p class="sub">Cross-Platform Host Diagnostics, Network/SSL Probes &amp; SLA-Aware JIRA Deduplication (Dry-Run Live Demo)</p>
      </div>
      <div class="btns">
        <button onclick="runScan(false)">Run Live Health Scan</button>
        <button class="warn-btn" onclick="runScan(true)">Simulate P1 Incident + JIRA Triage</button>
      </div>
    </header>

    <div class="grid">
      <div class="card"><div class="lbl">Total Checks</div><div class="val" id="m-total">-</div></div>
      <div class="card"><div class="lbl">OK</div><div class="val" style="color:var(--ok)" id="m-ok">-</div></div>
      <div class="card"><div class="lbl">Warning</div><div class="val" style="color:var(--warn)" id="m-warn">-</div></div>
      <div class="card"><div class="lbl">Critical</div><div class="val" style="color:var(--crit)" id="m-crit">-</div></div>
      <div class="card"><div class="lbl">Last Scan (UTC)</div><div class="val" style="font-size:0.95rem" id="m-time">-</div></div>
    </div>

    <div class="card" style="margin-bottom:1.5rem; overflow-x:auto;">
      <div class="lbl" style="margin-bottom:0.75rem;">Diagnostics Results</div>
      <table>
        <thead>
          <tr><th>Category</th><th>Target</th><th>Status</th><th>Severity</th><th>Summary</th></tr>
        </thead>
        <tbody id="checks-body">
          <tr><td colspan="5" style="color:var(--muted)">Loading diagnostics...</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="lbl" style="margin-bottom:0.5rem;">JIRA Alerting Actions &amp; Incident Cache (Dry-Run ADF Payloads)</div>
      <pre id="jira-out">No incidents triggered yet. Click "Simulate P1 Incident + JIRA Triage" twice to observe CREATED -> SUPPRESSED cooldown deduplication.</pre>
    </div>
  </div>
  <script>
    function renderReport(data) {
      const s = data.summary || {};
      document.getElementById('m-total').textContent = s.total ?? 0;
      document.getElementById('m-ok').textContent = s.ok ?? 0;
      document.getElementById('m-warn').textContent = s.warning ?? 0;
      document.getElementById('m-crit').textContent = s.critical ?? 0;
      document.getElementById('m-time').textContent = (data.generated_at || '').replace('T', ' ').slice(0, 19) + 'Z';

      const tbody = document.getElementById('checks-body');
      tbody.innerHTML = (data.checks || []).map(c => `
        <tr>
          <td><strong>${c.category.toUpperCase()}</strong></td>
          <td>${c.target}</td>
          <td><span class="pill ${c.status}">${c.status}</span></td>
          <td>${c.severity}</td>
          <td>${c.summary}</td>
        </tr>
      `).join('');

      document.getElementById('jira-out').textContent = JSON.stringify({
        alert_actions: data.alert_actions || [],
        incident_cache: data.incident_cache || {}
      }, null, 2);
    }

    async function loadReport() {
      const res = await fetch('/api/report');
      renderReport(await res.json());
    }

    async function runScan(simulate) {
      const res = await fetch(`/api/scan?simulate=${simulate ? '1' : '0'}`, { method: 'POST' });
      renderReport(await res.json());
    }

    loadReport();
  </script>
</body>
</html>"""


def execute_dashboard_scan(config_path: str | Path, *, simulate_incident: bool = False) -> dict[str, Any]:
    """Run monitors in dry-run mode and return full report + incident cache payload."""
    with SCAN_LOCK:
        cfg = load_config(config_path)
        results: list[CheckResult] = execute_checks(cfg)

        if simulate_incident:
            results.append(
                CheckResult(
                    check_id="ssl:payments-prod.internal:443",
                    category="ssl",
                    target="TLS payments-prod.internal:443 (Simulated)",
                    status=CheckStatus.CRITICAL,
                    severity=Severity.P1_CRITICAL,
                    summary="TLS certificate expires in 3.0 days (crit < 7 days)",
                    details={"host": "payments-prod.internal", "port": 443, "days_remaining": 3.0},
                    runbook_steps=[
                        "Inspect certificate chain (`openssl s_client -connect payments-prod.internal:443`).",
                        "Trigger ACME / certbot certificate renewal and reload ingress.",
                    ],
                )
            )

        jira_client = JiraAlertClient(cfg.alerting, dry_run=True, environment=cfg.environment)
        alert_actions = jira_client.process_results(results)
        report_path = export_report(
            cfg.alerting.get("report_file", "reports/latest_health.json"),
            cfg.environment,
            results,
            alert_actions,
        )

        report_data = json.loads(report_path.read_text(encoding="utf-8"))
        state_file = Path(cfg.alerting.get("state_file", "state/incident_cache.json"))
        if state_file.exists():
            report_data["incident_cache"] = json.loads(state_file.read_text(encoding="utf-8"))
        else:
            report_data["incident_cache"] = {}
        return report_data


def make_handler(config_path: str | Path):
    """Create an HTTP request handler bound to a specific targets YAML path."""

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/healthz":
                self._send_json(HTTPStatus.OK, {"status": "ok"})
                return

            if parsed.path == "/":
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/report":
                cfg = load_config(config_path)
                report_file = Path(cfg.alerting.get("report_file", "reports/latest_health.json"))
                if not report_file.exists():
                    data = execute_dashboard_scan(config_path, simulate_incident=False)
                else:
                    data = json.loads(report_file.read_text(encoding="utf-8"))
                    state_file = Path(cfg.alerting.get("state_file", "state/incident_cache.json"))
                    data["incident_cache"] = (
                        json.loads(state_file.read_text(encoding="utf-8"))
                        if state_file.exists()
                        else {}
                    )
                self._send_json(HTTPStatus.OK, data)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/scan":
                qs = parse_qs(parsed.query)
                simulate = qs.get("simulate", ["0"])[0] in {"1", "true", "yes"}
                data = execute_dashboard_scan(config_path, simulate_incident=simulate)
                self._send_json(HTTPStatus.OK, data)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return DashboardHandler


def main() -> None:
    port = int(os.getenv("PORT", "8080"))
    config_path = os.getenv("CONFIG_PATH", "config/targets.render.yaml")
    if not Path(config_path).exists():
        config_path = "config/targets.yaml"

    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(config_path))
    print(f"Service Health Web Dashboard listening on http://0.0.0.0:{port} (config={config_path})")
    server.serve_forever()


if __name__ == "__main__":
    main()
