"""Unit tests for the live web dashboard server used on Render."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from web_dashboard import make_handler
from http.server import ThreadingHTTPServer


def test_web_dashboard_endpoints(tmp_path: Path, monkeypatch):
    report_file = tmp_path / "reports" / "latest_health.json"
    state_file = tmp_path / "state" / "incident_cache.json"
    cfg_file = tmp_path / "targets.yaml"
    cfg_file.write_text(
        f"""
environment: dashboard-test
host:
  enabled: true
  disk_paths: ["/"]
  services:
    linux: []
    darwin: []
    windows: []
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cfg_file))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. /healthz
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r:
            assert r.status == 200
            assert json.loads(r.read().decode()) == {"status": "ok"}

        # 2. / HTML UI
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            assert r.status == 200
            assert "Service Health &amp; Incident Triage Monitor" in r.read().decode()

        # 3. POST /api/scan?simulate=1 creates OPS-1001
        req1 = urllib.request.Request(f"http://127.0.0.1:{port}/api/scan?simulate=1", method="POST")
        with urllib.request.urlopen(req1, timeout=10) as r:
            data1 = json.loads(r.read().decode())
            assert any(a["action"] == "created" and a["ticket_key"] == "OPS-1001" for a in data1["alert_actions"])

        # 4. Second POST /api/scan?simulate=1 suppresses OPS-1001 via cooldown
        req2 = urllib.request.Request(f"http://127.0.0.1:{port}/api/scan?simulate=1", method="POST")
        with urllib.request.urlopen(req2, timeout=10) as r:
            data2 = json.loads(r.read().decode())
            assert any(a["action"] == "suppressed" and a["ticket_key"] == "OPS-1001" for a in data2["alert_actions"])
    finally:
        server.shutdown()
        server.server_close()
