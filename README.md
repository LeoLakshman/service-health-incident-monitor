# Service Health & Incident Monitor

[![Live Demo](https://img.shields.io/badge/Live%20Ops%20Dashboard-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://service-health-incident-monitor-uu8r.onrender.com)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Bash](https://img.shields.io/badge/Linux-Bash%20Diagnostics-4EAA25?style=for-the-badge&logo=gnu-bash&logoColor=white)](#5-standalone-linux-bash-health-check)
[![Docker](https://img.shields.io/badge/Docker-Test%20Lab-2496ED?style=for-the-badge&logo=docker&logoColor=white)](#4-spin-up-the-local-docker-failure-detection-lab)
[![Pytest](https://img.shields.io/badge/Tests-17%20Passing-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](#running-tests)

A cross-platform **Tier 2/3 infrastructure monitoring and automated JIRA incident triage** platform built in Python and Bash. Collects host diagnostics, network/DNS/HTTP/SSL telemetry, and Docker container log anomalies, maps failures to SLA-aligned severities (`P1 Critical`, `P2 High`, `P3 Medium`), and manages deduplicated JIRA Cloud incidents with actionable runbooks.

---

## Live Interactive Demo

| Surface | Live URL | What to Try |
| :--- | :--- | :--- |
| **Live Ops Web Dashboard** | https://service-health-incident-monitor-uu8r.onrender.com | Click **Run Live Health Scan** or **Simulate P1 Incident + JIRA Triage** twice to observe `CREATED` → `SUPPRESSED` cooldown deduplication and ADF payloads |
| **Live JSON Report API** | https://service-health-incident-monitor-uu8r.onrender.com/api/report | Inspect real-time container host telemetry, DNS/TLS checks, and persisted incident state |

> **Note:** Hosted on Render Free Tier — if the service has been idle for 15+ minutes, the initial request takes ~30–60s to wake up.

---

## Architecture

```
                        +-------------------------------------+
                        |        config/targets.yaml          |
                        |  (Thresholds, Endpoints, SLA Rules) |
                        +------------------+------------------+
                                           |
                                           v
+----------------------------------------------------------------------------------------+
|                        main.py (CLI)  &  web_dashboard.py (Web UI)                     |
|         --config config/targets.yaml  --dry-run  --once  --interval 60                 |
+------------+-----------------------------+-----------------------------+---------------+
             |                             |                             |
             v                             v                             v
+-------------------------+   +-------------------------+   +----------------------------+
| monitors/host_health.py |   | monitors/network_ssl.py |   | monitors/docker_logs.py    |
| - CPU, Memory (psutil)  |   | - DNS (dnspython/sock)  |   | - Docker SDK + CLI fallback|
| - Disk (df -h)          |   | - TCP port reachability |   | - Exited/Restarting/OOM    |
| - Inodes (df -i)        |   | - HTTP status & TTFB    |   | - Regex log scan:          |
| - Linux/Win/macOS svcs  |   | - TLS expiry (<30d/<7d) |   |   ERROR/CRITICAL/Traceback |
+------------+------------+   +------------+------------+   +-------------+--------------+
             |                             |                              |
             +-----------------------------+------------------------------+
                                           |
                                           v
                        +-------------------------------------+
                        |       alerting/jira_client.py       |
                        | - Severity -> Priority & SLA Map    |
                        | - Cooldown & Escalation Dedupe      |
                        | - ADF Ticket + Runbook Generator    |
                        +--------+-------------------+--------+
                                 |                   |
          +----------------------+                   +----------------------+
          v                                                                 v
+-----------------------------+                              +-----------------------------+
|  state/incident_cache.json  |                              | reports/latest_health.json  |
|  (Fingerprints & Cooldowns) |                              | (Rich Terminal + JSON Export)|
+-----------------------------+                              +-----------------------------+
          |
          v (Live Mode) / Mocked (--dry-run)
+---------------------------------------------+
|  JIRA REST API v3 (/rest/api/3/issue)       |
|  - Create ticket or append update comment   |
+---------------------------------------------+
```

Standalone Linux server script: `scripts/linux_health_check.sh` emits structured JSON for host metrics, process liveness, and kernel OOM log scans (`dmesg` / `journalctl` / `/var/log/kern.log`).

---

## Repository Structure

```text
service-health-incident-monitor/
├── main.py                        # CLI entrypoint, Rich dashboard & JSON report exporter
├── web_dashboard.py               # Zero-dependency HTTP Live Ops Dashboard & JSON API
├── config/
│   ├── targets.yaml               # Local & Docker lab monitoring targets
│   └── targets.render.yaml        # Cloud-ready monitoring targets for Render deployment
├── core/
│   ├── config.py                  # YAML + environment variable configuration loader
│   └── models.py                  # CheckResult, CheckStatus, Severity, IncidentRecord
├── monitors/
│   ├── host_health.py             # Cross-platform host diagnostics (Linux/Windows/macOS adapters)
│   ├── network_ssl.py             # DNS, TCP, HTTP/HTTPS (TTFB/total), and TLS expiry monitor
│   └── docker_logs.py             # Docker SDK container state & regex log triage (CLI fallback)
├── alerting/
│   └── jira_client.py             # JIRA REST API v3 ADF client + state-based deduplication
├── scripts/
│   └── linux_health_check.sh      # Standalone Linux JSON health-check & OOM log scanner
├── docker-compose.yml             # Local test lab (healthy Nginx + failing worker container)
├── render.yaml                    # One-click Render Blueprint definition
├── Dockerfile                     # Container image for Live Ops Web Dashboard
├── tests/                         # Comprehensive pytest suite (17 unit & dashboard tests)
├── state/                         # Persisted incident deduplication cache (incident_cache.json)
└── reports/                       # Latest JSON health snapshot (latest_health.json)
```

---

## Quickstart & Setup

### 1. Clone and Install Dependencies

```bash
cd service-health-incident-monitor
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run in Dry-Run Mode (No JIRA Credentials Required)

```bash
python main.py --config config/targets.yaml --dry-run --once
```

Continuous polling mode (every 60 seconds):

```bash
python main.py --config config/targets.yaml --dry-run --interval 60
```

### 3. Live JIRA Cloud Alerting

Copy `.env.example` and export your Atlassian credentials:

```bash
export JIRA_BASE_URL="https://your-org.atlassian.net"
export JIRA_EMAIL="oncall-bot@your-org.com"
export JIRA_API_TOKEN="your-api-token"
export JIRA_PROJECT_KEY="OPS"
export JIRA_ISSUE_TYPE="Incident"

python main.py --config config/targets.yaml --once
```

### 4. Spin Up the Local Docker Failure-Detection Lab

Start a healthy Nginx container (`localhost:8080`) alongside a simulated failing worker that emits `ERROR`, `Timeout`, Python `Traceback`, and `CRITICAL` logs before exiting with code `1`:

```bash
docker compose up -d
python main.py --config config/targets.yaml --dry-run --once
docker compose down
```

### 5. Standalone Linux Bash Health Check

Run directly on any Linux host (or via SSH/cron/SSM) to produce structured JSON:

```bash
./scripts/linux_health_check.sh --disk-warn 80 --disk-crit 90 --processes sshd,cron,nginx
```

### 6. Live Web Dashboard & Render Blueprint (`render.yaml`)

```bash
python web_dashboard.py
```

Or deploy directly via [Render Blueprints](https://dashboard.render.com/blueprints) using [render.yaml](render.yaml).

---

## SLA Severity Matrix & Deduplication

| Severity | JIRA Priority | SLA Ack Window | Trigger Examples |
| :--- | :--- | :--- | :--- |
| **P1 Critical** | `Highest` | 15 minutes | DNS/TCP/HTTP 5xx outage, TLS cert `<7d` or expired, CPU/Mem `>=95%`, Disk/Inodes `>=90%`, `OOMKilled` / `Exited` container |
| **P2 High** | `High` | 1 hour | TLS cert `<30d`, HTTP 4xx or critical latency, Disk/Inodes `>=80%`, OS service inactive, container `CRITICAL` / `Traceback` logs |
| **P3 Medium** | `Medium` | 4 hours | CPU `>=80%`, elevated HTTP latency warning, container `ERROR` / `Timeout` log matches |

### Deduplication & Escalation Flow

1. Each check emits a deterministic `check_id` fingerprint (e.g., `ssl:example.com:443`, `docker:lab-failing-worker`).
2. First failure creates a JIRA ticket and stores an `OPEN` record in `state/incident_cache.json`.
3. Subsequent failures within `cooldown_seconds` (default `1800s`) are **suppressed** while incrementing `occurrence_count`.
4. If the cooldown window expires **or** the failure **escalates** (e.g., `P3 Medium` -> `P1 Critical`), the monitor posts an update comment to the existing JIRA ticket instead of opening a duplicate.
5. Once the check returns `OK`, the cached incident transitions to `RESOLVED`.

---

## Tier 2/3 Troubleshooting Workflow Guide

- **Disk / Inode Exhaustion (`df -h` / `df -i` >= 90%):** Isolate heavy folders with `du -xh --max-depth=2 / | sort -hr | head -n 20`, locate deleted-but-open file descriptors with `lsof +L1`, and inspect directory file counts (`find / -xdev -printf '%h\n' | sort | uniq -c | sort -rn | head`).
- **OOM Killer / Memory Spike:** Inspect `dmesg -T | grep -Ei 'oom|killed process'` (automated in `scripts/linux_health_check.sh`) and sort active processes by RSS (`ps aux --sort=-%mem | head -n 15`).
- **DNS / TTFB / TLS Expiry:** Compare local vs upstream DNS (`dig example.com` vs `dig @8.8.8.8 example.com`), isolate backend vs network bottlenecks via TTFB vs total latency, and validate live TLS chains with `openssl s_client -connect host:443 -servername host`.
- **Container Crash & Log Triage:** Check `docker inspect <container> --format '{{json .State}}'` for `OOMKilled` and tail contextual logs via `docker logs --tail 200 <container>`.

---

## Running Tests

```bash
pytest --cov=core --cov=monitors --cov=alerting --cov=main --cov-report=term-missing
```

---

<!-- repo-gardener:start -->
<sub>Automated hygiene check by **repo-gardener** · Last verified: 2026-12-23 06:23 UTC · Markdown docs audited: 1 · Checks passed: 5/5</sub>
<!-- repo-gardener:end -->
