# Service Health & Incident Monitor

A cross-platform **Tier 2/3 infrastructure monitoring and automated JIRA incident triage** tool built in Python and Bash. It collects host diagnostics, network/DNS/HTTP/SSL telemetry, and Docker container log anomalies, maps failures to SLA-aligned severities (`P1 Critical`, `P2 High`, `P3 Medium`), and manages deduplicated JIRA Cloud incidents with actionable runbooks.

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
|                                  main.py (CLI Runner)                                  |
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
├── config/
│   └── targets.yaml               # Monitoring targets, thresholds, and alerting config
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
├── tests/                         # Comprehensive pytest suite with mocked failure modes
├── state/                         # Persisted incident deduplication cache (incident_cache.json)
├── reports/                       # Latest JSON health snapshot (latest_health.json)
├── .env.example                   # Sample JIRA Cloud environment variables
├── pyproject.toml
└── requirements.txt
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
```

Clean up the lab when finished:

```bash
docker compose down
```

### 5. Standalone Linux Bash Health Check

Run directly on any Linux host (or via SSH/cron/SSM) to produce structured JSON:

```bash
./scripts/linux_health_check.sh --disk-warn 80 --disk-crit 90 --processes sshd,cron,nginx
```

### 6. Live Web Dashboard & One-Click Render Deploy (`render.yaml`)

Run the interactive Web Dashboard locally (`http://localhost:8080`):

```bash
python web_dashboard.py
```

Or deploy directly to Render via [Render Blueprints](https://dashboard.render.com/blueprints) using the included `render.yaml` and `Dockerfile` (uses `config/targets.render.yaml` with interactive live scans and simulated P1 incident / JIRA cooldown deduplication).

---

## Sample CLI Output

```text
                 Service Health & Incident Monitor (local-lab)
┏━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Category ┃ Target       ┃ Status   ┃ Severity    ┃ Summary                   ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HOST     │ app-node CPU │ OK       │ None        │ CPU utilization at 30.9%  │
│          │              │          │             │ (warn=80.0%, crit=95.0%)  │
│ HOST     │ app-node     │ OK       │ None        │ Memory usage at 63.8%     │
│          │ Memory       │          │             │ (8.69 GiB free / 24.0 GiB │
│          │              │          │             │ total)                    │
│ HOST     │ app-node     │ OK       │ None        │ Disk '/' at 9.0% (156.19  │
│          │ Disk (/)     │          │             │ GiB free / 460.43 GiB     │
│          │              │          │             │ total)                    │
│ DNS      │ DNS          │ OK       │ None        │ Resolved example.com (A)  │
│          │ example.com  │          │             │ -> 104.20.23.154 in 12ms  │
│ TCP      │ lab-nginx    │ CRITICAL │ P1 Critical │ TCP connection to         │
│          │              │          │             │ 127.0.0.1:8080 failed     │
│ NETWORK  │ example-http │ OK       │ None        │ HTTP 200                  │
│          │              │          │             │ https://example.com       │
│          │              │          │             │ [TTFB=99.47ms,            │
│          │              │          │             │ total=99.57ms]            │
│ SSL      │ example-tls  │ OK       │ None        │ TLS certificate for       │
│          │              │          │             │ example.com:443 expires   │
│          │              │          │             │ in 77.2 days              │
└──────────┴──────────────┴──────────┴─────────────┴───────────────────────────┘
╭─────────────────────────────── Triage Summary ───────────────────────────────╮
│ Checks: 11 total | 8 OK | 0 WARNING | 2 CRITICAL | 1 UNKNOWN                 │
│ Alerting Mode: DRY-RUN (Mock JIRA) | Report: reports/latest_health.json      │
│                                                                              │
│ JIRA Triage Actions:                                                         │
│   - CREATED OPS-1001 (tcp:127.0.0.1:8080) [P1 Critical]                      │
│   - CREATED OPS-1002 (http:http://127.0.0.1:8080/) [P1 Critical]             │
╰──────────────────────────────────────────────────────────────────────────────╯
```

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

### 1. Host Resource Exhaustion (CPU / Memory / Disk / Inodes / OOM)
- **Disk full (`df -h` >= 90%)**: Run `du -xh --max-depth=2 / | sort -hr | head -n 20` to isolate growth. If `df` shows high usage without large files, inspect deleted-but-open file descriptors with `lsof +L1` and restart/reload the holding daemon.
- **Inode exhaustion (`df -i` >= 90%)**: Even with free GB available, new file writes fail when inodes hit 100%. Locate directories with millions of small files (`find / -xdev -printf '%h\n' | sort | uniq -c | sort -rn | head`) and purge stale spool/session directories.
- **OOM Killer / Memory spike**: Inspect `dmesg -T | grep -Ei 'oom|killed process'` (automated in `scripts/linux_health_check.sh`) and sort active processes by RSS (`ps aux --sort=-%mem | head -n 15`).

### 2. Network, DNS, HTTP Latency & SSL Expiration
- **DNS resolution failure**: Verify local resolver vs upstream (`dig example.com` vs `dig @8.8.8.8 example.com`), check `/etc/resolv.conf`, and inspect `systemd-resolved` or CoreDNS pods.
- **High HTTP TTFB vs total time**: High TTFB points to origin compute/DB bottlenecks or TLS handshake overhead; normal TTFB with high total time points to large payloads or client-to-edge bandwidth constraints.
- **Expiring TLS cert (`<30d` warn / `<7d` crit)**: Validate the live chain with `openssl s_client -connect host:443 -servername host` and trigger ACME/certbot/ACM renewal before expiry causes browser and API client outages.

### 3. Container Crash & Log Triage
- **State `OOMKilled` or `Exited (137)`**: Confirm via `docker inspect <container> --format '{{json .State}}'`. Increase container memory limits or fix application memory leaks.
- **Log pattern hits (`ERROR`, `Timeout`, `Traceback`)**: Review context around the matched lines (`docker logs --tail 200 <container>`) and correlate timestamps with downstream database or upstream API health checks.

---

## Running Tests

```bash
pytest --cov=core --cov=monitors --cov=alerting --cov=main --cov-report=term-missing
```
