#!/usr/bin/env bash
# Standalone Linux Server Health Check Script
# Outputs structured JSON with CPU/load, memory, disk, inodes, process checks, and OOM kernel log scan.

set -euo pipefail

DISK_WARN="${DISK_WARN:-80}"
DISK_CRIT="${DISK_CRIT:-90}"
INODE_WARN="${INODE_WARN:-80}"
INODE_CRIT="${INODE_CRIT:-90}"
MEM_WARN="${MEM_WARN:-85}"
MEM_CRIT="${MEM_CRIT:-95}"
PROCESSES="${PROCESSES:-sshd,cron}"
DISK_PATH="${DISK_PATH:-/}"
EXIT_ZERO=false

usage() {
  cat <<'EOF'
Usage: linux_health_check.sh [OPTIONS]

Options:
  --disk-warn <pct>     Disk usage warning threshold (default: 80)
  --disk-crit <pct>     Disk usage critical threshold (default: 90)
  --inode-warn <pct>    Inode usage warning threshold (default: 80)
  --inode-crit <pct>    Inode usage critical threshold (default: 90)
  --mem-warn <pct>      Memory usage warning threshold (default: 85)
  --mem-crit <pct>      Memory usage critical threshold (default: 95)
  --processes <csv>     Comma-separated process names to verify (default: sshd,cron)
  --path <mount>        Filesystem path for df checks (default: /)
  --always-zero         Always exit 0 even on WARNING/CRITICAL (useful for JSON collectors)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --disk-warn) DISK_WARN="$2"; shift 2 ;;
    --disk-crit) DISK_CRIT="$2"; shift 2 ;;
    --inode-warn) INODE_WARN="$2"; shift 2 ;;
    --inode-crit) INODE_CRIT="$2"; shift 2 ;;
    --mem-warn) MEM_WARN="$2"; shift 2 ;;
    --mem-crit) MEM_CRIT="$2"; shift 2 ;;
    --processes) PROCESSES="$2"; shift 2 ;;
    --path) DISK_PATH="$2"; shift 2 ;;
    --always-zero) EXIT_ZERO=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 64 ;;
  esac
done

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
HOSTNAME_VAL="$(hostname 2>/dev/null || echo "unknown")"
KERNEL_VAL="$(uname -r 2>/dev/null || echo "unknown")"
OS_VAL="$(uname -s 2>/dev/null || echo "unknown")"

OVERALL_STATUS="OK"
set_status() {
  local candidate="$1"
  if [[ "$candidate" == "CRITICAL" ]]; then
    OVERALL_STATUS="CRITICAL"
  elif [[ "$candidate" == "WARNING" && "$OVERALL_STATUS" != "CRITICAL" ]]; then
    OVERALL_STATUS="WARNING"
  fi
}

# 1. Load average
LOAD_1M="0.00"
if [[ -r /proc/loadavg ]]; then
  LOAD_1M="$(awk '{print $1}' /proc/loadavg)"
elif command -v uptime >/dev/null 2>&1; then
  LOAD_1M="$(uptime | awk -F'load average[s]?: ' '{print $2}' | awk -F'[, ]+' '{print $1}' || echo "0.00")"
fi

# 2. Memory usage (%)
MEM_PCT=0
MEM_TOTAL_MB=0
MEM_USED_MB=0
if command -v free >/dev/null 2>&1; then
  read -r MEM_TOTAL_MB MEM_USED_MB MEM_PCT < <(
    free -m | awk '/^Mem:/ {
      total=$2; used=$3;
      pct=(total>0)? int((used*100)/total) : 0;
      printf "%d %d %d\n", total, used, pct
    }'
  )
elif [[ -r /proc/meminfo ]]; then
  read -r MEM_TOTAL_MB MEM_USED_MB MEM_PCT < <(
    awk '
      /MemTotal:/ {total=$2}
      /MemAvailable:/ {avail=$2}
      END {
        used=total-avail;
        pct=(total>0)? int((used*100)/total) : 0;
        printf "%d %d %d\n", int(total/1024), int(used/1024), pct
      }
    ' /proc/meminfo
  )
fi

MEM_STATUS="OK"
if (( MEM_PCT >= MEM_CRIT )); then
  MEM_STATUS="CRITICAL"
elif (( MEM_PCT >= MEM_WARN )); then
  MEM_STATUS="WARNING"
fi
set_status "$MEM_STATUS"

# 3. Disk usage (df -h)
DISK_LINE="$(df -h "$DISK_PATH" 2>/dev/null | tail -n 1 || true)"
DISK_PCT=0
DISK_SIZE="unknown"
DISK_AVAIL="unknown"
if [[ -n "$DISK_LINE" ]]; then
  DISK_SIZE="$(awk '{print $2}' <<<"$DISK_LINE")"
  DISK_AVAIL="$(awk '{print $4}' <<<"$DISK_LINE")"
  DISK_PCT="$(awk '{for(i=1;i<=NF;i++) if($i ~ /%$/) {gsub(/%/,"",$i); print int($i); exit}}' <<<"$DISK_LINE" || echo 0)"
fi

DISK_STATUS="OK"
if (( DISK_PCT >= DISK_CRIT )); then
  DISK_STATUS="CRITICAL"
elif (( DISK_PCT >= DISK_WARN )); then
  DISK_STATUS="WARNING"
fi
set_status "$DISK_STATUS"

# 4. Inode usage (df -i)
INODE_LINE="$(df -i "$DISK_PATH" 2>/dev/null | tail -n 1 || true)"
INODE_PCT=0
if [[ -n "$INODE_LINE" ]]; then
  INODE_PCT="$(awk '{pct=0; for(i=1;i<=NF;i++) if($i ~ /%$/) {v=$i; gsub(/%/,"",v); pct=int(v)}} END{print pct}' <<<"$INODE_LINE" || echo 0)"
fi

INODE_STATUS="OK"
if (( INODE_PCT >= INODE_CRIT )); then
  INODE_STATUS="CRITICAL"
elif (( INODE_PCT >= INODE_WARN )); then
  INODE_STATUS="WARNING"
fi
set_status "$INODE_STATUS"

# 5. Process checks
IFS=',' read -ra PROC_LIST <<< "$PROCESSES"
PROC_JSON_ITEMS=()
for proc_name in "${PROC_LIST[@]}"; do
  proc_trimmed="$(echo "$proc_name" | xargs)"
  [[ -z "$proc_trimmed" ]] && continue
  if pgrep -x "$proc_trimmed" >/dev/null 2>&1 || pgrep -f "$proc_trimmed" >/dev/null 2>&1; then
    PROC_JSON_ITEMS+=("{\"name\":\"$(json_escape "$proc_trimmed")\",\"running\":true,\"status\":\"OK\"}")
  else
    set_status "CRITICAL"
    PROC_JSON_ITEMS+=("{\"name\":\"$(json_escape "$proc_trimmed")\",\"running\":false,\"status\":\"CRITICAL\"}")
  fi
done
PROCS_JSON="[$(IFS=','; echo "${PROC_JSON_ITEMS[*]-}")]"

# 6. OOM kernel log scan
OOM_LINES=""
OOM_SOURCE="none"
if command -v dmesg >/dev/null 2>&1 && dmesg -T >/dev/null 2>&1; then
  OOM_SOURCE="dmesg"
  OOM_LINES="$(dmesg -T | grep -Ei 'Out of memory|Killed process|oom-killer' | tail -n 5 || true)"
elif command -v journalctl >/dev/null 2>&1 && journalctl -k -n 200 >/dev/null 2>&1; then
  OOM_SOURCE="journalctl"
  OOM_LINES="$(journalctl -k -n 500 --no-pager | grep -Ei 'Out of memory|Killed process|oom-killer' | tail -n 5 || true)"
elif [[ -r /var/log/kern.log ]]; then
  OOM_SOURCE="/var/log/kern.log"
  OOM_LINES="$(grep -Ei 'Out of memory|Killed process|oom-killer' /var/log/kern.log | tail -n 5 || true)"
elif [[ -r /var/log/messages ]]; then
  OOM_SOURCE="/var/log/messages"
  OOM_LINES="$(grep -Ei 'Out of memory|Killed process|oom-killer' /var/log/messages | tail -n 5 || true)"
fi

OOM_COUNT=0
OOM_SAMPLES_JSON="[]"
OOM_STATUS="OK"
if [[ -n "$OOM_LINES" ]]; then
  OOM_COUNT="$(printf '%s\n' "$OOM_LINES" | wc -l | xargs)"
  OOM_STATUS="CRITICAL"
  set_status "CRITICAL"
  OOM_ARR=()
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    OOM_ARR+=("\"$(json_escape "$line")\"")
  done <<< "$OOM_LINES"
  OOM_SAMPLES_JSON="[$(IFS=','; echo "${OOM_ARR[*]-}")]"
fi

# Emit structured JSON report
cat <<EOF
{
  "timestamp": "$(json_escape "$TIMESTAMP")",
  "hostname": "$(json_escape "$HOSTNAME_VAL")",
  "os": "$(json_escape "$OS_VAL")",
  "kernel": "$(json_escape "$KERNEL_VAL")",
  "overall_status": "$OVERALL_STATUS",
  "metrics": {
    "load_1m": "$LOAD_1M",
    "memory": {
      "status": "$MEM_STATUS",
      "used_percent": $MEM_PCT,
      "used_mb": $MEM_USED_MB,
      "total_mb": $MEM_TOTAL_MB,
      "warn_threshold": $MEM_WARN,
      "crit_threshold": $MEM_CRIT
    },
    "disk": {
      "path": "$(json_escape "$DISK_PATH")",
      "status": "$DISK_STATUS",
      "used_percent": $DISK_PCT,
      "size": "$(json_escape "$DISK_SIZE")",
      "available": "$(json_escape "$DISK_AVAIL")",
      "warn_threshold": $DISK_WARN,
      "crit_threshold": $DISK_CRIT
    },
    "inodes": {
      "path": "$(json_escape "$DISK_PATH")",
      "status": "$INODE_STATUS",
      "used_percent": $INODE_PCT,
      "warn_threshold": $INODE_WARN,
      "crit_threshold": $INODE_CRIT
    }
  },
  "processes": $PROCS_JSON,
  "oom_scan": {
    "source": "$(json_escape "$OOM_SOURCE")",
    "status": "$OOM_STATUS",
    "match_count": $OOM_COUNT,
    "samples": $OOM_SAMPLES_JSON
  }
}
EOF

if [[ "$EXIT_ZERO" == "true" ]]; then
  exit 0
fi

case "$OVERALL_STATUS" in
  OK) exit 0 ;;
  WARNING) exit 1 ;;
  CRITICAL) exit 2 ;;
  *) exit 3 ;;
esac
