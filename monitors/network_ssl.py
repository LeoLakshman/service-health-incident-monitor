"""Network, DNS, TCP port, HTTP latency (TTFB/total), and SSL/TLS expiry monitor."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import requests

from core.models import CheckResult, CheckStatus, Severity


class NetworkSSLMonitor:
    """Performs DNS resolution, TCP reachability, HTTP latency, and TLS certificate checks."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config

    def run(self) -> list[CheckResult]:
        """Run all enabled network, HTTP, DNS, and SSL checks."""
        if not self.config.get("enabled", True):
            return []

        results: list[CheckResult] = []
        for entry in self.config.get("dns", []):
            results.append(self.check_dns(entry))
        for entry in self.config.get("tcp", []):
            results.append(self.check_tcp(entry))
        for entry in self.config.get("http", []):
            results.append(self.check_http(entry))
        for entry in self.config.get("ssl", []):
            results.append(self.check_ssl(entry))
        return results

    def check_dns(self, entry: dict[str, Any]) -> CheckResult:
        """Verify DNS resolution using dnspython with socket.getaddrinfo fallback."""
        host = entry["host"]
        record_type = entry.get("record_type", "A")
        timeout = float(entry.get("timeout_seconds", 3.0))
        start = time.perf_counter()

        try:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = timeout
            answers = resolver.resolve(host, record_type)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            records = [rdata.to_text() for rdata in answers]
            return CheckResult(
                check_id=f"dns:{host}:{record_type}",
                category="dns",
                target=f"DNS {host} ({record_type})",
                status=CheckStatus.OK,
                severity=Severity.NONE,
                summary=f"Resolved {host} ({record_type}) -> {', '.join(records[:3])} in {elapsed_ms} ms",
                details={"host": host, "record_type": record_type, "records": records, "latency_ms": elapsed_ms},
            )
        except Exception as dns_exc:  # noqa: BLE001
            # Fallback to OS resolver if custom DNS library failed (e.g., localhost / /etc/hosts)
            try:
                addr_info = socket.getaddrinfo(host, None)
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
                ips = sorted({info[4][0] for info in addr_info})
                return CheckResult(
                    check_id=f"dns:{host}:{record_type}",
                    category="dns",
                    target=f"DNS {host} ({record_type})",
                    status=CheckStatus.OK,
                    severity=Severity.NONE,
                    summary=f"Resolved {host} via OS resolver -> {', '.join(ips[:3])} in {elapsed_ms} ms",
                    details={"host": host, "record_type": record_type, "records": ips, "latency_ms": elapsed_ms},
                )
            except OSError as sock_exc:
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
                return CheckResult(
                    check_id=f"dns:{host}:{record_type}",
                    category="dns",
                    target=f"DNS {host} ({record_type})",
                    status=CheckStatus.CRITICAL,
                    severity=Severity.P1_CRITICAL,
                    summary=f"DNS resolution failed for {host} ({record_type}): {dns_exc}",
                    details={
                        "host": host,
                        "record_type": record_type,
                        "latency_ms": elapsed_ms,
                        "error": str(sock_exc),
                    },
                    runbook_steps=[
                        f"Test local and upstream DNS (`dig {host} {record_type}` and `dig @8.8.8.8 {host}`).",
                        "Inspect `/etc/resolv.conf` and CoreDNS / systemd-resolved health.",
                        "Verify domain registration and authoritative nameserver records.",
                    ],
                )

    def check_tcp(self, entry: dict[str, Any]) -> CheckResult:
        """Verify TCP port reachability and measure connect time."""
        name = entry.get("name", f"{entry['host']}:{entry['port']}")
        host = entry["host"]
        port = int(entry["port"])
        timeout = float(entry.get("timeout_seconds", 3.0))
        start = time.perf_counter()

        try:
            with socket.create_connection((host, port), timeout=timeout):
                connect_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return CheckResult(
                check_id=f"tcp:{host}:{port}",
                category="tcp",
                target=name,
                status=CheckStatus.OK,
                severity=Severity.NONE,
                summary=f"TCP {host}:{port} reachable in {connect_ms} ms",
                details={"host": host, "port": port, "connect_ms": connect_ms},
            )
        except OSError as exc:
            connect_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return CheckResult(
                check_id=f"tcp:{host}:{port}",
                category="tcp",
                target=name,
                status=CheckStatus.CRITICAL,
                severity=Severity.P1_CRITICAL,
                summary=f"TCP connection to {host}:{port} failed: {exc}",
                details={"host": host, "port": port, "connect_ms": connect_ms, "error": str(exc)},
                runbook_steps=[
                    f"Verify target listener is bound (`ss -tulpn | grep :{port}` or `lsof -i :{port}`).",
                    "Check firewall/security-group rules and network ACLs between monitor and target.",
                    "Confirm target container/service is running and healthy.",
                ],
            )

    def check_http(self, entry: dict[str, Any]) -> CheckResult:
        """Verify HTTP/HTTPS status code, TTFB, and total response latency."""
        url = entry["url"]
        name = entry.get("name", url)
        expected_status = int(entry.get("expected_status", 200))
        timeout = float(entry.get("timeout_seconds", 5.0))
        verify_ssl = bool(entry.get("verify_ssl", True))
        latency_warn_ms = float(entry.get("latency_warn_ms", 800.0))
        latency_crit_ms = float(entry.get("latency_crit_ms", 2500.0))

        start = time.perf_counter()
        try:
            with requests.get(url, timeout=timeout, verify=verify_ssl, stream=True) as resp:
                ttfb_ms = round((time.perf_counter() - start) * 1000.0, 2)
                body_bytes = resp.content
                total_ms = round((time.perf_counter() - start) * 1000.0, 2)
                status_code = resp.status_code

            if status_code != expected_status:
                severity = Severity.P1_CRITICAL if status_code >= 500 else Severity.P2_HIGH
                return CheckResult(
                    check_id=f"http:{url}",
                    category="network",
                    target=name,
                    status=CheckStatus.CRITICAL,
                    severity=severity,
                    summary=(
                        f"HTTP {status_code} (expected {expected_status}) for {url} "
                        f"[TTFB={ttfb_ms}ms, total={total_ms}ms]"
                    ),
                    details={
                        "url": url,
                        "status_code": status_code,
                        "expected_status": expected_status,
                        "ttfb_ms": ttfb_ms,
                        "total_ms": total_ms,
                        "content_bytes": len(body_bytes),
                    },
                    runbook_steps=[
                        f"Replay request with verbose headers (`curl -i -sS {url}`).",
                        "Inspect reverse proxy (Nginx/ALB) upstream error logs and backend health.",
                        "Verify recent deployments or configuration regressions.",
                    ],
                )

            if total_ms >= latency_crit_ms:
                status, severity = CheckStatus.CRITICAL, Severity.P2_HIGH
            elif total_ms >= latency_warn_ms:
                status, severity = CheckStatus.WARNING, Severity.P3_MEDIUM
            else:
                status, severity = CheckStatus.OK, Severity.NONE

            return CheckResult(
                check_id=f"http:{url}",
                category="network",
                target=name,
                status=status,
                severity=severity,
                summary=f"HTTP {status_code} {url} [TTFB={ttfb_ms}ms, total={total_ms}ms]",
                details={
                    "url": url,
                    "status_code": status_code,
                    "expected_status": expected_status,
                    "ttfb_ms": ttfb_ms,
                    "total_ms": total_ms,
                    "content_bytes": len(body_bytes),
                },
                runbook_steps=[
                    "Profile backend DB queries and upstream API calls causing elevated TTFB.",
                    "Check worker pool saturation and CPU throttling on origin hosts.",
                ]
                if status != CheckStatus.OK
                else [],
            )

        except requests.RequestException as exc:
            total_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return CheckResult(
                check_id=f"http:{url}",
                category="network",
                target=name,
                status=CheckStatus.CRITICAL,
                severity=Severity.P1_CRITICAL,
                summary=f"HTTP request to {url} failed after {total_ms}ms: {exc}",
                details={"url": url, "total_ms": total_ms, "error": str(exc)},
                runbook_steps=[
                    f"Check endpoint reachability (`curl -v --max-time 5 {url}`).",
                    "Inspect DNS resolution, TLS handshake, and upstream service container state.",
                ],
            )

    def check_ssl(self, entry: dict[str, Any]) -> CheckResult:
        """Inspect remote SSL/TLS certificate expiration and flag <30d warnings / <7d criticals."""
        host = entry.get("host") or urlparse(entry.get("url", "")).hostname or ""
        port = int(entry.get("port", 443))
        name = entry.get("name", f"TLS {host}:{port}")
        warn_days = int(entry.get("warn_days", 30))
        crit_days = int(entry.get("crit_days", 7))
        timeout = float(entry.get("timeout_seconds", 5.0))

        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()

            not_after_raw = cert.get("notAfter") if cert else None
            if not not_after_raw:
                raise ValueError("Peer certificate missing 'notAfter' expiration field")

            expires_at = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            now = datetime.now(timezone.utc)
            days_remaining = round((expires_at - now).total_seconds() / 86400.0, 1)

            if days_remaining < crit_days:
                status, severity = CheckStatus.CRITICAL, Severity.P1_CRITICAL
            elif days_remaining < warn_days:
                status, severity = CheckStatus.WARNING, Severity.P2_HIGH
            else:
                status, severity = CheckStatus.OK, Severity.NONE

            state_label = "EXPIRED" if days_remaining < 0 else f"expires in {days_remaining} days"
            return CheckResult(
                check_id=f"ssl:{host}:{port}",
                category="ssl",
                target=name,
                status=status,
                severity=severity,
                summary=f"TLS certificate for {host}:{port} {state_label} (notAfter={expires_at.date()})",
                details={
                    "host": host,
                    "port": port,
                    "days_remaining": days_remaining,
                    "expires_at": expires_at.isoformat(),
                    "warn_days": warn_days,
                    "crit_days": crit_days,
                },
                runbook_steps=[
                    f"Inspect certificate chain (`openssl s_client -connect {host}:{port} -servername {host}`).",
                    "Trigger ACME / certbot / ACM certificate renewal and reload ingress/proxy.",
                    "Verify new certificate deployment across all CDN and load-balancer edges.",
                ]
                if status != CheckStatus.OK
                else [],
            )

        except (ssl.SSLError, OSError, ValueError) as exc:
            return CheckResult(
                check_id=f"ssl:{host}:{port}",
                category="ssl",
                target=name,
                status=CheckStatus.CRITICAL,
                severity=Severity.P1_CRITICAL,
                summary=f"TLS handshake/validation failed for {host}:{port}: {exc}",
                details={"host": host, "port": port, "error": str(exc)},
                runbook_steps=[
                    f"Run `openssl s_client -connect {host}:{port} -servername {host}` to inspect handshake error.",
                    "Check intermediate CA bundle, SNI configuration, and certificate expiry.",
                ],
            )
