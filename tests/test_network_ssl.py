"""Unit tests for DNS, TCP, HTTP latency, and SSL certificate checks."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import requests

from core.models import CheckStatus, Severity
from monitors.network_ssl import NetworkSSLMonitor


def _format_cert_date(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def test_http_timeout_and_status_mismatch(monkeypatch):
    monitor = NetworkSSLMonitor({})

    def raise_timeout(*args, **kwargs):
        raise requests.Timeout("Read timed out")

    monkeypatch.setattr("monitors.network_ssl.requests.get", raise_timeout)
    res_timeout = monitor.check_http({"name": "api", "url": "https://api.example.com/health", "timeout_seconds": 2})
    assert res_timeout.status == CheckStatus.CRITICAL
    assert res_timeout.severity == Severity.P1_CRITICAL
    assert "timed out" in res_timeout.summary.lower()

    class FakeResp:
        status_code = 503
        content = b"Service Unavailable"

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr("monitors.network_ssl.requests.get", lambda *a, **kw: FakeResp())
    res_503 = monitor.check_http({"name": "api", "url": "https://api.example.com/health", "expected_status": 200})
    assert res_503.status == CheckStatus.CRITICAL
    assert res_503.severity == Severity.P1_CRITICAL
    assert res_503.details["status_code"] == 503


def test_ssl_expiry_warning_critical_and_expired(monkeypatch):
    monitor = NetworkSSLMonitor({})

    def make_ssl_mock(days_offset: float):
        expiry = datetime.now(timezone.utc) + timedelta(days=days_offset)
        cert_dict = {"notAfter": _format_cert_date(expiry)}

        class FakeTLSSock:
            def getpeercert(self):
                return cert_dict

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeRawSock:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeCtx:
            def wrap_socket(self, sock, server_hostname=None):
                return FakeTLSSock()

        monkeypatch.setattr("monitors.network_ssl.ssl.create_default_context", lambda: FakeCtx())
        monkeypatch.setattr("monitors.network_ssl.socket.create_connection", lambda *a, **kw: FakeRawSock())

    # > 30 days -> OK
    make_ssl_mock(60)
    ok_res = monitor.check_ssl({"host": "example.com", "port": 443, "warn_days": 30, "crit_days": 7})
    assert ok_res.status == CheckStatus.OK
    assert ok_res.severity == Severity.NONE

    # 15 days (<30) -> WARNING / P2 High
    make_ssl_mock(15)
    warn_res = monitor.check_ssl({"host": "example.com", "port": 443, "warn_days": 30, "crit_days": 7})
    assert warn_res.status == CheckStatus.WARNING
    assert warn_res.severity == Severity.P2_HIGH

    # 3 days (<7) -> CRITICAL / P1 Critical
    make_ssl_mock(3)
    crit_res = monitor.check_ssl({"host": "example.com", "port": 443, "warn_days": 30, "crit_days": 7})
    assert crit_res.status == CheckStatus.CRITICAL
    assert crit_res.severity == Severity.P1_CRITICAL

    # -2 days (expired) -> CRITICAL / P1 Critical
    make_ssl_mock(-2)
    exp_res = monitor.check_ssl({"host": "example.com", "port": 443, "warn_days": 30, "crit_days": 7})
    assert exp_res.status == CheckStatus.CRITICAL
    assert "EXPIRED" in exp_res.summary


def test_ssl_handshake_error_returns_critical(monkeypatch):
    monitor = NetworkSSLMonitor({})
    monkeypatch.setattr(
        "monitors.network_ssl.socket.create_connection",
        lambda *a, **kw: (_ for _ in ()).throw(ssl.SSLError("CERTIFICATE_VERIFY_FAILED")),
    )
    res = monitor.check_ssl({"host": "badssl.example.com", "port": 443})
    assert res.status == CheckStatus.CRITICAL
    assert res.severity == Severity.P1_CRITICAL


def test_dns_failure_and_tcp_timeout(monkeypatch):
    monitor = NetworkSSLMonitor({})

    class FailingResolver:
        lifetime = 3.0

        def resolve(self, host, rtype):
            raise RuntimeError("NXDOMAIN")

    monkeypatch.setattr("monitors.network_ssl.dns.resolver.Resolver", FailingResolver)
    monkeypatch.setattr(
        "monitors.network_ssl.socket.getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(socket.gaierror("Name or service not known")),
    )
    dns_res = monitor.check_dns({"host": "nonexistent.invalid", "record_type": "A"})
    assert dns_res.status == CheckStatus.CRITICAL
    assert dns_res.severity == Severity.P1_CRITICAL

    monkeypatch.setattr(
        "monitors.network_ssl.socket.create_connection",
        lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("Connection timed out")),
    )
    tcp_res = monitor.check_tcp({"name": "db", "host": "10.0.0.5", "port": 5432, "timeout_seconds": 1})
    assert tcp_res.status == CheckStatus.CRITICAL
    assert tcp_res.severity == Severity.P1_CRITICAL
