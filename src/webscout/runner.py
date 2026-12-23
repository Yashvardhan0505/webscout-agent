"""The scan runner: open a SafeClient, run every check, collect findings.

A remote target must already be verified (SafeClient enforces it); local-dev
targets are exempt. Every request still goes through scope -> rate limit -> audit.
"""
from __future__ import annotations

import httpx

from .audit import AuditLog
from .checks import security_headers_check
from .client import SafeClient
from .cors import cors_check
from .findings import Finding
from .scope import page_url

CHECKS = [security_headers_check, cors_check]


def run_scan(
    target: str,
    *,
    verified: bool = False,
    rate_per_second: float = 5.0,
    audit: AuditLog | None = None,
    allowed_ports=(),
    transport: httpx.BaseTransport | None = None,
) -> list[Finding]:
    url = page_url(target)
    findings: list[Finding] = []
    with SafeClient(
        target,
        verified=verified,
        rate_per_second=rate_per_second,
        audit=audit,
        allowed_ports=allowed_ports,
        transport=transport,
    ) as client:
        for check in CHECKS:
            findings.extend(check(client, url))
    return findings
