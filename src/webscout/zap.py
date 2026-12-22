"""Wrap OWASP ZAP's baseline (passive) scan into our Finding format.

parse_zap_json() is the tested core. run_zap_baseline() is a thin Docker
shell-out; the baseline scan is passive (it does not attack the target).
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from urllib.parse import urlsplit

from .findings import Finding, clean_text

_DOCKER_HOST = "host.docker.internal"

# ZAP riskcode: 0 info, 1 low, 2 medium, 3 high
_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}

# ZAP's names for problems WebScout's own header check also reports
_SAME_AS = {
    "content security policy (csp) header not set": "Missing Content-Security-Policy",
    "x-content-type-options header missing": "Missing X-Content-Type-Options: nosniff",
    "missing anti-clickjacking header": "No clickjacking protection",
    "strict-transport-security header not set": "Missing Strict-Transport-Security (HSTS)",
    'server leaks version information via "server" http response header field':
        "Server version disclosed",
}


def parse_zap_json(data) -> list[Finding]:
    """One Finding per alert instance, so every affected URL is kept."""
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    findings: list[Finding] = []
    for site in data.get("site", []):
        site_name = site.get("@name", "")
        for alert in site.get("alerts", []):
            severity = _RISK.get(str(alert.get("riskcode", "0")), "info")
            title = alert.get("alert") or alert.get("name") or "ZAP alert"
            title = _SAME_AS.get(title.casefold(), title)
            detail = clean_text(alert.get("solution") or alert.get("desc", ""))
            findings += [
                Finding(
                    "zap",
                    severity,
                    title,
                    instance.get("uri") or site_name,
                    detail,
                    instance.get("evidence", "") or "",
                )
                for instance in alert.get("instances") or [{}]
            ]
    return findings


def run_zap_baseline(
    target: str,
    *,
    image: str = "zaproxy/zap-stable",
    docker: str = "docker",
    timeout: float = 900,
    workdir: str | None = None,
) -> list[Finding]:
    """Run ZAP's passive baseline scan in Docker and parse its JSON report."""
    workdir = workdir or tempfile.mkdtemp(prefix="webscout-zap-")
    report = "report.json"
    # inside the container, loopback is the container itself
    # shortcut: needs Docker Desktop, add --add-host when Linux hosts matter
    host = urlsplit(target).hostname or ""
    loopback = host in ("127.0.0.1", "localhost")
    if loopback:
        target = target.replace(host, _DOCKER_HOST, 1)
    cmd = [
        docker, "run", "--rm",
        "-v", f"{workdir}:/zap/wrk:rw",
        image, "zap-baseline.py", "-t", target, "-J", report, "-I",
    ]
    # zap-baseline.py exits non-zero when it reports warnings/fails: don't check=True
    subprocess.run(cmd, timeout=timeout)
    with open(os.path.join(workdir, report), encoding="utf-8") as f:
        text = f.read()
    return parse_zap_json(text.replace(_DOCKER_HOST, host) if loopback else text)
