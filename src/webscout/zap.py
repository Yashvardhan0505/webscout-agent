"""Wrap OWASP ZAP's baseline (passive) scan into our Finding format.

parse_zap_json() is the tested core. run_zap_baseline() is a thin Docker
shell-out; the baseline scan is passive (it does not attack the target).
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

from .findings import Finding, clean_text

# ZAP riskcode: 0 info, 1 low, 2 medium, 3 high
_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def parse_zap_json(data) -> list[Finding]:
    """One Finding per ZAP alert (dedup/expansion is the agent's job later)."""
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    findings: list[Finding] = []
    for site in data.get("site", []):
        site_name = site.get("@name", "")
        for alert in site.get("alerts", []):
            severity = _RISK.get(str(alert.get("riskcode", "0")), "info")
            first = (alert.get("instances") or [{}])[0]
            findings.append(
                Finding(
                    "zap",
                    severity,
                    alert.get("alert") or alert.get("name") or "ZAP alert",
                    first.get("uri") or site_name,
                    clean_text(alert.get("solution") or alert.get("desc", "")),
                    first.get("evidence", "") or "",
                )
            )
    return findings


def run_zap_baseline(
    target: str,
    *,
    image: str = "ghcr.io/zaproxy/zaproxy:stable",
    docker: str = "docker",
    timeout: float = 900,
    workdir: str | None = None,
) -> list[Finding]:
    """Run ZAP's passive baseline scan in Docker and parse its JSON report."""
    workdir = workdir or tempfile.mkdtemp(prefix="webscout-zap-")
    report = "report.json"
    cmd = [
        docker, "run", "--rm",
        "-v", f"{workdir}:/zap/wrk:rw",
        image, "zap-baseline.py", "-t", target, "-J", report, "-I",
    ]
    # zap-baseline.py exits non-zero when it reports warnings/fails: don't check=True
    subprocess.run(cmd, timeout=timeout)
    with open(os.path.join(workdir, report), encoding="utf-8") as f:
        return parse_zap_json(f.read())
