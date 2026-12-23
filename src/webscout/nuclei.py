"""Wrap Nuclei (template scanner) into our Finding format, safe templates only.

parse_nuclei_jsonl() is the tested core. run_nuclei() is a thin shell-out that
forces the dangerous template tags off (no dos / intrusive / fuzz).
"""
from __future__ import annotations

import json
import shutil
import subprocess

from .findings import SEVERITIES, Finding, clean_text

# tags that could harm or overload a target -- never run these
UNSAFE_TAGS = ("dos", "intrusive", "fuzz")


def parse_nuclei_jsonl(text: str) -> list[Finding]:
    """One Finding per Nuclei result line (JSONL). Bad lines are skipped."""
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            result = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = result.get("info", {})
        severity = str(info.get("severity", "info")).lower()
        if severity not in SEVERITIES:
            severity = "info"
        findings.append(
            Finding(
                "nuclei",
                severity,
                info.get("name") or result.get("template-id") or "Nuclei finding",
                result.get("matched-at") or result.get("url") or result.get("host", ""),
                clean_text(info.get("description", "")),
                result.get("template-id", ""),
            )
        )
    return findings


def _nuclei_command(target, binary, severities, rate_per_second, update_templates) -> list[str]:
    cmd = [
        binary, "-u", target,
        "-jsonl", "-silent",
        "-severity", ",".join(severities),
        "-exclude-tags", ",".join(UNSAFE_TAGS),
    ]
    # fresh templates track new CVEs (community-maintained, updated daily); otherwise
    # skip the update to stay offline and reproducible
    cmd += ["-update-templates"] if update_templates else ["-disable-update-check"]
    if rate_per_second:
        cmd += ["-rl", str(max(1, int(rate_per_second)))]  # cap requests/sec like SafeClient
    return cmd


def run_nuclei(
    target: str,
    *,
    binary: str = "nuclei",
    severities=("low", "medium", "high", "critical"),
    rate_per_second: float | None = None,
    update_templates: bool = False,
    timeout: float = 600,
) -> list[Finding]:
    """Run Nuclei against a target with unsafe template tags excluded. With
    `update_templates`, refresh the template set first so new CVE checks are included."""
    if shutil.which(binary) is None:
        raise FileNotFoundError(f"{binary!r} not found on PATH")
    cmd = _nuclei_command(target, binary, severities, rate_per_second, update_templates)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode:  # a run that failed must never look clean
        raise RuntimeError(f"nuclei exited with {proc.returncode}: {proc.stderr.strip()[-300:]}")
    return parse_nuclei_jsonl(proc.stdout)
