"""The one shape every check and scanner reports in."""
from __future__ import annotations

import re
from dataclasses import dataclass

# low to high; scanners like Nuclei use "critical", so it tops the scale
SEVERITIES = ("info", "low", "medium", "high", "critical")

# starts the detail of a saved finding that was judged a false alarm
DOUBT = "[Judged a false alarm, check by hand]"

_TAG = re.compile(r"<[^>]+>")


def clean_text(text: str, limit: int = 300) -> str:
    """Strip HTML tags, collapse whitespace, and cap length (ZAP descriptions are HTML)."""
    text = _TAG.sub(" ", text or "")
    return re.sub(r"\s+", " ", text).strip()[:limit]


@dataclass(frozen=True)
class Finding:
    check: str  # which check/scanner produced it, e.g. "security-headers", "zap", "nuclei"
    severity: str  # one of SEVERITIES
    title: str
    url: str
    detail: str = ""
    evidence: str = ""


def finding_key(f: Finding) -> tuple[str, str, str]:
    """What makes two findings the same issue across scans: what it is, where, and
    how bad. Severity is in the key so a finding that got worse reads as a new one."""
    return (f.severity, f.title, f.url)


def diff_findings(
    old: list[Finding], new: list[Finding]
) -> tuple[list[Finding], list[Finding]]:
    """Comparing a later scan `new` to an earlier `old`, return (newly appeared,
    now gone). Used to gate CI on regressions and to show what changed."""
    old_keys = {finding_key(f) for f in old}
    new_keys = {finding_key(f) for f in new}
    appeared = [f for f in new if finding_key(f) not in old_keys]
    gone = [f for f in old if finding_key(f) not in new_keys]
    return appeared, gone
