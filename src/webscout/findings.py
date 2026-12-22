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
