"""The one shape every check and scanner reports in."""
from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("info", "low", "medium", "high")


@dataclass(frozen=True)
class Finding:
    check: str  # which check produced it, e.g. "security-headers"
    severity: str  # one of SEVERITIES
    title: str
    url: str
    detail: str = ""
    evidence: str = ""
