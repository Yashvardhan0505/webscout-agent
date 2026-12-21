"""The agent pipeline over raw findings.

Stage 1 (here, deterministic, no LLM, no cost): dedupe + rank. The LLM stages
-- confirm each finding with fresh evidence inside the scope lock, explain the
fix, and resist prompt injection -- build on top of this triage later.
"""
from __future__ import annotations

from dataclasses import replace

from .findings import SEVERITIES, Finding


def severity_rank(finding: Finding) -> int:
    """Higher is more severe; unknown severities sort lowest."""
    return SEVERITIES.index(finding.severity) if finding.severity in SEVERITIES else -1


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse findings about the same issue (same title + URL), keeping the
    most severe one and recording every source that reported it.

    This removes same-tool repeats and the overlap when two sources flag the
    same URL with the same title. Semantic matches with *different* wording are
    left for the LLM stage.
    """
    merged: dict[tuple[str, str], Finding] = {}
    order: list[tuple[str, str]] = []
    for f in findings:
        key = (f.title.casefold(), f.url)
        if key not in merged:
            merged[key] = f
            order.append(key)
            continue
        current = merged[key]
        best = f if severity_rank(f) > severity_rank(current) else current
        sources = sorted(set(current.check.split("+")) | set(f.check.split("+")))
        merged[key] = replace(best, check="+".join(sources))
    return [merged[key] for key in order]


def rank(findings: list[Finding]) -> list[Finding]:
    """Most severe first; ties broken by title for a stable, readable order."""
    return sorted(findings, key=lambda f: (-severity_rank(f), f.title.casefold()))


def triage(findings: list[Finding]) -> list[Finding]:
    """Deduped and ranked: the input the LLM stages will work from."""
    return rank(dedupe(findings))
