"""The confirm + report stages of the agent, on top of the mock-first loop.

recon = the existing scan (`run_scan` + the ZAP/Nuclei wrappers) produces raw
findings. Here the agent triages them, then *confirms* each one by re-fetching
its URL through SafeClient (fresh evidence, inside the scope lock) and asking the
brain for a verdict + fix. The brain is pluggable: a MockLLM now, a real model
later. This is the "proof, not guesses" step.
"""
from __future__ import annotations

from dataclasses import dataclass

from .agent import triage
from .agentloop import StepLimitReached, fetch_tool, run_agent
from .findings import Finding


@dataclass(frozen=True)
class Assessment:
    finding: Finding
    verdict: str  # the brain's confirmation + one-line fix (free text for now)


def investigate(
    findings: list[Finding],
    client,
    brain,
    *,
    max_steps: int = 8,
    max_cost_usd: float = 0.50,
    allowed: set[str] | None = None,
) -> list[Assessment]:
    """Triage, then let the brain confirm each finding using the scope-locked
    fetch tool. A finding that can't be settled in max_steps is marked
    inconclusive; the cost ceiling (BudgetExceeded) stops the whole scan."""
    tools = {"fetch": fetch_tool(client, allowed)}
    assessments: list[Assessment] = []
    for f in triage(findings):
        goal = (
            f"Confirm whether this finding is real and give a one-line fix. "
            f"Finding: [{f.severity}] {f.title} at {f.url}. "
            f"Use fetch(url) to re-check within scope and cite what you saw."
        )
        try:
            verdict = run_agent(
                brain, tools, goal, max_steps=max_steps, max_cost_usd=max_cost_usd
            )
        except StepLimitReached:
            verdict = "inconclusive (step limit reached)"
        assessments.append(Assessment(f, verdict))
    return assessments


def format_report(target: str, assessments: list[Assessment]) -> str:
    lines = [f"WebScout report for {target}", f"{len(assessments)} finding(s) assessed", ""]
    for a in assessments:
        lines.append(f"[{a.finding.severity.upper()}] {a.finding.title}  ({a.finding.url})")
        lines.append(f"  {a.verdict}")
    return "\n".join(lines)
