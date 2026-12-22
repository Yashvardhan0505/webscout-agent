"""The confirm + report stages of the agent, on top of the mock-first loop.

recon = the existing scan (`run_scan` + the ZAP/Nuclei wrappers) produces raw
findings. Here the agent triages them, then *confirms* each one by re-fetching
its URL through SafeClient (fresh evidence, inside the scope lock) and asking the
brain for a verdict + fix. The brain is pluggable: a MockLLM now, a real model
later. This is the "proof, not guesses" step.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .agent import triage
from .agentloop import RESULT_LIMIT, StepLimitReached, fetch_tool, run_agent
from .checks import header_verdict, proof_verdict
from .findings import Finding
from .fixes import fix_config, fix_hint

_CONTRADICTION = re.compile(r"\W*(CONFIRMED\W+FALSE ALARM|FALSE ALARM\W+CONFIRMED)\b", re.IGNORECASE)
_FALSE_ALARM = re.compile(r"\W*FALSE ALARM\b", re.IGNORECASE)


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
    """Triage, settle header findings and WebScout's own proofs in code, then let
    the brain confirm the rest (but not information notes) using the scope-locked fetch tool. A finding that can't be settled in
    max_steps is marked inconclusive; the cost ceiling (BudgetExceeded) stops the whole scan."""
    assessments: list[Assessment] = []
    for f in triage(findings):
        verdict = header_verdict(client, f) or proof_verdict(client, f)
        if verdict is not None:
            assessments.append(Assessment(f, verdict))
            continue
        if f.severity == "info":
            assessments.append(Assessment(f, "NOTE: for information only, so it was not judged."))
            continue
        fetch, lengths = fetch_tool(client, allowed, f.url), []

        def measured_fetch(url: str, fetch=fetch, lengths=lengths) -> str:
            result = fetch(url)
            lengths.append(len(result))
            return result

        goal = (  # the URL has a line of its own, so no punctuation can be mistaken for it
            f"URL: {f.url}\nFinding: [{f.severity}] {f.title}\n"
            "Confirm whether this finding is real and give a one-line fix. "
            "Use fetch(url) to re-check within scope and cite what you saw."
        )
        try:
            verdict = run_agent(
                brain, {"fetch": measured_fetch}, goal, max_steps=max_steps, max_cost_usd=max_cost_usd
            )
        except StepLimitReached:
            verdict = "inconclusive (step limit reached)"
        if _CONTRADICTION.match(verdict):
            verdict = f"INCONCLUSIVE: the model contradicted itself. It said: {verdict}"
        elif _FALSE_ALARM.match(verdict) and max(lengths, default=0) > RESULT_LIMIT:
            verdict = f"INCONCLUSIVE: the model saw only the start of the page. It said: {verdict}"
        assessments.append(Assessment(f, verdict))
    return assessments


def format_report(target: str, assessments: list[Assessment]) -> str:
    lines = [f"WebScout report for {target}", f"{len(assessments)} finding(s) assessed", ""]
    for a in assessments:
        lines.append(f"[{a.finding.severity.upper()}] {a.finding.title}  ({a.finding.url})")
        lines.append(f"  {a.verdict}")
        lines.append(f"  fix: {fix_hint(a.finding.title)}")
        if (cfg := fix_config(a.finding.title)):
            lines += [f"    {line}" for line in cfg.splitlines()]
    return "\n".join(lines)
