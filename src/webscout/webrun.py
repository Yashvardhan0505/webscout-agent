"""Run a scan without the CLI or the interactive app: build a SafeClient and an
Engagement, run every objective, and return the finished engagement. The web app
uses this; it keeps that UI free of scan logic and lets this part be tested.
"""
from __future__ import annotations

from .agentloop import StubBrain
from .audit import AuditLog
from .client import SafeClient
from .engagement import Engagement


def step_statuses(engagement: Engagement) -> dict[str, str]:
    """Each step's outcome for the JSON report, so a failed one never looks clean."""
    return {o.title: "ok" if o.status == "done" else f"error: {o.result or o.status}"
            for o in engagement.objectives}


def scan_site(target: str, *, verified: bool, checks, rate_per_second: float = 5.0,
              brain=None, transport=None, audit_path: str = "scans/audit.jsonl",
              on_update=lambda engagement: None) -> Engagement:
    """Scan a target we are allowed to touch (ownership-verified or local). Headers
    are always checked; `checks` picks the active GET checks. No login, no
    state-changing probes - those stay in the CLI. `on_update` gets the engagement
    after every step, for live progress. Returns the finished Engagement.
    """
    with SafeClient(target, verified=verified, rate_per_second=rate_per_second,
                    audit=AuditLog(audit_path), transport=transport) as client:
        engagement = Engagement(
            target, client, brain or StubBrain(),
            test_xss="xss" in checks, test_sqli="sqli" in checks,
            test_traversal="traversal" in checks,
            test_exposure="exposure" in checks, test_redirect="redirect" in checks,
            test_cookies="cookies" in checks,
        )
        while (objective := engagement.next_objective()) is not None:
            objective.status = "running"  # so the update shows which step is active
            on_update(engagement)
            engagement.run(objective)
            on_update(engagement)
    return engagement
