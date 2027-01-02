"""Run a scan without the CLI or the interactive app: build a SafeClient and an
Engagement, run every objective, and return the finished engagement. The web app and
the Windows app use this; it keeps them free of scan logic and lets this part be tested.
"""
from __future__ import annotations

import os

from .agentloop import StubBrain
from .audit import AuditLog
from .client import SafeClient
from .engagement import Engagement
from .login import Login
from .roe import MAX_LINKS

CHECKS = {
    "xss": "Reflected XSS", "sqli": "SQL injection", "ssti": "Template injection",
    "exposure": "Exposed files", "leaks": "Leaked keys and AI tools",
    "traversal": "Path traversal", "redirect": "Open redirects", "cookies": "Cookie flags",
    "websocket": "WebSocket origins", "cache": "Cache poisoning",
}
# Shop check: no attack-style tests, so it suits a live shop
GENTLE = ("exposure", "leaks", "cookies")
GLYPH = {"pending": "○", "running": "◐", "done": "✓", "failed": "✗"}
SEVERITIES = ("critical", "high", "medium", "low", "info")


def ai_providers() -> dict[str, str]:
    """AI providers whose API key is set, label -> kind. Empty means no live AI, so the
    scan uses the free offline stub."""
    out = {}
    if os.environ.get("ANTHROPIC_API_KEY"):
        out["Claude (Anthropic)"] = "claude"
    if os.environ.get("OPENAI_API_KEY"):
        out["OpenAI"] = "openai"
    return out


def build_brain(kind: str):
    """Build the chosen live brain. Lazy import so the apps run without the SDKs."""
    if kind == "claude":
        from .claude import ClaudeBrain
        return ClaudeBrain()
    from .openai_brain import OpenAIBrain
    return OpenAIBrain()


def incomplete_note(engagement) -> str:
    """What to tell the user when steps did not run, or "" when all did: a check that
    did not run must never look clean."""
    missed = [o for o in engagement.objectives if o.status != "done"]
    skipped = len(engagement.untested())
    partial = (f"{skipped} step(s) had to skip some pages or inputs, so no findings there does "
               "not mean they are safe. The list of steps shows how many.") if skipped else ""
    if not missed:
        return partial
    note = (f"{len(missed)} step(s) did not finish, so this scan is incomplete. "
            "The list of steps shows which.")
    if any(w in (o.result or "").lower() for o in missed
           for w in ("timed out", "timeout", "connect", "read error", "temporarily")):
        note += (" The site may have been asleep — free hosts sleep when idle. Open it "
                 "in your browser to wake it, then scan again.")
    return f"{note} {partial}".strip()


def step_statuses(engagement: Engagement) -> dict[str, str]:
    """Each step's outcome for the JSON report, so a failed one never looks clean."""
    return {o.title: f"error: {o.result or o.status}" if o.status != "done"
            else f"partial: {o.untested} not tested" if o.untested else "ok"
            for o in engagement.objectives}


def scan_site(target: str, *, verified: bool, checks, rate_per_second: float = 5.0,
              brain=None, transport=None, audit_path: str = "scans/audit.jsonl",
              timeout: float = 10.0, login: Login | None = None, password: str = "", allowed_ports=(),
              max_links: int = MAX_LINKS,
              on_update=lambda engagement: None) -> Engagement:
    """Scan a target we are allowed to touch (ownership-verified or local). Headers
    are always checked; `checks` picks the active GET checks. With a `login`, it
    signs in first and also checks broken access control; without one it scans
    public pages only. `timeout` is per request - raise it for a slow remote host
    that may be waking from sleep. State-changing probes stay in the CLI.
    `leaks` also sends one POST that changes nothing: an MCP server's opening message.
    `on_update` gets the engagement after every step. Returns the finished Engagement.
    """
    with SafeClient(target, verified=verified, rate_per_second=rate_per_second,
                    audit=AuditLog(audit_path), transport=transport, timeout=timeout,
                    allowed_ports=allowed_ports) as client:
        engagement = Engagement(
            target, client, brain or StubBrain(), login=login, password=password,
            test_xss="xss" in checks, test_sqli="sqli" in checks,
            test_ssti="ssti" in checks,
            test_traversal="traversal" in checks,
            test_exposure="exposure" in checks, test_leaks="leaks" in checks, test_redirect="redirect" in checks,
            test_websocket="websocket" in checks, test_cache="cache" in checks,
            test_browser="browser" in checks, test_cookies="cookies" in checks, test_authz=login is not None, max_links=max_links,
        )
        while (objective := engagement.next_objective()) is not None:
            objective.status = "running"  # so the update shows which step is active
            on_update(engagement)
            engagement.run(objective)
            on_update(engagement)
    return engagement
