"""The `webscout engage` terminal app: read the plan, approve it, watch it run."""
from __future__ import annotations

from pathlib import Path

from .agentloop import BudgetExceeded, StubBrain
from .claude import BrainError
from .engagement import Engagement
from .report import html_report
from .roe import RoE
from .shopcheck import (
    CHECKLIST,
    CHECKLIST_INTRO,
    CHECKLIST_TITLE,
    PREVENT,
    PREVENT_INTRO,
    PREVENT_TITLE,
)

HELP = """/plan            show the rules and every objective
/run             approve the plan and start, or continue after a pause (Ctrl+C pauses)
/report [file]   show the report, or save it (report.md or report.html)
/help            show this list
/quit            leave"""

_MARKS = {"pending": "[ ]", "running": "[>]", "done": "[x]", "failed": "[!]"}


def _printable(text: str) -> str:
    """Site text and model text could carry terminal control codes: drop them."""
    return "".join(c for c in text if c.isprintable() or c == "\n")


def _brain_name(brain) -> str:
    if isinstance(brain, StubBrain):
        return "none (collects evidence, cannot judge it)"
    return getattr(brain, "model", "Claude Haiku")


def _plan(engagement: Engagement, roe: RoE) -> str:
    ports = ", ".join(map(str, roe.allowed_ports)) or "any on this host"
    lines = [
        f"Target  {roe.target}",
        f"Rules   this host only, ports: {ports}, up to {roe.rate_per_second:g} requests/s, "
        f"AI budget ${roe.max_cost_usd:.2f}",
        f"AI      {_brain_name(engagement.brain)}",
        f"Login   {roe.login.username if roe.login else 'none, public pages only'}",
        "",
    ]
    for o in engagement.objectives:
        lines.append(f"{_MARKS[o.status]} {o.title}" + (f": {o.result}" if o.result else ""))
    if engagement.next_objective() is not None and not engagement.findings:
        lines.append("    ...then confirm each issue that turns up")
    return "\n".join(lines)


def _report(engagement: Engagement) -> str:
    objectives = engagement.objectives
    lines = [f"# WebScout report for {engagement.target}", ""]
    login = engagement.login.username if engagement.login else "none, public pages only"
    lines += [f"- Login: {login}", f"- Coverage: {engagement.coverage}", ""]
    unfinished = [o for o in objectives if o.status != "done"]
    if unfinished:
        lines += ["## Incomplete: this is not a clean result", ""]
        lines += [f"- {o.title}: {o.status}" + (f" ({o.result})" if o.result else "")
                  for o in unfinished]
        lines.append("")
    if skipped := engagement.untested():
        lines += ["## Not everything was tested", "", *(f"- {s}" for s in skipped), ""]
    lines += [f"## Issues judged: {len(engagement.assessments)}", ""]
    for a in engagement.assessments:
        f = a.finding
        others = engagement.also_reported(f)
        lines += [f"### [{f.severity}] {f.title}", "", f"Checked at {f.url}: {a.verdict}", ""]
        if f.detail:
            lines += [f.detail, ""]
        if others:
            lines += ["Also reported, not checked one by one:",
                      *(f"- {url}" for url in others), ""]
    lines += [f"## {CHECKLIST_TITLE}", "", CHECKLIST_INTRO, "",
              *(f"- [ ] {question} If not: {todo}" for question, todo in CHECKLIST), "",
              f"## {PREVENT_TITLE}", "", PREVENT_INTRO, "",
              *(f"- {attack}: {todo}" for attack, todo in PREVENT), ""]
    lines.append(f"AI cost: ${engagement.brain.cost_usd:.4f}")
    return "\n".join(lines)


def _run(engagement: Engagement, show) -> None:
    try:
        while (objective := engagement.next_objective()) is not None:
            show(f"[>] {objective.title}")
            engagement.run(objective)
            show(f"{_MARKS[objective.status]} {objective.result}")
    except KeyboardInterrupt:
        show("\nPaused. /run continues, /report shows what is known so far.")
    except (BrainError, BudgetExceeded) as exc:
        show(f"Stopped: {exc}. Nothing found so far is lost.")
    else:
        show("Finished. /report shows the result.")


def run_app(engagement: Engagement, roe: RoE, *, read=input, write=print) -> None:
    def show(text: str) -> None:
        write(_printable(text))

    show("WebScout\n\n" + _plan(engagement, roe) + "\n\nNothing has been sent yet. "
         "/run approves this plan, /help lists the commands.")
    while True:
        try:
            command, _, argument = read("\nwebscout> ").strip().partition(" ")
        except EOFError:
            return
        except KeyboardInterrupt:
            show("\n/quit leaves.")
            continue
        if command == "/quit":
            return
        if command == "/run":
            _run(engagement, show)
        elif command == "/plan":
            show(_plan(engagement, roe))
        elif command == "/report":
            path = argument.strip()
            if not path:
                write(_printable(_report(engagement)))
                continue
            text = html_report(engagement, ai_summary=True) if path.lower().endswith(
                (".html", ".htm")) else _printable(_report(engagement))
            try:
                with Path(path).open("x", encoding="utf-8") as f:  # never overwrite
                    f.write(text + "\n")
                show(f"Saved to {path}")
            except OSError as exc:
                show(f"Could not save: {exc}")
        elif command:
            show(HELP)
