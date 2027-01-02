"""A self-contained HTML report (one file, no external resources, prints to PDF).

Everything taken from the scanned site or the model -- URLs, evidence, verdicts --
is HTML-escaped, so a report *about* a cross-site-scripting bug can never run that
script itself. The evidence of an XSS finding is literally attacker-controlled text.
"""
from __future__ import annotations

from datetime import UTC, datetime
from html import escape

from .findings import SEVERITIES
from .fixes import fix_config, fix_hint
from .shopcheck import (
    CHECKLIST,
    CHECKLIST_INTRO,
    CHECKLIST_TITLE,
    PREVENT,
    PREVENT_INTRO,
    PREVENT_TITLE,
    fixes_heading,
    top_fixes,
    verdict,
)

_COLOR = {"critical": "#7b1fa2", "high": "#d32f2f", "medium": "#f57c00",
          "low": "#fbc02d", "info": "#0277bd"}

# the worst severity present decides a client-friendly letter grade
_POSTURE = [("critical", "F"), ("high", "D"), ("medium", "C"), ("low", "B")]
_GRADE_COLOR = {"A": "#2e7d32", "B": "#fbc02d", "C": "#f57c00", "D": "#d32f2f", "F": "#7b1fa2", "?": "#616161"}


def _posture(counts: dict[str, int]) -> str:
    """A letter grade from the severity counts, for a reader who is not going to read
    the finding list."""
    return next((grade for sev, grade in _POSTURE if counts.get(sev)), "A")


def _ai_summary(engagement, assessments) -> str | None:
    """Let the configured model write the executive summary from the confirmed findings
    -- their severity, title and location only, never raw evidence. Returns None (so the
    caller falls back to the rule-based summary) when there is no model that can write
    prose, nothing to summarise, or the call fails."""
    narrate = getattr(engagement.brain, "narrate", None)
    if narrate is None or not assessments:
        return None
    findings = "\n".join(f"- [{a.finding.severity}] {a.finding.title} at {a.finding.url}"
                         for a in assessments)
    prompt = (f"Site scanned: {engagement.target}\nConfirmed findings:\n{findings}\n\n"
              "Write the executive summary.")
    try:
        text = narrate(prompt)
    except Exception:  # any model/network failure: use the rule-based summary instead
        return None
    return _clean(text).strip() or None


def _summary(target: str, assessments, counts: dict[str, int]) -> str:
    """A plain-language paragraph a non-technical client can read: what was scanned,
    the headline result, and what to do next."""
    if not assessments:
        return (f"WebScout scanned {target} and found no security issues with the "
                "checks it ran. Scan again after each change to stay clear.")
    serious = counts.get("critical", 0) + counts.get("high", 0)
    top = assessments[0].finding  # assessments arrive sorted most-severe first
    bits = [f"WebScout scanned {target} and found {len(assessments)} issue(s)."]
    if serious:
        bits.append(f'{serious} need prompt attention; the most serious is '
                    f'"{top.title}" ({top.severity}).')
    else:
        bits.append("None are high-severity — they are hardening improvements.")
    bits.append("Each issue below has a plain-language fix.")
    return " ".join(bits)

_CSS = """
:root { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
body { max-width: 50rem; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }
h1 { margin-bottom: .2rem; } .meta { color: #666; margin-top: 0; }
.counts { display: flex; gap: .5rem; flex-wrap: wrap; padding: 0; list-style: none; }
.counts li { padding: .25rem .6rem; border-radius: .4rem; color: #fff; font-size: .9rem; }
.warn { background: #fff3e0; border: 1px solid #f57c00; padding: .75rem 1rem; border-radius: .4rem; }
.posture { display: flex; gap: 1rem; align-items: center; background: #f6f8fa;
           border-radius: .6rem; padding: 1rem 1.2rem; margin: 1rem 0; }
.grade { font-size: 2.2rem; font-weight: 700; color: #fff; min-width: 3rem; height: 3rem;
         display: flex; align-items: center; justify-content: center; border-radius: .5rem; flex: none; }
.posture p { margin: .3rem 0 0; }
.ai-note { color: #666; font-size: .8rem; font-style: italic; }
.issue { border: 1px solid #ddd; border-left-width: .35rem; border-radius: .4rem;
         padding: .5rem 1rem 1rem; margin: 1rem 0; }
.issue h2 { font-size: 1.1rem; }
.badge { color: #fff; padding: .05rem .5rem; border-radius: .3rem; font-size: .75rem;
         text-transform: uppercase; vertical-align: middle; margin-right: .4rem; }
.verdict { font-weight: 600; } .confirmed { color: #d32f2f; } .clear { color: #2e7d32; }
.open { color: #666; }
pre { background: #f6f8fa; padding: .6rem; border-radius: .4rem; overflow-x: auto;
      white-space: pre-wrap; word-break: break-all; font-size: .85rem; }
code { background: #f6f8fa; padding: 0 .2rem; border-radius: .2rem; word-break: break-all; }
.fix { background: #f1f8e9; border-left: .25rem solid #2e7d32; padding: .4rem .7rem;
       border-radius: .3rem; }
.checklist { list-style-type: "\\2610  "; } .checklist li { margin: .5rem 0; break-inside: avoid; }
footer { color: #888; font-size: .85rem; margin-top: 2rem; border-top: 1px solid #eee;
         padding-top: .5rem; }
@media print { body { margin: 0; max-width: none; } .issue { break-inside: avoid; } }
"""


def _clean(text: str) -> str:
    """Drop control characters a page or model might inject, keep tabs/newlines."""
    return "".join(c for c in text if c in "\n\t" or c.isprintable())


def _esc(text: str) -> str:
    return escape(_clean(text))


def _verdict_class(verdict: str) -> str:
    head = verdict.lstrip("*# ").upper()
    if head.startswith("CONFIRMED"):
        return "confirmed"
    if head.startswith("FALSE"):
        return "clear"
    return "open"


def checklist_html() -> str:
    """What a scan cannot answer or does not test, for the report and both apps."""
    return (f"<p>{_esc(CHECKLIST_INTRO)}</p>"
            '<ul class="checklist">'
            + "".join(f"<li><strong>{_esc(question)}</strong><br>If not: {_esc(todo)}</li>"
                      for question, todo in CHECKLIST) + "</ul>"
            f"<h3>{_esc(PREVENT_TITLE)}</h3><p>{_esc(PREVENT_INTRO)}</p><ul>"
            + "".join(f"<li><strong>{_esc(attack)}</strong><br>{_esc(todo)}</li>"
                      for attack, todo in PREVENT) + "</ul>")


def html_report(engagement, *, prepared_by: str = "", ai_summary: bool = False) -> str:
    assessments = sorted(
        engagement.assessments,
        key=lambda a: -(SEVERITIES.index(a.finding.severity) if a.finding.severity in SEVERITIES
                        else -1),
    )
    counts: dict[str, int] = {}
    for a in assessments:
        counts[a.finding.severity] = counts.get(a.finding.severity, 0) + 1

    login = engagement.login.username if engagement.login else "not logged in"
    brain = type(engagement.brain).__name__
    model = getattr(engagement.brain, "model", "")
    grade = _posture(counts)
    unfinished = [o for o in engagement.objectives if o.status != "done"]
    skipped = engagement.untested()
    if grade == "A" and (unfinished or skipped):  # a top grade needs a full scan
        grade = "?"
    headline, meaning = verdict(engagement)
    fixes = top_fixes(engagement)
    summary = (_ai_summary(engagement, assessments) if ai_summary else None)
    ai_written = summary is not None
    if not ai_written:
        summary = _summary(engagement.target, assessments, counts)
    by = f" · Prepared by {_esc(prepared_by)}" if prepared_by else ""
    out = [
        "<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
        f"<title>WebScout report — {_esc(engagement.target)}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>WebScout report</h1>",
        f'<p class="meta">{_esc(engagement.target)} · '
        f'{datetime.now(UTC):%Y-%m-%d %H:%M UTC} · login: {_esc(login)} · '
        f'AI: {_esc(model or brain)}{by}</p>',
        f'<section class="posture"><div class="grade" '
        f'style="background:{_GRADE_COLOR[grade]}">{grade}</div>'
        f'<div><strong>{_esc(headline)}</strong><p>{_esc(meaning)}</p>'
        f'<p>{_esc(summary)}</p>'
        + (f'<p class="ai-note">Executive summary written by {_esc(model or brain)}; every '
           'technical finding below is confirmed in code.</p>' if ai_written else '')
        + '</div></section>',
        *([f"<h2>{fixes_heading(headline)}</h2><ol>"
           + "".join(f"<li><strong>{_esc(harm)}</strong><br>{_esc(todo)} "
                     f'<span class="meta">Send this to {_esc(who)}.</span></li>'
                     for harm, todo, who in fixes) + "</ol>"] if fixes else []),
        f"<p>Coverage: {_esc(engagement.coverage)}</p>",
        '<ul class="counts">',
        *(f'<li style="background:{_COLOR.get(sev, "#555")}">{counts[sev]} {sev}</li>'
          for sev in reversed(SEVERITIES) if sev in counts),
        "</ul>",
    ]
    if skipped:
        out.append('<p class="warn"><strong>Not everything was tested.</strong> A request limit was '
                   "reached or the site did not answer.<br>" + "<br>".join(map(_esc, skipped)) + "</p>")
    if unfinished:
        out.append('<p class="warn"><strong>Incomplete: this is not a clean result.</strong><br>'
                   + "<br>".join(f"{_esc(o.title)}: {_esc(o.status)}"
                                 + (f" ({_esc(o.result)})" if o.result else "")
                                 for o in unfinished) + "</p>")
    if not assessments:
        out.append("<p>No issues were confirmed.</p>")
    for a in assessments:
        f = a.finding
        color = _COLOR.get(f.severity, "#555")
        out.append(f'<article class="issue" style="border-left-color:{color}">')
        out.append(f'<h2><span class="badge" style="background:{color}">{_esc(f.severity)}</span>'
                   f"{_esc(f.title)}</h2>")
        out.append(f'<p class="verdict {_verdict_class(a.verdict)}">{_esc(a.verdict)}</p>')
        if f.detail:
            out.append(f"<p>{_esc(f.detail)}</p>")
        if f.evidence:
            out.append(f"<p>Evidence:</p><pre>{_esc(f.evidence)}</pre>")
        out.append(f'<p class="fix"><strong>Fix:</strong> {_esc(fix_hint(f.title))}</p>')
        if (cfg := fix_config(f.title)):
            out.append(f"<pre>{_esc(cfg)}</pre>")
        out.append(f"<p>Checked at <code>{_esc(f.url)}</code></p>")
        others = engagement.also_reported(f)
        if others:
            out.append(f"<details><summary>Also reported on {len(others)} more page(s)"
                       "</summary><ul>"
                       + "".join(f"<li><code>{_esc(u)}</code></li>" for u in others)
                       + "</ul></details>")
        out.append("</article>")
    out.append(f"<h2>{CHECKLIST_TITLE}</h2>{checklist_html()}")
    out.append(f'<footer>Generated by WebScout Agent. AI cost: '
               f"${engagement.brain.cost_usd:.4f}.</footer>")
    out.append("</body></html>")
    return "\n".join(out)
