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

_COLOR = {"critical": "#7b1fa2", "high": "#d32f2f", "medium": "#f57c00",
          "low": "#fbc02d", "info": "#0277bd"}

_CSS = """
:root { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
body { max-width: 50rem; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }
h1 { margin-bottom: .2rem; } .meta { color: #666; margin-top: 0; }
.counts { display: flex; gap: .5rem; flex-wrap: wrap; padding: 0; list-style: none; }
.counts li { padding: .25rem .6rem; border-radius: .4rem; color: #fff; font-size: .9rem; }
.warn { background: #fff3e0; border: 1px solid #f57c00; padding: .75rem 1rem; border-radius: .4rem; }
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


def html_report(engagement) -> str:
    assessments = sorted(
        engagement.assessments,
        key=lambda a: -(SEVERITIES.index(a.finding.severity) if a.finding.severity in SEVERITIES
                        else -1),
    )
    pages_by_title: dict[str, list[str]] = {}
    for f in engagement.findings:
        pages_by_title.setdefault(f.title.casefold(), []).append(f.url)

    counts: dict[str, int] = {}
    for a in assessments:
        counts[a.finding.severity] = counts.get(a.finding.severity, 0) + 1

    login = engagement.login.username if engagement.login else "not logged in"
    brain = type(engagement.brain).__name__
    model = getattr(engagement.brain, "model", "")
    out = [
        "<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
        f"<title>WebScout report — {_esc(engagement.target)}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>WebScout report</h1>",
        f'<p class="meta">{_esc(engagement.target)} · '
        f'{datetime.now(UTC):%Y-%m-%d %H:%M UTC} · login: {_esc(login)} · '
        f'AI: {_esc(model or brain)}</p>',
        f"<p>Coverage: {_esc(engagement.coverage)}</p>",
        '<ul class="counts">',
        *(f'<li style="background:{_COLOR.get(sev, "#555")}">{counts[sev]} {sev}</li>'
          for sev in reversed(SEVERITIES) if sev in counts),
        "</ul>",
    ]
    unfinished = [o for o in engagement.objectives if o.status != "done"]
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
        pages = sorted(set(pages_by_title.get(f.title.casefold(), [])))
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
        others = [u for u in pages if u != f.url]
        if others:
            out.append(f"<details><summary>Also reported on {len(others)} more page(s)"
                       "</summary><ul>"
                       + "".join(f"<li><code>{_esc(u)}</code></li>" for u in others)
                       + "</ul></details>")
        out.append("</article>")
    out.append(f'<footer>Generated by WebScout Agent. AI cost: '
               f"${engagement.brain.cost_usd:.4f}.</footer>")
    out.append("</body></html>")
    return "\n".join(out)
