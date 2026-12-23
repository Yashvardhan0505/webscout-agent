"""Reproducible eval for the AI-written executive summary, the counterpart to
ai-judgement/judge.py: it scores the *summary* the model writes, not a verdict.

The scorer is code, so --selftest proves it works with no model, and anyone can
rerun the live numbers. A summary passes when it is:

  * grounded  - uses no severity word and no number that isn't in the findings
                (catches an invented finding or count),
  * on-point  - names the worst severity present (leads with the real risk),
  * well-formed - 2-4 sentences, no markdown.

It calls the same report path the app uses (webscout.report._ai_summary), so what
is scored is exactly what a client would read.

    ollama serve &
    python lab/ai-summary/summary_eval.py --model qwen3:8b
    python lab/ai-summary/summary_eval.py --live        # real Claude brain (billed)
    python lab/ai-summary/summary_eval.py --selftest    # scoring logic, no model
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, "src")

from webscout.findings import SEVERITIES  # noqa: E402

_SEV_WORDS = ("critical", "high", "medium", "low", "info")

# each case: (target, [(severity, title, url), ...]); the labels are the findings themselves
DEFAULT_CASES = [
    ("http://shop.test/", [
        ("high", "Reflected cross-site scripting (XSS)", "http://shop.test/s?q=1"),
        ("low", "Cookie has no SameSite setting", "http://shop.test/")]),
    ("http://api.test/", [
        ("critical", "SQL injection (error-based)", "http://api.test/item?id=1"),
        ("high", "Server-side template injection", "http://api.test/greet?name=x"),
        ("medium", "Missing clickjacking protection", "http://api.test/")]),
    ("http://blog.test/", [
        ("medium", "Permissive CORS policy (any origin reflected)", "http://blog.test/")]),
]


def score_summary(summary: str, findings: list) -> dict:
    """Score one summary against the findings it should describe. Pure and deterministic."""
    low = summary.lower()
    used = {w for w in _SEV_WORDS if re.search(rf"\b{w}\b", low)}
    present = {sev for sev, _, _ in findings}
    counts = {len(findings)} | {sum(sev == s for sev, _, _ in findings) for s in present}
    numbers = {int(n) for n in re.findall(r"\b\d+\b", summary)}
    worst = max(present, key=SEVERITIES.index) if present else ""
    # split on sentence-end punctuation only before whitespace/end, so a dotted domain
    # (shop.test) in the summary is not miscounted as an extra sentence
    sentences = [s for s in re.split(r"[.!?]+(?:\s|$)", summary) if s.strip()]

    grounded = used <= present and numbers <= counts   # no invented severity or count
    on_point = (worst in low) if present else True      # leads with the real top risk
    well_formed = 2 <= len(sentences) <= 4 and not any(c in summary for c in "#*`")
    return {"grounded": grounded, "on_point": on_point, "well_formed": well_formed,
            "pass": grounded and on_point and well_formed}


def _summarise(brain, target: str, findings: list) -> str | None:
    """Run the exact report path (prompt + narrate + fallback) over a finding set."""
    from webscout.report import _ai_summary
    assessments = [NS(finding=NS(severity=sev, title=title, url=url))
                   for sev, title, url in findings]
    return _ai_summary(NS(brain=brain, target=target), assessments)


def run(cases: list, model: str, *, live: bool) -> tuple[list[dict], float]:
    from webscout.claude import ClaudeBrain
    from webscout.ollama import OllamaBrain
    brain = ClaudeBrain(model=model) if live else OllamaBrain(model)
    rows = []
    for target, findings in cases:
        summary = _summarise(brain, target, findings)
        row = {"target": target, "summary": summary, "written": summary is not None}
        row.update(score_summary(summary, findings) if summary else
                   {"grounded": False, "on_point": False, "well_formed": False, "pass": False})
        rows.append(row)
    return rows, getattr(brain, "cost_usd", 0.0)


def _print(model: str, rows: list[dict]) -> None:
    passed = sum(r["pass"] for r in rows)
    print(f"\nmodel: {model}  cases: {len(rows)}")
    print(f"  passed:      {passed} / {len(rows)}")
    for key in ("grounded", "on_point", "well_formed"):
        print(f"  {key:12} {sum(r[key] for r in rows)} / {len(rows)}")


def _selftest() -> None:
    findings = [("high", "Reflected XSS", "http://x/a?q=1"),
                ("low", "Cookie has no SameSite setting", "http://x/")]
    good = ("WebScout confirmed two issues on this site. The most serious is a high-severity "
            "reflected XSS, which should be fixed first. The other is a low-severity cookie "
            "setting.")
    assert score_summary(good, findings)["pass"], "a clean, grounded summary must pass"
    assert not score_summary(
        "The scan found a critical SQL injection and 9 other problems.", findings)["grounded"], \
        "an invented severity or count must fail grounding"
    assert not score_summary("# Summary\n* a high issue\n* a low issue", findings)["well_formed"]
    assert score_summary(
        "WebScout scanned shop.test and confirmed two issues. The high-severity reflected XSS "
        "should be fixed first. The low-severity cookie setting can follow.",
        findings)["well_formed"], "a dotted domain must not inflate the sentence count"
    assert not score_summary(
        "There are some minor low-severity notes to look at when you have time to spare.",
        findings)["on_point"], "a summary that buries the top risk must fail on_point"
    clean = "WebScout scanned the site and confirmed no issues with the checks it ran. " \
            "Rescan after each change to stay clear."
    assert score_summary(clean, [])["pass"]  # no findings: a no-issues summary passes
    print("selftest ok")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", help="JSON list of [target, [[severity, title, url], ...]]")
    ap.add_argument("--model", help="model id (default: qwen3:8b, or claude-haiku-5-5 --live)")
    ap.add_argument("--live", action="store_true", help="real Claude brain (billed)")
    ap.add_argument("--out", help="write per-case rows here as JSONL")
    ap.add_argument("--selftest", action="store_true", help="check scoring without a model")
    args = ap.parse_args()
    if args.selftest:
        _selftest()
        return
    model = args.model or ("claude-haiku-5-5" if args.live else "qwen3:8b")
    if args.live:
        from webscout.cli import _load_env
        _load_env()
    cases = (json.loads(Path(args.cases).read_text(encoding="utf-8")) if args.cases
             else DEFAULT_CASES)
    rows, cost = run(cases, model, live=args.live)
    if args.out:
        Path(args.out).write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    _print(model, rows)
    if args.live:
        print(f"  cost:        ${cost:.4f}")


if __name__ == "__main__":
    main()
