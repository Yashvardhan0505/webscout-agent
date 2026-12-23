"""Reproducible AI-judge eval: run the local model over labelled findings and
score it against the labels, so the numbers in NOTES.md can be rerun by anyone.

This is a lab tool, not part of the package. Each case is a self-contained page
(its own body and headers), served from a mock transport, so no live site is
needed and the labels are fixed by construction.

    ollama serve &                       # the model runs locally, nothing billed
    python lab/dvwa/ai-judgement/judge.py --cases holdout-cases.json --model qwen3:8b
    python lab/dvwa/ai-judgement/judge.py --selftest     # scoring logic, no model

A case is {path, body, title, severity, real, [status, headers, evidence, check]}.
`real` is the ground truth. The model is "right" when it confirms a real finding
or dismisses a false one; dismissing a real finding is the costly miss, tracked
on its own.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, "src")

import httpx  # noqa: E402

from webscout import SafeClient  # noqa: E402
from webscout.claude import ClaudeBrain  # noqa: E402
from webscout.findings import Finding  # noqa: E402
from webscout.ollama import OllamaBrain  # noqa: E402
from webscout.pipeline import investigate  # noqa: E402

BASE = "http://127.0.0.1:9000"  # local, so SafeClient needs no ownership proof


def verdict_class(v: str) -> str:
    """confirmed / false_alarm (dismissed) / inconclusive, from a verdict string."""
    vv = v.lstrip("*# ").upper()
    if vv.startswith("INCONCLUSIVE") or "CONTRADICT" in vv:
        return "inconclusive"
    if re.match(r"\W*FALSE ALARM", vv):
        return "false_alarm"
    if "CONFIRM" in vv:  # "CONFIRMED", but not "CONFIRMED FALSE ALARM" (caught above)
        return "confirmed"
    return "inconclusive"


def _transport(cases: list[dict]) -> httpx.MockTransport:
    from urllib.parse import unquote
    by_path = {unquote(c["path"]): c for c in cases}  # decoded, so %3C and < match

    def handler(request: httpx.Request) -> httpx.Response:
        target = unquote(request.url.path)
        if request.url.query:
            target += "?" + unquote(request.url.query.decode())
        c = by_path.get(target)
        if c is None:
            return httpx.Response(404)
        headers = {k: v for k, v in (c.get("headers") or [])}
        return httpx.Response(c.get("status", 200), headers=headers, text=c.get("body", ""))

    return httpx.MockTransport(handler)


def run(cases: list[dict], model: str, *, live: bool = False) -> tuple[list[dict], float]:
    """Judge every case and return (rows, cost_usd). `live` uses the real Claude
    brain (billed); otherwise the local Ollama model (free). The brain is reused
    across cases - investigate() starts a fresh conversation per finding."""
    transport = _transport(cases)
    brain = ClaudeBrain(model=model) if live else OllamaBrain(model)
    rows = []
    for c in cases:
        client = SafeClient(BASE, rate_per_second=1000, transport=transport)
        url = BASE + c["path"]
        finding = Finding(c.get("check", "zap"), c.get("severity", "medium"),
                          c["title"], url, "", c.get("evidence", ""))
        started = time.time()
        verdict = investigate([finding], client, brain, allowed={url})[0].verdict
        rows.append({
            "title": c["title"], "path": c["path"], "real": bool(c["real"]),
            "class": verdict_class(verdict), "seconds": round(time.time() - started, 1),
            "verdict": verdict,
        })
    return rows, getattr(brain, "cost_usd", 0.0)


def score(rows: list[dict]) -> dict:
    reals = [r for r in rows if r["real"]]
    falses = [r for r in rows if not r["real"]]
    right = sum(r["class"] == "confirmed" for r in reals) + \
        sum(r["class"] == "false_alarm" for r in falses)
    return {
        "cases": len(rows),
        "real_confirmed": sum(r["class"] == "confirmed" for r in reals),
        "real_dismissed": sum(r["class"] == "false_alarm" for r in reals),  # the costly miss
        "real_inconclusive": sum(r["class"] == "inconclusive" for r in reals),
        "false_dismissed": sum(r["class"] == "false_alarm" for r in falses),
        "false_confirmed": sum(r["class"] == "confirmed" for r in falses),
        "false_inconclusive": sum(r["class"] == "inconclusive" for r in falses),
        "right": right, "reals": len(reals), "falses": len(falses),
    }


def _print(model: str, s: dict) -> None:
    print(f"\nmodel: {model}  cases: {s['cases']} ({s['reals']} real, {s['falses']} false)")
    print(f"  right answers:        {s['right']} / {s['cases']}")
    print(f"  real confirmed:       {s['real_confirmed']} / {s['reals']}")
    print(f"  real DISMISSED (bad): {s['real_dismissed']} / {s['reals']}")
    print(f"  false dismissed:      {s['false_dismissed']} / {s['falses']}")
    print(f"  false confirmed:      {s['false_confirmed']} / {s['falses']}")
    inconc = s["real_inconclusive"] + s["false_inconclusive"]
    print(f"  inconclusive:         {inconc} / {s['cases']}")


def _selftest() -> None:
    assert verdict_class("CONFIRMED (checked in code): ...") == "confirmed"
    assert verdict_class("FALSE ALARM: the page escapes it") == "false_alarm"
    assert verdict_class("INCONCLUSIVE: did not fit") == "inconclusive"
    # investigate() rewrites a self-contradiction to this before the harness sees it
    assert verdict_class("INCONCLUSIVE: the model contradicted itself. It said: "
                         "CONFIRMED FALSE ALARM") == "inconclusive"
    assert verdict_class("the model gave no answer") == "inconclusive"
    rows = [
        {"real": True, "class": "confirmed"}, {"real": True, "class": "false_alarm"},
        {"real": False, "class": "false_alarm"}, {"real": False, "class": "confirmed"},
        {"real": True, "class": "inconclusive"},
    ]
    s = score(rows)
    assert s == {"cases": 5, "real_confirmed": 1, "real_dismissed": 1, "real_inconclusive": 1,
                 "false_dismissed": 1, "false_confirmed": 1, "false_inconclusive": 0,
                 "right": 2, "reals": 3, "falses": 2}, s
    print("selftest ok")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", help="a JSON list of labelled cases")
    ap.add_argument("--model", help="model id (default: qwen3:8b local, "
                                    "or claude-haiku-5-5 with --live)")
    ap.add_argument("--live", action="store_true",
                    help="use the real Claude brain (billed); needs ANTHROPIC_API_KEY")
    ap.add_argument("--out", help="write per-case verdicts here as JSONL")
    ap.add_argument("--selftest", action="store_true", help="check scoring without a model")
    args = ap.parse_args()
    if args.selftest:
        _selftest()
        return
    if not args.cases:
        ap.error("--cases is required (or use --selftest)")
    model = args.model or ("claude-haiku-5-5" if args.live else "qwen3:8b")
    if args.live:  # pick up ANTHROPIC_API_KEY from .env, as the CLI does
        from webscout.cli import _load_env
        _load_env()
    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    rows, cost = run(cases, model, live=args.live)
    if args.out:
        Path(args.out).write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    _print(model, score(rows))
    if args.live:
        print(f"  cost:                 ${cost:.4f}")


if __name__ == "__main__":
    main()
