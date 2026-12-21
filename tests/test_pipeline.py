import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import BudgetExceeded, Done, MockLLM, ToolCall
from webscout.findings import Finding
from webscout.pipeline import Assessment, format_report, investigate


def _client():
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text="PAGE"))
    return SafeClient("http://127.0.0.1:3000", transport=transport, rate_per_second=1000)


def test_investigate_confirms_each_finding_in_ranked_order():
    findings = [
        Finding("security-headers", "low", "No CSP", "http://127.0.0.1:3000/"),
        Finding("zap", "high", "XSS", "http://127.0.0.1:3000/x"),  # should come first
    ]
    brain = MockLLM(
        [
            ToolCall("fetch", {"url": "http://127.0.0.1:3000/x"}),
            Done("CONFIRMED: reflected input. Fix: encode output."),
            ToolCall("fetch", {"url": "http://127.0.0.1:3000/"}),
            Done("CONFIRMED: add a Content-Security-Policy header."),
        ]
    )
    with _client() as c:
        out = investigate(findings, c, brain)
    assert [a.finding.title for a in out] == ["XSS", "No CSP"]  # triaged: high first
    assert out[0].verdict.startswith("CONFIRMED")


def test_investigate_marks_inconclusive_on_step_limit():
    findings = [Finding("c", "low", "A", "http://127.0.0.1:3000/")]
    brain = MockLLM([ToolCall("fetch", {"url": "http://127.0.0.1:3000/"})] * 50)
    with _client() as c:
        out = investigate(findings, c, brain, max_steps=3)
    assert "inconclusive" in out[0].verdict


def test_investigate_stops_whole_scan_on_budget():
    findings = [Finding("c", "low", "A", "http://127.0.0.1:3000/")]
    brain = MockLLM(
        [ToolCall("fetch", {"url": "http://127.0.0.1:3000/"})] * 50, cost_per_step=0.3
    )
    with _client() as c, pytest.raises(BudgetExceeded):
        investigate(findings, c, brain, max_cost_usd=0.5)


def test_format_report():
    report = format_report(
        "http://x",
        [Assessment(Finding("zap", "high", "XSS", "http://x/q"), "CONFIRMED: encode output.")],
    )
    assert "WebScout report for http://x" in report
    assert "XSS" in report and "CONFIRMED" in report
