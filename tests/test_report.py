import httpx

from webscout import SafeClient
from webscout.agentloop import Done, MockLLM, StubBrain
from webscout.engagement import Engagement
from webscout.findings import Finding
from webscout.report import html_report

URL = "http://127.0.0.1:3000/"


def _engagement(brain, scanners=None):
    client = SafeClient(URL, rate_per_second=1000,
                        transport=httpx.MockTransport(lambda r: httpx.Response(200, html="<a>x</a>")))
    return Engagement(URL, client, brain, scanners=scanners)


def test_untrusted_evidence_and_verdict_are_escaped():
    attack = '<script>alert(1)</script>'
    finding = Finding("xss", "high", "Reflected XSS", URL + "?q=" + attack, evidence=attack)
    brain = MockLLM([Done(f"CONFIRMED {attack}")])
    e = _engagement(brain, scanners={"x": lambda: [finding]})
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert 'class="verdict confirmed"' in html and ">high<" in html


def test_posture_and_summary_from_counts():
    from webscout.report import _posture, _summary

    assert _posture({"high": 1, "low": 2})[0] == "D"   # worst present decides the grade
    assert _posture({"medium": 1})[0] == "C"
    assert _posture({})[0] == "A"
    assert "no security issues" in _summary("http://x", [], {})


def test_report_has_grade_summary_and_branding():
    finding = Finding("xss", "high", "Reflected XSS", URL)
    e = _engagement(MockLLM([Done("CONFIRMED yes")]), scanners={"x": lambda: [finding]})
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e, prepared_by="Acme Security")
    assert 'class="grade"' in html and ">D<" in html     # a high finding -> grade D
    assert "prompt attention" in html                     # the client-facing headline
    assert "Prepared by Acme Security" in html            # branding


def test_report_marks_an_incomplete_run():
    def boom():
        raise RuntimeError("docker down")

    e = _engagement(StubBrain(), scanners={"ZAP": boom})
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e)
    assert "Incomplete" in html and "docker down" in html
    assert html.startswith("<!doctype html>") and html.rstrip().endswith("</html>")


def test_control_characters_are_stripped():
    finding = Finding("x", "low", "T", URL, evidence="clean\x1b[2Jtext")
    e = _engagement(MockLLM([Done("ok")]), scanners={"x": lambda: [finding]})
    while (o := e.next_objective()) is not None:
        e.run(o)
    assert "\x1b" not in html_report(e)


class _Narrator(MockLLM):
    """A brain that can also write prose, like the live brains, for the summary test."""
    def narrate(self, prompt):
        self.prompt = prompt
        return "Your site has one high-risk issue. Fix the cross-site scripting first."


def test_ai_summary_is_used_and_labelled_when_the_brain_can_write():
    finding = Finding("xss", "high", "Reflected XSS", URL)
    e = _engagement(_Narrator([Done("CONFIRMED yes")]), scanners={"x": lambda: [finding]})
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e, ai_summary=True)
    assert "Fix the cross-site scripting first." in html          # the model's words
    assert "Executive summary written by" in html                 # labelled as AI-written
    assert "Reflected XSS" in e.brain.prompt                       # given the finding


def test_ai_summary_falls_back_to_the_rule_based_one():
    finding = Finding("xss", "high", "Reflected XSS", URL)
    e = _engagement(StubBrain(), scanners={"x": lambda: [finding]})  # StubBrain has no narrate
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e, ai_summary=True)
    assert "Executive summary written by" not in html            # no AI summary
    assert "WebScout scanned" in html                            # the rule-based summary


def test_report_shows_the_fix_for_each_finding():
    finding = Finding("security-headers", "medium", "No clickjacking protection", URL)
    e = _engagement(StubBrain(), scanners={"x": lambda: [finding]})
    while (o := e.next_objective()) is not None:
        e.run(o)
    html = html_report(e)
    assert 'class="fix"' in html and "X-Frame-Options" in html
