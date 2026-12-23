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


@pytest.mark.parametrize("title, header, good, bad", [
    ("Missing Content-Security-Policy", "content-security-policy", "default-src 'self'", None),
    ("Cross-Origin-Opener-Policy Header Missing or Invalid",
     "cross-origin-opener-policy", 'same-origin; report-to="x"', "sameorigin"),
    ("Cross-Origin-Embedder-Policy Header Missing or Invalid",
     "cross-origin-embedder-policy", "require-corp", "strict-origin-when-cross-origin"),
])
def test_header_findings_are_settled_in_code_without_the_brain(title, header, good, bad):
    def verdict(headers):
        site = httpx.MockTransport(lambda r: httpx.Response(200, headers=headers, text="x"))
        brain = MockLLM([], cost_per_step=1)
        with SafeClient("http://127.0.0.1:3000", transport=site) as c:
            finding = Finding("zap", "medium", title, "http://127.0.0.1:3000/")
            out = investigate([finding], c, brain)[0].verdict
        assert brain.cost_usd == 0
        return out

    assert verdict({header: bad} if bad else {}).startswith("CONFIRMED")
    assert verdict({header: good}).startswith("FALSE ALARM")


def test_information_notes_are_kept_but_never_sent_to_the_brain():
    brain = MockLLM([Done("CONFIRMED")], cost_per_step=1)
    note = Finding("zap", "info", "Modern Web Application", "http://127.0.0.1:3000/")
    with _client() as c:
        out = investigate([note], c, brain)
    assert out[0].verdict.startswith("NOTE") and brain.cost_usd == 0


def test_every_renamed_header_finding_is_one_the_code_can_report():
    from webscout.checks import _DECIDABLE, WEAK_CSP, evaluate_headers

    response = httpx.Response(200, headers={"server": "nginx/1.2"},
                              request=httpx.Request("GET", "https://x.test/"))
    assert {f.title for f in evaluate_headers(response, "https://x.test/")} == _DECIDABLE - {WEAK_CSP}


def test_a_dot_the_model_drops_from_the_url_is_put_back():
    asked, url = [], "http://127.0.0.1:3000/a."

    def site(request):
        asked.append(str(request.url))
        return httpx.Response(200, text="x")

    brain = MockLLM([ToolCall("fetch", {"url": url.rstrip(".")}), Done("ok")])
    with SafeClient(url, transport=httpx.MockTransport(site)) as c:
        investigate([Finding("zap", "low", "A", url)], c, brain, allowed={url})
    assert asked == [url]


@pytest.mark.parametrize("said, contradicts", [
    ("**CONFIRMED** FALSE ALARM: no address shown", True),
    ("CONFIRMED: this is not a false alarm", False),
])
def test_a_verdict_with_both_labels_settles_nothing(said, contradicts):
    with _client() as c:
        finding = Finding("zap", "low", "A", "http://127.0.0.1:3000/")
        verdict = investigate([finding], c, MockLLM([Done(said)]))[0].verdict
    assert verdict.startswith("INCONCLUSIVE") == contradicts and said in verdict


@pytest.mark.parametrize("size, said, settled", [
    (9000, "**FALSE ALARM**: nothing there", False),
    (100, "FALSE ALARM: nothing there", True),
    (9000, "CONFIRMED: it is in the first lines", True),
])
def test_a_cut_off_page_cannot_prove_a_false_alarm(size, said, settled):
    url = "http://127.0.0.1:3000/"
    site = httpx.MockTransport(lambda r: httpx.Response(200, text="x" * size))
    brain = MockLLM([ToolCall("fetch", {"url": url}), Done(said)])
    with SafeClient(url, transport=site) as c:
        verdict = investigate([Finding("zap", "low", "A", url)], c, brain)[0].verdict
    assert (verdict == said) == settled
    assert settled or verdict.startswith("INCONCLUSIVE")


@pytest.mark.parametrize("check, body, in_code", [
    ("xss", "x" * 9000 + "<pre>Hello\n ws1<x></pre>", True),   # past what the brain sees
    ("xss", "<pre>Hello ws1&lt;x&gt;</pre>", False),           # fixed since: escaped now
    ("zap", "<pre>Hello ws1<x></pre>", False),                 # a scanner's word is not our proof
])
def test_only_our_own_proof_that_comes_back_is_confirmed_in_code(check, body, in_code):
    url = "http://127.0.0.1:3000/?name=ws1%3Cx%3E"
    site = httpx.MockTransport(lambda r: httpx.Response(200, text=body))
    finding = Finding(check, "high", "Reflected cross-site scripting (XSS)", url,
                      evidence="<pre>Hello ws1<x></pre>")
    with SafeClient(url, transport=site) as c:
        verdict = investigate([finding], c, MockLLM([Done("asked the brain")]))[0].verdict
    assert verdict.startswith("CONFIRMED (checked in code)") == in_code
    assert (verdict == "asked the brain") != in_code
    assert not in_code or "Fix: escape this input" in verdict
