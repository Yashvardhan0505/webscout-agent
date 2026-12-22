import httpx

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.xss import reflected_xss_check

URL = "http://127.0.0.1:3000/"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, logged_in=True,
                      transport=httpx.MockTransport(handler))


def _page(client, path):
    return (URL + path, client.get(URL + path))


def _echo(escape):
    """A site that reflects the ?q= value, escaped or raw, and a logout link."""
    def handler(request):
        q = request.url.params.get("q", "")
        if escape:
            q = q.replace("<", "&lt;").replace(">", "&gt;")
        return httpx.Response(200, html=f'<form><input name="q"></form><p>You searched: {q}</p>')
    return handler


def test_raw_reflection_is_reported_with_the_marker_as_evidence():
    client = _client(_echo(escape=False))
    findings = reflected_xss_check(client, [_page(client, "search")])
    assert len(findings) == 1
    assert findings[0].severity == "high" and "q" in findings[0].detail
    assert "<x>" in findings[0].evidence  # the raw marker survived into the page


def test_escaped_reflection_is_not_reported():
    client = _client(_echo(escape=True))
    assert reflected_xss_check(client, [_page(client, "search")]) == []


def test_form_action_fragment_does_not_swallow_the_query():
    # a form action of "#" (as DVWA uses) must not push ?name=... behind the fragment
    def handler(request):
        q = request.url.params.get("q", "")
        return httpx.Response(200, html=f'<form action="#"><input name="q"></form>got {q}')

    client = _client(handler)
    assert len(reflected_xss_check(client, [_page(client, "search")])) == 1


def test_url_parameter_is_probed_too():
    client = _client(_echo(escape=False))
    findings = reflected_xss_check(client, [_page(client, "search?q=hi")])
    assert any("URL parameter q" in f.detail for f in findings)
    # the page's own param and its form field both point at q: probed once
    assert len(findings) == 1


def test_post_and_risky_forms_are_never_submitted():
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, html=(
            '<form method="post" action="/transfer"><input name="amount"></form>'
            '<form action="/logout"><input name="q"></form>'
        ))

    client = _client(handler)
    page = _page(client, "x")
    sent.clear()
    assert reflected_xss_check(client, [page]) == []
    assert sent == []  # POST skipped by the parser, logout refused by SafeClient


def test_request_budget_is_respected():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(200, html='<form><input name="q"></form>')

    client = _client(handler)
    pages = [_page(client, f"p{n}") for n in range(10)]
    calls.clear()
    reflected_xss_check(client, pages, max_requests=3)
    assert len(calls) == 3


def test_engagement_runs_xss_only_when_asked():
    client = _client(_echo(escape=False))

    def run_all(test_xss):
        e = Engagement(URL, client, StubBrain(), test_xss=test_xss)
        while (o := e.next_objective()) is not None:
            e.run(o)
        return e

    assert any(f.check == "xss" for f in run_all(True).findings)
    assert not any(f.check == "xss" for f in run_all(False).findings)


def test_a_payload_reflected_in_json_is_not_reported_as_xss():
    # a JSON API that echoes the query (like Juice Shop's "sort" error) can't run script
    def handler(request):
        return httpx.Response(200, json={"searched": request.url.params.get("q", "")})

    client = _client(handler)
    page = (URL + "search?q=x", client.get(URL + "search?q=x"))
    assert reflected_xss_check(client, [page]) == []
