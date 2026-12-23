import httpx

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.sqli import sqli_check

URL = "http://127.0.0.1:3000/"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000,
                      transport=httpx.MockTransport(handler))


def _page(client, path="q"):
    return (URL + path, client.get(URL + path))


FORM = '<form><input name="id"></form>'


def test_error_based_injection_is_reported():
    def handler(request):
        v = request.url.params.get("id", "")
        if "'" in v:
            return httpx.Response(200, html=FORM + "You have an error in your SQL syntax near ''")
        return httpx.Response(200, html=FORM + "<tr>Alice</tr>")

    client = _client(handler)
    findings = sqli_check(client, [_page(client)])
    assert len(findings) == 1 and "error-based" in findings[0].title
    assert "SQL syntax" in findings[0].evidence


def test_boolean_based_injection_is_reported():
    def handler(request):
        v = request.url.params.get("id", "")
        rows = "" if "'1'='2" in v else "<tr>Alice</tr>"  # false condition hides the row
        return httpx.Response(200, html=f"{FORM}<table>{rows}</table> you asked {v}")

    client = _client(handler)
    findings = sqli_check(client, [_page(client)])
    assert len(findings) == 1 and "boolean-based" in findings[0].title


def test_blind_injection_on_a_page_that_does_not_reflect_input():
    # DVWA's sqli_blind: the page never echoes the id, and carries a stray "1",
    # so the old per-response normalisation made true != base and missed it.
    def handler(request):
        v = request.url.params.get("id", "")
        present = not v.endswith("'2")  # only the false condition hides the row
        rows = "<tr>admin</tr>" if present else ""
        return httpx.Response(200, html=f"{FORM}<p>User ID 1 lookup</p><table>{rows}</table>")

    client = _client(handler)
    findings = sqli_check(client, [_page(client)])
    assert len(findings) == 1 and "boolean-based" in findings[0].title


def test_numeric_context_injection_is_reported():
    # injectable only without quotes: the string-context probe changes nothing, but the
    # numeric one (`... AND 1=2`) hides the row.
    def handler(request):
        v = request.url.params.get("id", "")
        rows = "" if "1=2" in v else "<tr>Bob</tr>"
        return httpx.Response(200, html=f"{FORM}<table>{rows}</table>")

    client = _client(handler)
    findings = sqli_check(client, [_page(client)])
    assert len(findings) == 1 and "boolean-based" in findings[0].title


def test_encoded_reflection_does_not_hide_injection():
    # the page echoes the input HTML-encoded; stripping only the raw payload used to
    # leave the encoded echo, making true != base and missing the real injection.
    from html import escape

    def handler(request):
        v = request.url.params.get("id", "")
        rows = "" if "'1'='2" in v else "<tr>Al</tr>"
        return httpx.Response(
            200, html=f"{FORM}<table>{rows}</table> you sent {escape(v, quote=True)}")

    client = _client(handler)
    findings = sqli_check(client, [_page(client)])
    assert len(findings) == 1 and "boolean-based" in findings[0].title


def test_unstable_page_is_not_probed_for_boolean_sqli():
    # a page that differs between two identical requests can't be judged by difference;
    # the check must skip it rather than report a flaky or false result.
    n = {"i": 0}

    def handler(request):
        n["i"] += 1
        return httpx.Response(200, html=f"{FORM}<p>nonce {n['i']}</p>")

    client = _client(handler)
    assert sqli_check(client, [_page(client)]) == []


def test_parameterised_input_is_not_reported():
    def handler(request):  # the value never changes the page: nothing to find
        return httpx.Response(200, html=FORM + "<tr>Alice</tr> fixed")

    assert sqli_check(_client(handler), [_page(_client(handler))]) == []


def test_request_budget_is_respected():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(200, html=FORM + "<tr>Alice</tr>")  # no error, so 4 probes/input

    client = _client(handler)
    pages = [_page(client, f"p{n}") for n in range(5)]
    calls.clear()
    sqli_check(client, pages, max_requests=5)
    # base, quote, stability refetch, then the string-context true/false pair = 5;
    # the numeric pair and the next input would exceed the budget.
    assert len(calls) == 5


def test_engagement_runs_sqli_only_when_asked():
    def handler(request):
        v = request.url.params.get("id", "")
        return httpx.Response(200, html=FORM + ("err SQL syntax" if "'" in v else "<tr>A</tr>"))

    def found(test_sqli):
        client = _client(handler)
        e = Engagement(URL, client, StubBrain(), test_sqli=test_sqli)
        while (o := e.next_objective()) is not None:
            e.run(o)
        return any(f.check == "sqli" for f in e.findings)

    assert found(True) and not found(False)


def test_a_page_that_only_mentions_sql_errors_is_not_reported():
    def handler(request):  # any unknown value falls back to a help page about SQL errors
        known = request.url.params.get("id", "1") == "1"
        return httpx.Response(200, html=FORM + ("ok" if known else "How to fix SQL syntax errors"))

    client = _client(handler)
    assert sqli_check(client, [_page(client)]) == []
