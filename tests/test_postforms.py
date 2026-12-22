from urllib.parse import parse_qs

import httpx

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.postforms import post_form_check

URL = "http://127.0.0.1:3000/"
FORM = '<form method="post" action="/gb"><textarea name="msg"></textarea><button name="b">go</button></form>'


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _submitted(request):
    return {k: v[0] for k, v in parse_qs(request.content.decode()).items()}


def _page(client, path="gb"):
    return (URL + path, client.get(URL + path))


def _guestbook(*, escape=False, store=True):
    """A guestbook: POST stores a message, GET shows the form and the entries."""
    saved: list[str] = []

    def handler(request):
        if request.method == "POST":
            if store:
                saved.append(_submitted(request).get("msg", ""))
            return httpx.Response(200, html="<p>thanks</p>")
        entries = "".join(f"<p>{v.replace('<', '&lt;') if escape else v}</p>" for v in saved)
        return httpx.Response(200, html=FORM + entries)

    return handler


def test_finds_stored_xss():
    client = _client(_guestbook())
    findings = post_form_check(client, [_page(client)])
    assert len(findings) == 1
    assert findings[0].title == "Stored cross-site scripting (XSS)"
    assert "<x>" in findings[0].evidence


def test_escaped_output_is_not_flagged():
    client = _client(_guestbook(escape=True))
    assert post_form_check(client, [_page(client)]) == []


def test_finds_reflected_post_xss_when_not_stored():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, html=f"<p>you said {_submitted(request).get('msg', '')}</p>")
        return httpx.Response(200, html=FORM)

    client = _client(handler)
    findings = post_form_check(client, [_page(client)])
    assert len(findings) == 1 and findings[0].title == "Reflected cross-site scripting (XSS)"


def test_finds_create_time_sql_error():
    def handler(request):
        if request.method == "POST" and "'" in _submitted(request).get("msg", ""):
            return httpx.Response(500, html="near \"'\": syntax error (sqlite3)")
        return httpx.Response(200, html=FORM)

    client = _client(handler)
    findings = post_form_check(client, [_page(client)])
    assert any("SQL injection (error-based, form)" == f.title for f in findings)


def test_login_forms_are_left_to_the_auth_check():
    login = '<form method="post" action="/login"><input name="u"><input name="p" type="password"></form>'

    def handler(request):
        # would reflect, but this is a login form, so post_form_check must skip it
        if request.method == "POST":
            return httpx.Response(200, html=f"<p>{_submitted(request)}</p>")
        return httpx.Response(200, html=login)

    client = _client(handler)
    assert post_form_check(client, [(URL + "login", client.get(URL + "login"))]) == []


def test_gate_skips_without_allow_state_changing():
    posted = []

    def handler(request):
        if request.method == "POST":
            posted.append(str(request.url))
        return httpx.Response(200, html=FORM)

    eng = Engagement(URL, _client(handler), StubBrain(), test_post_write=True,
                     allow_state_changing=False)
    eng._pages = [_page(eng._client)]
    result = eng._post_write()
    assert "skipped" in result and posted == []  # the gate wrote nothing


def test_engage_surfaces_stored_xss_only_when_allowed():
    client = _client(_guestbook())
    eng = Engagement(URL, client, StubBrain(), test_post_write=True, allow_state_changing=True)
    eng._pages = [_page(eng._client)]
    result = eng._post_write()
    assert "finding(s)" in result
    assert [f.title for f in eng.findings] == ["Stored cross-site scripting (XSS)"]
