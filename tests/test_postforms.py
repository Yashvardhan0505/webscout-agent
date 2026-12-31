from urllib.parse import parse_qs

import httpx
import pytest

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


def test_stored_xss_found_despite_another_required_field():
    # a second required field ("name") must be filled or the POST is rejected; the old
    # code left it empty, so nothing was stored and the stored XSS was missed.
    form = ('<form method="post" action="/gb"><input name="name" required>'
            '<textarea name="msg"></textarea><button name="b">go</button></form>')
    saved: list[str] = []

    def handler(request):
        if request.method == "POST":
            data = _submitted(request)
            if not data.get("name"):  # required: an empty submission is rejected
                return httpx.Response(400, html="name required")
            saved.append(data.get("msg", ""))
            return httpx.Response(200, html="<p>thanks</p>")
        return httpx.Response(200, html=form + "".join(f"<p>{v}</p>" for v in saved))

    client = _client(handler)
    findings = post_form_check(client, [_page(client)])
    assert any(f.title == "Stored cross-site scripting (XSS)" for f in findings)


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


def _shell(*, vulnerable):
    """A ping-style POST form; when vulnerable, a shell evaluates an injected
    `echo tag=$((a*b))`, so the product appears in the output."""
    import re

    def handler(request):
        if request.method == "POST":
            ip = _submitted(request).get("ip", "")
            out = ""
            m = re.search(r"echo (WSc\d+x\d+)=\$\(\((\d+)\*(\d+)\)\)", ip)
            if vulnerable and m and any(s in ip for s in (";", "|")):
                out = f"{m.group(1)}={int(m.group(2)) * int(m.group(3))}"
            return httpx.Response(200, html=f"<pre>PING {ip}\n{out}</pre>")
        return httpx.Response(
            200, html='<form method="post" action="/exec">'
                      '<input name="ip"><button name="Submit">go</button></form>')

    return handler


def test_command_injection_is_found_by_the_computed_output():
    client = _client(_shell(vulnerable=True))
    findings = post_form_check(client, [_page(client, "exec")])
    cmd = [f for f in findings if f.check == "command"]
    assert len(cmd) == 1 and cmd[0].severity == "critical"
    assert "OS command injection" in cmd[0].title


def _cmd_exe(*, vulnerable, newline="\r\n"):
    """The same form on Windows, where only `&` and `set /a` mean anything."""
    import re

    def handler(request):
        if request.method == "POST":
            ip = _submitted(request).get("ip", "")
            m = re.search(r"& echo (WSc\d+x\d+=)& set /a (\d+)\*(\d+)$", ip)
            out = f"{m[1]}{newline}{int(m[2]) * int(m[3])}" if vulnerable and m else ""
            return httpx.Response(200, html=f"<pre>PING {ip}\n{out}</pre>")
        return httpx.Response(200, html='<form method="post" action="/exec"><input name="ip"></form>')

    return handler


@pytest.mark.parametrize("newline", ["\r\n", "<br />\r\n"])
def test_command_injection_is_found_and_confirmed_on_windows(newline):
    from webscout.checks import proof_verdict
    client = _client(_cmd_exe(vulnerable=True, newline=newline))
    [cmd] = [f for f in post_form_check(client, [_page(client, "exec")]) if f.check == "command"]
    assert "CONFIRMED" in proof_verdict(client, cmd)


def test_a_page_that_repeats_the_windows_payload_is_not_flagged():
    client = _client(_cmd_exe(vulnerable=False))
    findings = post_form_check(client, [_page(client, "exec")])
    assert not any(f.check == "command" for f in findings)


def test_a_safe_shell_form_is_not_flagged():
    client = _client(_shell(vulnerable=False))
    findings = post_form_check(client, [_page(client, "exec")])
    assert not any(f.check == "command" for f in findings)


def test_confirm_command_injection_reproves_in_code():
    from webscout.checks import proof_verdict
    from webscout.findings import Finding
    client = _client(_shell(vulnerable=True))
    f = Finding("command", "critical", "OS command injection", URL + "exec", "", "WSc1x1=1")
    verdict = proof_verdict(client, f)
    assert verdict and "CONFIRMED" in verdict
