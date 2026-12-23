import json
from urllib.parse import parse_qs

import httpx

from webscout import SafeClient
from webscout.authsqli import auth_sqli_check

URL = "http://127.0.0.1:3000/"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _vals(request):
    raw = request.content.decode() if request.content else ""
    try:
        return json.loads(raw)
    except ValueError:
        return {k: v[0] for k, v in parse_qs(raw).items()}


def _injected(request):
    return " ".join(str(v) for v in _vals(request).values())


def _any_value_ends_with_quote(request):
    return any(str(v).rstrip().endswith("'") for v in _vals(request).values())


def test_detects_login_authentication_bypass():
    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(200, json={"authentication": {"token": "s3cret-token"}})
        return httpx.Response(401, json={"message": "Invalid email or password"})

    findings = auth_sqli_check(_client(handler), [], URL, script_text='q("/rest/user/login")')
    assert len(findings) == 1
    assert "authentication bypass" in findings[0].title
    assert "s3cret-token" not in findings[0].evidence  # the token is never put in a finding


def test_detects_error_based_login():
    def handler(request):
        if _any_value_ends_with_quote(request):
            return httpx.Response(500, text="near \"'\": syntax error (sqlite3)")
        return httpx.Response(401, text="Invalid email or password")

    findings = auth_sqli_check(_client(handler), [], URL, script_text='"/api/login"')
    assert findings and "error-based" in findings[0].title


def test_detects_bypass_when_failure_is_200_and_success_redirects():
    # the form answers 200 on a failed login and 302s away on a good one, so the old
    # 2xx-vs-non-2xx signal saw nothing; the outcome comparison catches it.
    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(302, headers={"location": "/dashboard"})
        return httpx.Response(200, text="Invalid email or password")

    findings = auth_sqli_check(_client(handler), [], URL, script_text='"/rest/user/login"')
    assert len(findings) == 1 and "authentication bypass" in findings[0].title


def test_no_false_positive_when_injected_input_is_rejected():
    # the injected value is rejected (400), a different outcome but not a login success.
    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(400, text="Bad request")
        return httpx.Response(200, text="Invalid email or password")

    assert auth_sqli_check(_client(handler), [], URL, script_text='"/rest/user/login"') == []


def test_injected_redirect_back_to_login_is_not_a_bypass():
    # failure re-renders (200); the injected value 302s back to the login page, which is
    # still a rejection, not a success - the only thing stopping a false alarm here.
    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(302, headers={"location": "/login"})
        return httpx.Response(200, text="Invalid")

    assert auth_sqli_check(_client(handler), [], URL, script_text='"/login"') == []


def test_no_false_positive_on_a_sound_login():
    def handler(request):
        return httpx.Response(401, json={"message": "Invalid email or password"})

    assert auth_sqli_check(_client(handler), [], URL, script_text='"/rest/user/login"') == []


def test_discovers_and_tests_a_post_login_form():
    html = ('<form method="post" action="/login">'
            '<input name="user"><input name="pw" type="password"></form>')
    page = (URL + "login",
            httpx.Response(200, html=html, request=httpx.Request("GET", URL + "login")))

    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(200, text="Welcome back")
        return httpx.Response(401, text="bad login")

    findings = auth_sqli_check(_client(handler), [page], URL)
    assert len(findings) == 1 and "login form field user" in findings[0].detail


def test_confirm_login_sqli_reproves_a_bypass():
    from webscout.authsqli import confirm_login_sqli

    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(200, text="ok")
        return httpx.Response(401, text="no")

    assert confirm_login_sqli(_client(handler), URL + "rest/user/login")
    sound = _client(lambda r: httpx.Response(401, text="no"))
    assert confirm_login_sqli(sound, URL + "rest/user/login") is None


def test_proof_verdict_confirms_a_login_finding_in_code():
    from webscout.checks import proof_verdict
    from webscout.findings import Finding

    def handler(request):
        if "or 1=1" in _injected(request).lower():
            return httpx.Response(200, text="ok")
        return httpx.Response(401, text="no")

    finding = Finding("sqli", "high", "SQL injection (login authentication bypass)",
                      URL + "rest/user/login", "detail", "benign ...; bypass ...")
    verdict = proof_verdict(_client(handler), finding)
    assert verdict and verdict.startswith("CONFIRMED (checked in code)")
    assert "parameterised" in verdict  # carries the fix
