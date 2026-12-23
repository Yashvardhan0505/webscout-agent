import httpx

from webscout import SafeClient
from webscout.authz import missing_auth_check
from webscout.checks import proof_verdict
from webscout.findings import Finding

URL = "http://127.0.0.1:3000/"
HTML = {"content-type": "text/html"}


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _site():
    """/account leaks its logged-in view to anyone; /safe redirects to login when
    there is no session cookie."""
    def handler(request):
        signed_in = "session=" in request.headers.get("cookie", "")
        if request.url.path == "/account":
            return httpx.Response(200, headers=HTML, html="<p>Welcome back Logout</p>")
        if request.url.path == "/safe":
            if signed_in:
                return httpx.Response(200, headers=HTML, html="<p>Secret Logout</p>")
            return httpx.Response(302, headers={"location": "/login"})
        return httpx.Response(404, html="x")
    return handler


def _pages():  # the two pages as seen while logged in (both show the marker)
    return [
        (URL + "account", httpx.Response(200, headers=HTML, html="<p>Welcome back Logout</p>")),
        (URL + "safe", httpx.Response(200, headers=HTML, html="<p>Secret Logout</p>")),
    ]


def test_missing_auth_is_found_when_a_logged_in_page_opens_without_a_session():
    found = missing_auth_check(_client(_site()), _pages(), "Logout")
    urls = [f.url for f in found]
    assert URL + "account" in urls      # served its logged-in view with no session
    assert URL + "safe" not in urls     # redirects to login with no session: fine
    assert found[0].severity == "high" and found[0].check == "authz"


def test_a_page_properly_behind_login_is_not_flagged():
    only_safe = [(URL + "safe", httpx.Response(200, headers=HTML, html="<p>Secret Logout</p>"))]
    assert missing_auth_check(_client(_site()), only_safe, "Logout") == []


def test_authz_confirms_by_refetching_without_a_session():
    f = Finding("authz", "high", "Broken access control (missing authentication)",
                URL + "account", "", "Welcome back Logout")
    verdict = proof_verdict(_client(_site()), f)
    assert verdict and "CONFIRMED" in verdict
