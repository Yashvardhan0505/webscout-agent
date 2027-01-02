import httpx

from webscout import SafeClient
from webscout.cookies import cookies_check

URL = "http://127.0.0.1:3000/"
HTTPS = "https://example.test/"


def _client(cookie_lines, url=URL):
    def handler(request):
        h = [("set-cookie", c) for c in cookie_lines]
        return httpx.Response(200, headers=h, text="ok")

    return SafeClient(url, rate_per_second=1000, verified=True,
                      transport=httpx.MockTransport(handler))


def _titles(cookie_lines, url=URL):
    return sorted(f.title for f in cookies_check(_client(cookie_lines, url), url))


def test_session_cookie_without_httponly_is_high():
    assert "Session cookie readable by scripts" in _titles(["sessionid=abc; Path=/"])


def test_a_well_set_session_cookie_is_not_flagged_on_http():
    # HttpOnly + SameSite set; Secure is not required on an http target
    assert _titles(["PHPSESSID=abc; Path=/; HttpOnly; SameSite=Strict"]) == []


def test_secure_is_required_only_on_https():
    line = ["sid=abc; HttpOnly; SameSite=Lax"]
    assert _titles(line) == []  # http: can't fault a missing Secure
    assert "Session cookie allowed over plain HTTP" in _titles(line, HTTPS)


def test_a_non_session_cookie_is_only_flagged_for_samesite():
    assert _titles(["theme=dark; Path=/; HttpOnly"]) == ["Cookie has no SameSite setting"]


def test_samesite_none_session_cookie_is_flagged_medium_for_csrf():
    found = cookies_check(_client(["sessionid=abc; Path=/; HttpOnly; SameSite=None; Secure"]),
                          URL)
    titles = [f.title for f in found]
    assert "Session cookie sent on cross-site requests (SameSite=None)" in titles
    assert "Cookie has no SameSite setting" not in titles  # SameSite is set, just to None
    assert next(f for f in found if "SameSite=None" in f.title).severity == "medium"


def test_samesite_lax_session_cookie_has_no_csrf_or_missing_samesite_finding():
    assert _titles(["sessionid=abc; Path=/; HttpOnly; SameSite=Lax"]) == []


def test_the_cookie_value_never_appears_in_a_finding():
    found = cookies_check(_client(["token=SECRETVALUE; Path=/"]), URL)
    assert found and "SECRETVALUE" not in repr(found)


def test_a_logged_in_scan_still_sees_how_the_session_cookie_is_set():
    def handler(request):  # like PHP: the cookie is sent only to a visitor who has none
        new = "PHPSESSID" not in request.headers.get("cookie", "")
        return httpx.Response(200, headers={"set-cookie": "PHPSESSID=abc; path=/"} if new else {})

    client = SafeClient("http://127.0.0.1:3000/", rate_per_second=1e6, transport=httpx.MockTransport(handler))
    client._client.cookies.set("PHPSESSID", "mine")
    found = cookies_check(client, "http://127.0.0.1:3000/")
    assert "Session cookie readable by scripts" in [f.title for f in found]
    assert client._client.cookies["PHPSESSID"] == "mine"  # our own session is untouched
