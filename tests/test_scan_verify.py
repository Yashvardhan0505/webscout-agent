import httpx

from webscout.verify import make_token, verify_ownership, verify_via_file


def test_verify_via_file_matches_token_at_well_known():
    token = make_token()

    def handler(request):
        assert request.url.path == "/.well-known/webscout-verify.txt"
        return httpx.Response(200, text=f"{token}\n")

    assert verify_via_file(
        "http://example.com", token, transport=httpx.MockTransport(handler)
    )


def test_verify_via_file_rejects_when_absent():
    transport = httpx.MockTransport(lambda r: httpx.Response(404, text="not found"))
    assert not verify_via_file("http://example.com", "tok", transport=transport)


def test_verify_ownership_local_is_automatic():
    # no network: loopback needs no proof
    assert verify_ownership("http://127.0.0.1:3000", "ignored")


def test_verify_ownership_remote_uses_file():
    token = make_token()
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text=token))
    assert verify_ownership("http://example.com", token, transport=transport)
    bad = httpx.MockTransport(lambda r: httpx.Response(200, text="other"))
    assert not verify_ownership("http://example.com", token, transport=bad)


def test_verify_via_file_rejects_spa_catch_all_with_guessable_token():
    # regression: an SPA serves index.html (200) at every path; a short token that
    # appears in that page must not count as proof of ownership
    page = "<!doctype html><html><body>webscout-verify=</body></html>"
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text=page))
    for token in ("html", "webscout-verify=", "<"):
        assert not verify_via_file("http://example.com", token, transport=transport)


def test_verify_via_file_rejects_valid_token_embedded_in_page():
    # a page that merely echoes the token (e.g. reflected from a query) is not the file
    token = make_token()
    page = f"<html>search results for {token}</html>"
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text=page))
    assert not verify_via_file("http://example.com", token, transport=transport)
