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
