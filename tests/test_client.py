import httpx
import pytest

from webscout.client import SafeClient
from webscout.errors import ScopeError, VerificationError


def _ok_transport():
    return httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))


def test_local_target_allowed_without_verification():
    with SafeClient(
        "http://127.0.0.1:3000", transport=_ok_transport(), rate_per_second=1000
    ) as c:
        assert c.get("http://127.0.0.1:3000/health").status_code == 200


def test_out_of_scope_url_blocked_before_any_request():
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200)

    with SafeClient(
        "http://127.0.0.1:3000",
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    ) as c:
        with pytest.raises(ScopeError):
            c.get("http://evil.com/")

    assert sent == []  # nothing left the process


def test_unverified_remote_target_refused():
    with pytest.raises(VerificationError):
        SafeClient("http://example.com", transport=_ok_transport())


def test_verified_remote_target_allowed():
    with SafeClient(
        "http://example.com",
        verified=True,
        transport=_ok_transport(),
        rate_per_second=1000,
    ) as c:
        assert c.get("http://example.com/").status_code == 200


def test_offsite_redirect_is_not_followed():
    def handler(request):
        if request.url.host == "example.com":
            return httpx.Response(302, headers={"Location": "http://evil.com/"})
        return httpx.Response(200, text="SHOULD NEVER BE REACHED")

    with SafeClient(
        "http://example.com",
        verified=True,
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    ) as c:
        resp = c.get("http://example.com/redirect")
        assert resp.status_code == 302
        assert not c.location_in_scope(resp)  # off-site redirect flagged, not followed


def test_same_site_redirect_is_in_scope():
    def handler(request):
        return httpx.Response(302, headers={"Location": "/dashboard"})

    with SafeClient(
        "http://example.com",
        verified=True,
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    ) as c:
        resp = c.get("http://example.com/login")
        assert c.location_in_scope(resp)
