import httpx

from webscout import SafeClient
from webscout.cors import cors_check
from webscout.runner import run_scan

URL = "http://127.0.0.1:3000/"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _reflects(origin_echo=True, creds=False, star=False):
    def handler(request):
        origin = request.headers.get("origin", "")
        acao = "*" if star else (origin if origin_echo else "")
        headers = {}
        if acao:
            headers["access-control-allow-origin"] = acao
        if creds:
            headers["access-control-allow-credentials"] = "true"
        return httpx.Response(200, text="ok", headers=headers)
    return handler


def test_reflected_origin_is_flagged_medium():
    findings = cors_check(_client(_reflects()), URL)
    assert len(findings) == 1
    assert findings[0].title == "Permissive CORS policy (any origin reflected)"
    assert findings[0].severity == "medium"


def test_reflected_origin_with_credentials_is_high():
    findings = cors_check(_client(_reflects(creds=True)), URL)
    assert len(findings) == 1 and findings[0].severity == "high"
    assert "session" in findings[0].detail


def test_wildcard_without_credentials_is_not_flagged():
    # a plain public API (ACAO: *) is intentional and not a finding
    assert cors_check(_client(_reflects(star=True)), URL) == []


def test_wildcard_with_credentials_is_flagged_low():
    findings = cors_check(_client(_reflects(star=True, creds=True)), URL)
    assert len(findings) == 1 and findings[0].severity == "low"


def test_no_cors_headers_is_not_flagged():
    assert cors_check(_client(_reflects(origin_echo=False)), URL) == []


def test_run_scan_includes_the_cors_check():
    findings = run_scan(URL, verified=True, transport=httpx.MockTransport(_reflects(creds=True)))
    assert any(f.check == "cors" for f in findings)
