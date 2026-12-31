import httpx
import pytest

from webscout.checks import WEAK_CSP, evaluate_headers


def _resp(url, headers):
    return httpx.Response(200, headers=headers, request=httpx.Request("GET", url))


def test_missing_headers_flagged():
    titles = {f.title for f in evaluate_headers(_resp("http://example.com/", {}), "u")}
    assert "Missing Content-Security-Policy" in titles
    assert "Missing X-Content-Type-Options: nosniff" in titles
    assert "No clickjacking protection" in titles
    # HSTS is only meaningful on HTTPS, so an HTTP site must not be flagged for it
    assert not any("HSTS" in t for t in titles)


def test_hsts_flagged_on_https_only():
    titles = {f.title for f in evaluate_headers(_resp("https://example.com/", {}), "u")}
    assert any("HSTS" in t for t in titles)


def test_good_headers_pass():
    headers = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
    }
    titles = {f.title for f in evaluate_headers(_resp("http://example.com/", headers), "u")}
    assert "Missing Content-Security-Policy" not in titles
    assert "Missing X-Content-Type-Options: nosniff" not in titles
    assert "No clickjacking protection" not in titles  # frame-ancestors covers it


def test_server_version_disclosure():
    f = evaluate_headers(_resp("http://example.com/", {"server": "Apache/2.4.71"}), "u")
    assert any(x.title == "Server version disclosed" for x in f)
    # a server banner with no version should not be flagged
    f2 = evaluate_headers(_resp("http://example.com/", {"server": "cloudflare"}), "u")
    assert not any(x.title == "Server version disclosed" for x in f2)


def _titles_for_page(html):
    request = httpx.Request("GET", "http://example.com/")
    return {f.title for f in evaluate_headers(httpx.Response(200, html=html, request=request), "u")}


def test_meta_policies_count_but_not_for_clickjacking():
    titles = _titles_for_page(
        """<META http-equiv="Content-Security-Policy" content="frame-ancestors 'none'">
        <meta name="referrer" content="no-referrer">"""
    )
    assert "Missing Content-Security-Policy" not in titles
    assert "Missing Referrer-Policy" not in titles
    assert "No clickjacking protection" in titles  # browsers ignore it in <meta>


def test_commented_out_or_empty_meta_does_not_count():
    titles = _titles_for_page(
        """<!-- <meta http-equiv="Content-Security-Policy" content="default-src 'self'"> -->
        <meta name="referrer" content="">"""
    )
    assert {"Missing Content-Security-Policy", "Missing Referrer-Policy"} <= titles


def _titles(**headers):
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    return {f.title for f in evaluate_headers(_resp("https://example.com/", headers), "u")}


@pytest.mark.parametrize("name, value, title, useless", [
    ("x-content-type-options", "banana", "Missing X-Content-Type-Options: nosniff", True),
    ("x-content-type-options", "NoSniff", "Missing X-Content-Type-Options: nosniff", False),
    ("strict-transport-security", "max-age=0", "Missing Strict-Transport-Security (HSTS)", True),
    ("strict-transport-security", "includeSubDomains; Max-Age=300",
     "Missing Strict-Transport-Security (HSTS)", False),
    ("referrer-policy", "unsafe-url", "Missing Referrer-Policy", True),
    ("referrer-policy", "no-referrer, strict-origin-when-cross-origin",
     "Missing Referrer-Policy", False),
    ("x-frame-options", "ALLOWALL", "No clickjacking protection", True),
    ("x-frame-options", "SAMEORIGIN, SAMEORIGIN", "No clickjacking protection", False),
    ("content-security-policy", "frame-ancestors *", "No clickjacking protection", True),
])
def test_a_header_counts_only_if_its_value_protects(name, value, title, useless):
    assert (title in _titles(**{name: value})) is useless


@pytest.mark.parametrize("policy, weak", [
    ("default-src * 'unsafe-inline'", True),
    ("upgrade-insecure-requests", True),
    ("default-src 'self'; script-src 'self' 'unsafe-inline'", True),
    ("script-src https:", True),
    ("script-src 'nonce-abc' *", True),
    ("default-src 'self'", False),
    ("default-src 'none'; style-src 'unsafe-inline'", False),
    ("script-src 'nonce-abc' 'unsafe-inline'", False),
    ("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'", False),
    ("upgrade-insecure-requests, script-src 'self'", False),
])
def test_weak_csp(policy, weak):
    titles = _titles(content_security_policy=policy)
    assert (WEAK_CSP in titles) is weak and "Missing Content-Security-Policy" not in titles


def test_a_useless_value_is_shown_as_evidence():
    found = evaluate_headers(_resp("http://e.com/", {"referrer-policy": "unsafe-url"}), "u")
    assert any(f.evidence == "referrer-policy: unsafe-url" for f in found)


@pytest.mark.parametrize("url, severity", [
    ("https://example.dev/", "info"),
    ("https://shop.example.app/", "info"),
    ("https://example.com/", "medium"),
    ("https://dev.example.com/", "medium"),
])
def test_missing_hsts_is_only_a_note_where_browsers_always_use_https(url, severity):
    [hsts] = [f for f in evaluate_headers(_resp(url, {}), url) if "HSTS" in f.title]
    assert hsts.severity == severity
    assert ("already use HTTPS" in hsts.detail) == (severity == "info")
