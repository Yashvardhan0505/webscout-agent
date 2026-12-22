import httpx

from webscout.checks import evaluate_headers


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
