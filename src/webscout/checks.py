"""Built-in checks. First one: security response headers.

Each check is a callable (SafeClient, base_url) -> list[Finding]. The pure
header logic lives in evaluate_headers() so it can be tested without a network.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

import httpx

from .client import SafeClient
from .errors import ScopeError
from .findings import Finding
from .fixes import GUIDANCE

# (header name, severity, title, detail, https_only)
_HEADER_RULES = [
    (
        "content-security-policy",
        "medium",
        "Missing Content-Security-Policy",
        "A CSP greatly reduces the impact of cross-site scripting (XSS).",
        False,
    ),
    (
        "x-content-type-options",
        "low",
        "Missing X-Content-Type-Options: nosniff",
        "Without nosniff, a browser may guess a response's type and run it unexpectedly.",
        False,
    ),
    (
        "referrer-policy",
        "low",
        "Missing Referrer-Policy",
        "Set a Referrer-Policy so full URLs are not leaked to other sites.",
        False,
    ),
    (
        "strict-transport-security",
        "medium",
        "Missing Strict-Transport-Security (HSTS)",
        "On an HTTPS site, HSTS keeps browsers from downgrading to HTTP.",
        True,
    ),
]


def _has_clickjacking_protection(headers: httpx.Headers) -> bool:
    if "x-frame-options" in headers:
        return True
    return "frame-ancestors" in headers.get("content-security-policy", "").lower()


class _MetaPolicies(HTMLParser):
    """Collects the policies a page may set in <meta> instead of a header."""

    def __init__(self) -> None:
        super().__init__()
        self.found: set[str] = set()

    def handle_starttag(self, tag, attrs) -> None:
        meta = {name: value or "" for name, value in attrs}
        if tag != "meta" or not meta.get("content", "").strip():
            return
        if meta.get("http-equiv", "").lower() == "content-security-policy":
            self.found.add("content-security-policy")
        if meta.get("name", "").lower() == "referrer":
            self.found.add("referrer-policy")


def evaluate_headers(response: httpx.Response, url: str) -> list[Finding]:
    headers = response.headers  # httpx.Headers: case-insensitive membership/get
    is_https = str(response.request.url).startswith("https://")
    findings: list[Finding] = []
    meta = _MetaPolicies()
    meta.feed(response.text)

    for name, severity, title, detail, https_only in _HEADER_RULES:
        if https_only and not is_https:
            continue
        if name not in headers and name not in meta.found:
            findings.append(Finding("security-headers", severity, title, url, detail))

    # headers only: browsers ignore frame-ancestors in a <meta> CSP
    if not _has_clickjacking_protection(headers):
        findings.append(
            Finding(
                "security-headers",
                "low",
                "No clickjacking protection",
                url,
                "Set X-Frame-Options or a CSP frame-ancestors directive.",
            )
        )

    server = headers.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(
            Finding(
                "security-headers",
                "info",
                "Server version disclosed",
                url,
                "The Server header reveals software versions that help an attacker.",
                evidence=f"Server: {server}",
            )
        )
    return findings


# ZAP's names for problems evaluate_headers can also decide
_SAME_AS = {
    "content security policy (csp) header not set": "Missing Content-Security-Policy",
    "x-content-type-options header missing": "Missing X-Content-Type-Options: nosniff",
    "missing anti-clickjacking header": "No clickjacking protection",
    "strict-transport-security header not set": "Missing Strict-Transport-Security (HSTS)",
    'server leaks version information via "server" http response header field':
        "Server version disclosed",
}
_DECIDABLE = {*_SAME_AS.values(), "Missing Referrer-Policy"}


def header_verdict(client: SafeClient, finding: Finding) -> str | None:
    """Settle a header finding by looking, or None if it is not one. A model can
    see that a header is missing and still pick the wrong label; code cannot."""
    title = _SAME_AS.get(finding.title.casefold(), finding.title)
    if title not in _DECIDABLE:
        return None
    try:
        found = evaluate_headers(client.get(finding.url), finding.url)
    except (httpx.HTTPError, ScopeError) as exc:
        return f"INCONCLUSIVE: could not fetch the page again ({exc})"
    match = next((f for f in found if f.title == title), None)
    if match is None:
        return "FALSE ALARM (checked in code): a fresh response does not have this problem."
    return f"CONFIRMED (checked in code): a fresh response has this problem. {match.detail}"


def proof_verdict(client: SafeClient, finding: Finding) -> str | None:
    """Confirm a bug one of WebScout's own probes proved, if the same proof comes
    back in a fresh response; otherwise None, so the brain judges it."""
    if finding.check not in ("xss", "sqli") or not finding.evidence:
        return None
    try:
        body = client.get(finding.url).text
    except (httpx.HTTPError, ScopeError):
        return None
    if finding.evidence not in re.sub(r"\s+", " ", body):  # evidence has its spaces collapsed
        return None
    fix = GUIDANCE.get(finding.title, "")
    return "CONFIRMED (checked in code): the same proof came back." + (f" Fix: {fix}." if fix else "")


def security_headers_check(client: SafeClient, base_url: str) -> list[Finding]:
    return evaluate_headers(client.get(base_url), base_url)
