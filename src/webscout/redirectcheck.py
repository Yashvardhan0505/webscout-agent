"""Look for open redirects: a link on the site that will forward a visitor to any
other site. Attackers use these to make a trusted link land on a phishing page.

Proof, not a guess: put a canary host we control in a redirect-looking parameter
and report it only if the server answers with a redirect whose destination is
that canary. follow_redirects is off on the client, so the canary is never
fetched. Two payloads, because a weak filter often blocks `https://evil` but not
the protocol-relative `//evil`, which a browser still follows off-site.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx

from .errors import ScopeError
from .findings import Finding
from .xss import _build

_CANARY = "webscout-redirect.example"  # reserved name, never resolves; we never fetch it
_PAYLOADS = (f"https://{_CANARY}/", f"//{_CANARY}/")
_REDIRECTS = {301, 302, 303, 307, 308}
# a parameter worth trying: its name, or its current value looking like a link
_NAME = re.compile(r"redirect|return|next|dest|continue|goto|forward|redir|url|link|^to$|^out$",
                   re.IGNORECASE)
_URLISH = re.compile(r"\A(?:https?:)?//|\A/\w|\.php|\.html?|\.aspx?", re.IGNORECASE)


class _Links(HTMLParser):
    """Every href/src/action with a query string, so a redirect link on the page
    is tried even when the page itself carries no parameter."""
    def __init__(self):
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src", "action") and value and "?" in value:
                self.urls.append(value)


def _candidates(page_url, html):
    urls = [page_url]
    parser = _Links()
    parser.feed(html or "")
    urls += [urljoin(page_url, u) for u in parser.urls]
    for url in urls:
        parts = urlsplit(url)
        fields = dict(parse_qsl(parts.query, keep_blank_values=True))
        base = url.split("?", 1)[0]
        for name, value in fields.items():
            if _NAME.search(name) or _URLISH.match(value):
                yield base, fields, name


def goes_to_canary(response: httpx.Response) -> bool:
    if response.status_code not in _REDIRECTS:
        return False
    target = urljoin(str(response.request.url), response.headers.get("location", ""))
    return urlsplit(target).hostname == _CANARY


def open_redirect_check(client, pages, *, max_requests: int = 40) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    for page_url, response in pages:
        for action, fields, param in _candidates(page_url, response.text):
            if sent >= max_requests:
                return findings
            if (action, param) in seen:
                continue
            seen.add((action, param))
            for payload in _PAYLOADS:
                url = _build(action, {**fields, param: payload})
                if client.is_risky(url):
                    continue
                try:
                    r = client.get(url)
                    sent += 1
                except (httpx.HTTPError, ScopeError):
                    continue
                if goes_to_canary(r):
                    findings.append(Finding(
                        "redirect", "medium", "Open redirect", url,
                        f"The {param} parameter sets where the site forwards a visitor, with no "
                        "check, so a crafted link can send them to any other site.",
                        evidence=f"redirects to {r.headers['location']}",
                    ))
                    break
    return findings
