"""Check for web cache poisoning: a page that copies the X-Forwarded-Host header into its
content, behind a cache that stores the result for everyone.

Real visitors must never get a poisoned page, so:
  - every request uses a made-up address (a random query value) that nobody else opens;
  - an ordinary request goes first. A cache that ignores the query then already holds the
    clean page, and answers the test request with it instead of storing ours;
  - if that first answer came from a cache, the query is ignored, and the page is left alone.
The proof is the made-up host coming back to a later request that never sent it.

shortcut: tries X-Forwarded-Host only, the most common such header. With a cache that
ignores the query AND drops its copy between our first two requests, a visitor could still
see a broken link until that copy expires; leave `cache` out of the checks if that matters.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urldefrag, urlsplit

import httpx

from .errors import ScopeError
from .findings import Finding

TITLE = "Web cache poisoning (X-Forwarded-Host)"
MAX_PAGES = 20
_NAME = "webscout-cache-test"


def _fresh(url: str) -> str:
    return f"{url}{'&' if urlsplit(url).query else '?'}{_NAME}={secrets.token_hex(6)}"


def _from_cache(response) -> bool:
    if response.headers.get("age", "0").strip() not in ("", "0"):
        return True
    return any("cache" in name and name != "cache-control" and re.search(r"\b(hit|stale)\b", value, re.I)
               for name, value in response.headers.items())


def poison_finding(client, url: str) -> Finding | None | bool:
    """A finding, None when the page is fine, or False when it could not be tested safely."""
    if _from_cache(client.get(_fresh(url))):
        return False
    host = f"webscout-{secrets.token_hex(6)}.example"
    test = _fresh(url)

    def shows(response) -> bool:
        return host in response.text or host in response.headers.get("location", "")

    if not shows(client.get(test, headers={"X-Forwarded-Host": host})) or not shows(client.get(test)):
        return None
    return Finding(
        "cache", "high", TITLE, url,
        "The page copies the X-Forwarded-Host header into its content and a cache stores the "
        "result, so one request can change the links or scripts every later visitor gets.",
        evidence="sent a made-up X-Forwarded-Host once; a second request without it got the "
                 "made-up host back. Tested on an address nobody else uses")


def cache_check(client, pages) -> tuple[list[Finding], int, int]:
    """Returns the findings, pages tested, and pages left alone because of their cache."""
    # one address per path: /item?id=1 and /item?id=2 come from the same code
    urls = list({urlsplit(u).path: urldefrag(u).url for u, _ in reversed(pages)}.values())[::-1]
    client.untested += len(urls[MAX_PAGES:])
    found, tested, left_alone = [], 0, 0
    for url in urls[:MAX_PAGES]:
        try:
            result = poison_finding(client, url)
        except (httpx.HTTPError, ScopeError):
            client.untested += 1
            continue
        if result is False:
            left_alone += 1
            continue
        tested += 1
        if result:
            found.append(result)
    return found, tested, left_alone
