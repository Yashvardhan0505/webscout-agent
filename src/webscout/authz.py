"""Active access-control check: re-request each page that was mapped while logged
in, this time with no session, and report any that still serve their logged-in
content to an anonymous visitor.

Safe and read-only: every probe is a GET of a page the scan already reached while
logged in, sent with a fresh client that carries no cookies. A page is flagged
only when the same `logged_in_text` marker the login used comes back without a
session, so a page behind a working login (which redirects or shows the login
form) is never a false alarm.

shortcut: this catches a MISSING authentication check (a page open to everyone).
It does not catch horizontal IDOR - one user reaching another user's object by
changing an id - which needs two accounts; add that as a second, opt-in check.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from .errors import ScopeError
from .findings import Finding
from .xss import _build, _snippet, path_ids

PRIVATE_TITLE = "Private page open to everyone"
# a page that asks for a login, even when it answers 200 at the private address itself
_LOGIN_FORM = re.compile(
    r"""type=["']?password|action=["']?[^"'>]*(?:log|sign)[-_]?in""", re.IGNORECASE)


def _under(url: str, private: str) -> bool:
    path = unquote(urlsplit(url).path)
    return path == private or path.startswith(private.rstrip("/") + "/")


def _look(anon, url: str) -> tuple[str, str]:
    """("open", "closed", "missing" or "unknown", page text) for a visitor who is not logged in."""
    try:
        response = anon.settle(url)  # /orders often only redirects to /orders/
    except (httpx.HTTPError, ScopeError):
        return "unknown", ""
    if response.status_code == 404:
        return "missing", ""
    moved = urlsplit(str(response.url)).path.rstrip("/") != urlsplit(url).path.rstrip("/")
    if moved or response.status_code in (401, 403) or _LOGIN_FORM.search(response.text):
        return "closed", ""
    return ("open" if response.status_code == 200 else "unknown"), response.text


def private_pages_check(client, base_url: str, private, pages, *,
                        max_requests: int = 40) -> list[Finding]:
    """Open every address the owner calls private, and the mapped pages below it, without a
    session. One that opens is reported; one that could not be judged counts as not tested."""
    findings: list[Finding] = []
    anon = client.without_session()
    # some sites answer every address with the same page, which says nothing about this one
    _, nothing = _look(anon, urljoin(base_url, f"/ws{secrets.token_hex(6)}"))
    seen: set[str] = set()
    sent = 0
    for path in private:
        urls = [urljoin(base_url, path), *(url for url, _ in pages if _under(url, path))]
        urls = [url for url in dict.fromkeys(urls) if url not in seen]
        seen.update(urls)
        results = []
        for url in urls:
            if sent >= max_requests:
                client.untested += 1
                continue
            sent += 1
            result, text = _look(anon, url)
            results.append(result)
            if result == "unknown" or (result == "open" and text == nothing):
                client.untested += 1
            elif result == "open":
                findings.append(Finding(
                    "private", "high", PRIVATE_TITLE, url,
                    f"The rules file lists {path} as private, but this page opens for a visitor "
                    "who is not logged in.",
                    evidence="HTTP 200 without logging in"))
        if results and set(results) == {"missing"}:  # nothing there: a typing mistake, perhaps
            client.untested += 1
    return findings


def confirm_private(client, url: str) -> bool:
    return _look(client.without_session(), url)[0] == "open"


def missing_auth_check(authed_client, pages, logged_in_text, *,
                       max_requests: int = 40) -> list[Finding]:
    """Report pages whose logged-in content is served to a request with no session.
    `pages` are the HTML pages mapped while logged in; `logged_in_text` is the marker
    that only a logged-in page shows. A page with an id in its address that opens without a
    session is noted too: only the owner knows if /product/5 or /orders/5 is meant to be public."""
    findings: list[Finding] = []
    noted: set[str] = set()  # one note per kind of page, not one per product
    if not logged_in_text:
        return findings
    anon = authed_client.without_session()
    sent = 0
    for url, authed in pages:
        # only pages we actually saw logged in (the marker proves that view)
        if "html" not in authed.headers.get("content-type", "").lower() \
                or logged_in_text not in authed.text:
            continue
        if sent >= max_requests:
            authed_client.untested += 1
            continue
        try:
            resp = anon.get(url)
            sent += 1
        except Exception:  # off-scope/risky/unreachable: skip
            authed_client.untested += 1
            continue
        if resp.status_code == 200 \
                and "html" in resp.headers.get("content-type", "").lower() \
                and logged_in_text in resp.text:  # logged-in view served with no session
            findings.append(Finding(
                "authz", "high", "Broken access control (missing authentication)", url,
                "This page serves its logged-in content to a visitor with no session, so "
                "anyone can open it without logging in.",
                evidence=_snippet(resp.text, logged_in_text),
            ))
        elif (ids := path_ids(url)) and resp.status_code == 200 \
                and not _LOGIN_FORM.search(resp.text) \
                and (kind := _build(url, dict.fromkeys(ids, ""))) not in noted:
            noted.add(kind)
            findings.append(Finding(
                "authz", "info", "Page with an id opens without a login", url,
                "Anyone can open this page. That is normal for a product, but not for an order or "
                "an account. If it should be private, list its path under `private` in the rules "
                "file and scan again.",
            ))
    return findings
