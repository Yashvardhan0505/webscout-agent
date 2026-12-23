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

from .findings import Finding
from .xss import _snippet


def missing_auth_check(authed_client, pages, logged_in_text, *,
                       max_requests: int = 40) -> list[Finding]:
    """Report pages whose logged-in content is served to a request with no session.
    `pages` are the HTML pages mapped while logged in; `logged_in_text` is the marker
    that only a logged-in page shows."""
    findings: list[Finding] = []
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
    return findings
