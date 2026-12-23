"""Opt-in, two-account access-control check: for each of account A's URLs that
carries an id-like value, request the same URL as account B and report any object
B can read that belongs to A - a horizontal IDOR (broken object-level access
control).

Read-only: every probe is a GET of a URL the scan already mapped while logged in
as A, plus the same URL with a different id (to prove the id selects an object)
and the same URL fetched as B. Nothing is written. It needs two test accounts you
own (A's session and B's), set up in the Rules of Engagement.

shortcut: compares whole normalised bodies, so a page that embeds a per-request
token (CSRF nonce) differs between the two fetches and is missed (a false
negative, never a false alarm). It covers ids in the query and in the path, not ones
sent in a header.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from .findings import Finding
from .xss import ID, PathId, _build, _snippet, path_ids


def _norm(body: str) -> str:
    return re.sub(r"\s+", " ", body).strip()


def _mutate(value: str) -> str:
    """A different id of the same shape, to check the id selects an object."""
    if value.isdigit():
        return "2" if value == "1" else str(int(value) + 1)
    return ("0" if value[0] != "0" else "1") + value[1:]  # flip the first hex digit


def idor_check(client_a, client_b, pages, *, max_requests: int = 40) -> list[Finding]:
    """`client_a` is logged in as A (whose pages these are), `client_b` as B.
    Report URLs where B receives A's object for the same id."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    for page_url, _ in pages:
        query = parse_qsl(urlsplit(page_url).query, keep_blank_values=True)
        for key, value in (*query, *path_ids(page_url).items()):
            if not ID.fullmatch(value) or (page_url, key) in seen:
                continue
            seen.add((page_url, key))
            if sent + 3 > max_requests:
                client_a.untested += 1
                continue
            other = _build(page_url, {key: _mutate(value)})
            try:
                a_real = _norm(client_a.get(page_url).text)
                a_other = _norm(client_a.get(other).text)
                b_resp = client_b.get(page_url)
                sent += 3
            except Exception:  # off-scope/risky/unreachable: skip this input
                client_a.untested += 1
                continue
            b_real = _norm(b_resp.text)
            selects = a_real != a_other and len(a_real) >= 20  # the id picks a real object
            leaked = b_resp.status_code == 200 and b_real == a_real and b_real != a_other
            if selects and leaked and isinstance(key, PathId):
                # most sites put public pages at addresses like /product/5
                try:
                    public = _norm(client_a.without_session().get(page_url).text) == a_real
                except Exception:
                    client_a.untested += 1
                    continue
                if public:
                    continue
            if selects and leaked:  # B got A's object, and the id really selects one
                findings.append(Finding(
                    "idor", "high", "Broken access control (IDOR)", page_url,
                    "Account B read account A's object by using A's "
                    f"{'id in the address' if isinstance(key, PathId) else f'{key} value'}: object-level "
                    "access is not checked against the logged-in user.",
                    evidence=_snippet(b_resp.text, value) or f"id {value} readable across accounts",
                ))
    return findings
