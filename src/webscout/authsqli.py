"""Opt-in active check: SQL injection in a login / sign-in POST.

A failed login persists nothing, so this is safe to run - unlike POST checks on
endpoints that create, change or delete data, which this never touches. It never
runs unless the Rules of Engagement opt in (`test_auth_post`).

Two signals, both read-only (a SELECT-shaped probe; no UNION, stacked query or
data-changing payload):
  - authentication bypass: a benign login fails (non-2xx) but `' OR 1=1--` placed
    in the identifier succeeds (2xx), which only happens if the identifier is
    concatenated into the query;
  - error-based: a single quote triggers a database error a benign value does not.

Discovery: HTML login forms (method=post with a password field) and login API
endpoints written in the site's scripts (posted as JSON, since the body shape is
not known). The injected value never contains a password or other secret, and no
response body (which may hold a token) is put in a finding - only the status codes.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urljoin

from .findings import Finding
from .login import _Forms
from .sqli import _ERROR

# a login/auth endpoint path as written in a script; the lookahead stops it
# matching inside a longer word (e.g. "login-page.js")
_AUTH_PATH = re.compile(
    r"/[\w./-]*?(?:log-?in|sign-?in|signin|authenticate)(?![\w-])", re.IGNORECASE
)
_IDENTIFIERS = ("email", "username")  # body fields to try when the shape is unknown
_CONFIRM_IDENTIFIERS = ("email", "username", "user", "login")  # a wider net when re-proving
_TEXT = ("text", "email", "search", "tel", "url", "")
_BYPASS = "' OR 1=1-- "


def _post(client, url, body, kind):
    if kind == "json":
        return client.request("POST", url, json=body)
    return client.request("POST", url, data=body)


def _form_targets(page_url: str, html: str):
    """(label, url, fields, identifier, password_field, 'form') for each POST login
    form: one with a password input and a text/email field to inject."""
    forms = _Forms()
    forms.feed(html or "")
    for attrs, inputs in forms.forms:
        if attrs.get("method", "get").lower() != "post":
            continue
        pw = next((i["name"] for i in inputs
                   if i.get("name") and i.get("type", "").lower() == "password"), None)
        ident = next((i["name"] for i in inputs
                      if i.get("name") and i.get("type", "text").lower() in _TEXT), None)
        if not (pw and ident):
            continue
        action = urljoin(page_url, attrs.get("action", "") or page_url)
        fields = {i["name"]: i.get("value", "") for i in inputs if i.get("name")}
        yield f"login form field {ident}", action, fields, ident, pw, "form"


def _api_targets(script_text: str, base: str):
    """(label, url, fields, identifier, 'password', 'json') for each login API
    endpoint in the scripts, once per guessed identifier field."""
    for path in sorted({m.group(0) for m in _AUTH_PATH.finditer(script_text or "")}):
        url = urljoin(base, path)
        for ident in _IDENTIFIERS:
            yield f"login API field {ident}", url, {}, ident, "password", "json"


def auth_sqli_check(client, pages, base: str, *, script_text: str = "",
                    max_requests: int = 40) -> list[Finding]:
    findings: list[Finding] = []
    done: set[str] = set()  # a URL that already produced a finding
    sent = 0
    targets = list(_api_targets(script_text, base))
    for url, response in pages:
        targets += _form_targets(url, response.text)

    for label, url, fields, ident, pwfield, kind in targets:
        if sent + 2 > max_requests:
            break
        if url in done:
            continue
        pw = secrets.token_hex(4)
        benign = "ws" + secrets.token_hex(3)

        def send(idval: str, url=url, fields=fields, ident=ident, pwfield=pwfield, kind=kind,
                 pw=pw):
            nonlocal sent
            sent += 1
            return _post(client, url, {**fields, ident: idval, pwfield: pw}, kind)

        try:
            r0 = send(benign)
            rb = send(benign + _BYPASS)
        except Exception:  # off-scope/risky/refused/unreachable: skip this target
            continue
        if 200 <= rb.status_code < 300 and not 200 <= r0.status_code < 300:
            findings.append(Finding(
                "sqli", "high", "SQL injection (login authentication bypass)", url,
                f"The {label} is placed in the login query unescaped: a benign login is "
                "rejected, but an injected always-true condition logs in, so authentication "
                "can be bypassed.",
                evidence=f"benign login: HTTP {r0.status_code}; "
                         f"\"' OR 1=1--\": HTTP {rb.status_code} (accepted)",
            ))
            done.add(url)
            continue
        if sent + 2 > max_requests:
            continue
        try:
            rq = send(benign + "'")
            rc = send(benign + "x")
        except Exception:
            continue
        error = _ERROR.search(rq.text)
        if error and not _ERROR.search(r0.text) and not _ERROR.search(rc.text):
            findings.append(Finding(
                "sqli", "high", "SQL injection (error-based, login)", url,
                f"The {label} is placed in the login query unescaped: a single quote "
                "triggers a database error.",
                evidence=f"benign login: HTTP {r0.status_code}; a single quote: "
                         f"HTTP {rq.status_code} with a database error ({error.group(0)})",
            ))
            done.add(url)
    return findings


def confirm_login_sqli(client, url: str) -> str | None:
    """Re-prove a login SQL injection on a fresh request, so it can be confirmed in
    code rather than left for a brain. Re-probes the endpoint as JSON and as a form,
    trying the usual identifier names; returns the proof, or None if it can't.
    The bypass comments out the rest of the query, so the password field name and
    value don't matter here."""
    pw = secrets.token_hex(4)
    benign = "ws" + secrets.token_hex(3)
    for kind in ("json", "form"):
        for ident in _CONFIRM_IDENTIFIERS:
            try:
                r0 = _post(client, url, {ident: benign, "password": pw}, kind)
                rb = _post(client, url, {ident: benign + _BYPASS, "password": pw}, kind)
            except Exception:  # off-scope/risky/refused/unreachable
                continue
            if 200 <= rb.status_code < 300 and not 200 <= r0.status_code < 300:
                return (f"a benign login is rejected (HTTP {r0.status_code}) but an injected "
                        f"always-true condition is accepted (HTTP {rb.status_code})")
            try:
                rq = _post(client, url, {ident: benign + "'", "password": pw}, kind)
            except Exception:
                continue
            error = _ERROR.search(rq.text)
            if error and not _ERROR.search(r0.text):
                return f"a single quote triggers a database error ({error.group(0)})"
    return None
