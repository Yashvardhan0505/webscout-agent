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


def _outcome(r):
    """A login attempt's visible result: where it redirects (a success usually leaves
    the login page), or its status when it does not. Robust to a form that answers 200
    on a failed login and redirects after a good one."""
    if 300 <= r.status_code < 400:
        return ("redirect", r.headers.get("location", ""))
    return ("status", r.status_code)


def _redirects_to_login(r, login_url: str) -> bool:
    """A 3xx back to the login endpoint itself is a rejected login, not a success."""
    if not 300 <= r.status_code < 400:
        return False
    loc = urljoin(login_url, r.headers.get("location", "")).split("?")[0].rstrip("/")
    return loc == login_url.split("?")[0].rstrip("/")


def _bypassed(login_url: str, r0, rb, r0b=None) -> bool:
    """True if the injected always-true login `rb` looks authenticated next to the benign
    failure `r0`. Narrow signal: a 2xx where the wrong login was not. Robust signal (for a
    200-on-failure form): the injection breaks a failure outcome that two different wrong
    logins (`r0`, `r0b`) share, and is neither an error nor a redirect back to login."""
    if 200 <= rb.status_code < 300 and not 200 <= r0.status_code < 300:
        return True
    if rb.status_code >= 400 or r0b is None or _redirects_to_login(rb, login_url):
        return False
    return _outcome(r0) == _outcome(r0b) and _outcome(rb) != _outcome(r0)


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
        if url in done:
            continue
        if sent + 2 > max_requests:
            client.untested += 1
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
            client.untested += 1
            continue
        r0b = None  # a second wrong login, fetched only when the robust signal needs it
        narrow = 200 <= rb.status_code < 300 and not 200 <= r0.status_code < 300
        if not narrow and rb.status_code < 400 and not _redirects_to_login(rb, url) \
                and sent + 1 <= max_requests:
            try:
                r0b = send("wz" + secrets.token_hex(3))
            except Exception:
                r0b = None
        if _bypassed(url, r0, rb, r0b):
            findings.append(Finding(
                "sqli", "high", "SQL injection (login authentication bypass)", url,
                f"The {label} is placed in the login query unescaped: a benign login is "
                "rejected, but an injected always-true condition logs in, so authentication "
                "can be bypassed.",
                evidence=f"benign login: HTTP {r0.status_code}; "
                         f"injected ' OR 1=1--: HTTP {rb.status_code}",
            ))
            done.add(url)
            continue
        if sent + 2 > max_requests:
            client.untested += 1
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
            r0b = None
            if not (200 <= rb.status_code < 300 and not 200 <= r0.status_code < 300) \
                    and rb.status_code < 400 and not _redirects_to_login(rb, url):
                try:
                    r0b = _post(client, url, {ident: "wz" + secrets.token_hex(3),
                                              "password": pw}, kind)
                except Exception:
                    r0b = None
            if _bypassed(url, r0, rb, r0b):
                return (f"a benign login is rejected (HTTP {r0.status_code}) but an injected "
                        f"always-true condition changes the outcome (HTTP {rb.status_code})")
            try:
                rq = _post(client, url, {ident: benign + "'", "password": pw}, kind)
            except Exception:
                continue
            error = _ERROR.search(rq.text)
            if error and not _ERROR.search(r0.text):
                return f"a single quote triggers a database error ({error.group(0)})"
    return None
