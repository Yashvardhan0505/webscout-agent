"""Check how the site sets its cookies: a login cookie a script can read, or one
that can travel over plain HTTP, is a real weakness an attacker can use to take
over a session. Reads the Set-Cookie headers only; a cookie's value is never put
in a finding.

shortcut: judges a cookie by its attributes, not by what it is really used for,
so it can only guess which cookies hold a session, from the name.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

from .errors import ScopeError
from .findings import Finding

# names that usually mean "this cookie keeps you logged in"
_SESSION = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.IGNORECASE)
# a site's own scripts often have to read these, so HttpOnly would break them
_CSRF = re.compile(r"csrf|xsrf", re.IGNORECASE)


def _set_cookies(*responses):
    """(name, {attribute: value}) for every cookie the site sets; attribute names and
    values are lower-cased, and a valueless attribute (HttpOnly) maps to ""."""
    for response in responses:
        for line in response.headers.get_list("set-cookie"):
            pair, *attributes = line.split(";")
            yield (pair.partition("=")[0].strip(),
                   {a.partition("=")[0].strip().lower(): a.partition("=")[2].strip().lower()
                    for a in attributes})


def cookies_check(client, base_url: str, extra=()) -> list[Finding]:
    https = urlsplit(base_url).scheme == "https"
    try:
        # as a new visitor: a site sends its session cookie once, and a logged-in client has it already
        with client.without_session() as visitor:
            first = visitor.get(base_url)
    except (httpx.HTTPError, ScopeError):
        client.untested += 1
        return []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for name, attrs in _set_cookies(first, *(r for _, r in extra)):
        session = bool(_SESSION.search(name)) and not _CSRF.search(name)
        checks = [
            (session and "httponly" not in attrs, "high", "Session cookie readable by scripts",
             "A script on the page can read this login cookie, so one cross-site scripting bug "
             "lets an attacker steal the session. Set HttpOnly."),
            (https and session and "secure" not in attrs, "medium",
             "Session cookie allowed over plain HTTP",
             "This login cookie can be sent unencrypted, where it can be captured. Set Secure."),
            (session and attrs.get("samesite") == "none", "medium",
             "Session cookie sent on cross-site requests (SameSite=None)",
             "The login cookie is set SameSite=None, so the browser sends it on requests coming "
             "from other sites. Unless every state-changing request also checks a CSRF token, "
             "another site can act as the logged-in user (CSRF). Set SameSite=Lax or Strict."),
            ("samesite" not in attrs, "low", "Cookie has no SameSite setting",
             "Without SameSite, the browser may send this cookie on requests from other sites. "
             "Set SameSite=Lax or Strict."),
        ]
        for failed, severity, title, detail in checks:
            if failed and (title, name) not in seen:
                seen.add((title, name))
                findings.append(Finding("cookies", severity, title, base_url,
                                        f"{detail}", evidence=f"Set-Cookie: {name}=…"))
    return findings
