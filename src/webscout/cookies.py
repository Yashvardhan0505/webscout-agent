"""Check how the site sets its cookies: a login cookie a script can read, or one
that can travel over plain HTTP, is a real weakness an attacker can use to take
over a session. Reads the Set-Cookie headers only; a cookie's value is never put
in a finding.

shortcut: judges a cookie by its attributes, not by what it is really used for,
so it can only guess which cookies hold a session, from the name.
"""
from __future__ import annotations

import re
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

import httpx

from .errors import ScopeError
from .findings import Finding

# names that usually mean "this cookie keeps you logged in"
_SESSION = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.IGNORECASE)


def _set_cookies(*responses):
    """(raw Set-Cookie line, parsed cookie) for every cookie the site sets."""
    for response in responses:
        for line in response.headers.get_list("set-cookie"):
            jar = SimpleCookie()
            try:
                jar.load(line)
            except Exception:  # a malformed header is not our bug to crash on
                continue
            for morsel in jar.values():
                yield line, morsel


def cookies_check(client, base_url: str, extra=()) -> list[Finding]:
    https = urlsplit(base_url).scheme == "https"
    try:
        first = client.get(base_url)  # the session cookie is usually set on first contact
    except (httpx.HTTPError, ScopeError):
        return []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for line, morsel in _set_cookies(first, *(r for _, r in extra)):
        name = morsel.key
        session = bool(_SESSION.search(name))
        flags = line.lower()
        checks = [
            (session and "httponly" not in flags, "high", "Session cookie readable by scripts",
             "A script on the page can read this login cookie, so one cross-site scripting bug "
             "lets an attacker steal the session. Set HttpOnly."),
            (https and session and "secure" not in flags, "medium",
             "Session cookie allowed over plain HTTP",
             "This login cookie can be sent unencrypted, where it can be captured. Set Secure."),
            ("samesite" not in flags, "low", "Cookie has no SameSite setting",
             "Without SameSite, the browser may send this cookie on requests from other sites. "
             "Set SameSite=Lax or Strict."),
        ]
        for failed, severity, title, detail in checks:
            if failed and (title, name) not in seen:
                seen.add((title, name))
                findings.append(Finding("cookies", severity, title, base_url,
                                        f"{detail}", evidence=f"Set-Cookie: {name}=…"))
    return findings
