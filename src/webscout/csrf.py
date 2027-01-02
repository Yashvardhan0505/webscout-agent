"""Look for forms another website could submit as the logged-in user (CSRF): a POST form with
no secret token in it. Only reads pages already fetched; no form is ever submitted.

shortcut: a site may check something that can't be seen from outside, such as the Origin
header, so this is a lead to look at and never a proof.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from .cookies import _SESSION
from .findings import Finding
from .xss import _Forms

TITLE = "Form without a CSRF token"
_TOKEN = re.compile(r"csrf|xsrf|token|nonce|authenticity|verification|sesskey|form_?key", re.I)
_RANDOM = re.compile(r"(?=.*\d)[\w+/=.-]{20,}")  # a hidden value that looks random, whatever its name
_META = re.compile(r"<meta[^>]+(csrf|xsrf)", re.I)  # the page's own scripts add the token


def _same_site(client) -> bool:
    """True when the browser keeps every session cookie out of other sites' form posts."""
    modes = [str({k.lower(): v for k, v in c._rest.items()}.get("samesite", "")).lower()
             for c in client.cookies.jar if _SESSION.search(c.name)]
    return bool(modes) and all(mode in ("lax", "strict") for mode in modes)


def csrf_check(client, pages) -> list[Finding]:
    if _same_site(client):
        return []
    found = {}
    for url, response in pages:
        if _META.search(response.text):
            continue
        forms = _Forms()
        forms.feed(response.text)
        for attrs, inputs in forms.forms:
            action = urljoin(url, attrs.get("action", ""))
            if attrs.get("method", "get").lower() != "post" or not client.scope.in_scope(action):
                continue
            hidden = [i for i in inputs if i.get("type", "").lower() == "hidden"]
            if any(_TOKEN.search(i.get("name", "")) or _RANDOM.fullmatch(i.get("value", "")) for i in hidden):
                continue
            fields = ", ".join(i["name"] for i in inputs if i.get("name"))
            found.setdefault((action, fields), Finding(
                "csrf", "medium", TITLE, url,
                "This form has no secret token, so another website may be able to submit it as a "
                "logged-in user. Forms that change nothing, such as a search, are not a problem.",
                evidence=f"form fields: {fields}"[:200]))
    return list(found.values())
