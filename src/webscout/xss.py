"""Active reflected-XSS check: put a unique marker into each input and see if it
comes back into the page uncleaned.

Unlike the header check this sends requests, but only harmless GET requests that
reflect a random marker; it never submits a form that changes something, because
SafeClient refuses those. A hit is reported with the exact URL and the snippet
where the marker appeared, so it is proof, not a guess.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .findings import Finding
from .login import _Forms

_TEXT = ("text", "search", "email", "url", "tel", "")


def _targets(page_url: str, html: str):
    """Yield (where, action_url, fields, field_to_inject) for every GET input on
    the page: its own URL query, and its GET forms."""
    params = parse_qsl(urlsplit(page_url).query, keep_blank_values=True)
    for name, _ in params:
        yield f"URL parameter {name}", page_url, dict(params), name

    forms = _Forms()
    forms.feed(html or "")
    for attrs, inputs in forms.forms:
        if attrs.get("method", "get").lower() != "get":
            continue  # POST forms change state; left to a later, opt-in check
        action = urljoin(page_url, attrs.get("action", ""))
        fields = {i["name"]: i.get("value", "") for i in inputs if i.get("name")}
        for i in inputs:
            if i.get("name") and i.get("type", "text").lower() in _TEXT:
                yield f"form field {i['name']}", action, dict(fields), i["name"]


def _build(action: str, fields: dict) -> str:
    """The GET URL for `action` with `fields`, dropping any #fragment (a form
    action of "#" would otherwise swallow the query) and keeping action's own
    query params as defaults."""
    parts = urlsplit(action)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(fields)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _snippet(body: str, needle: str, width: int = 40) -> str:
    i = body.find(needle)
    chunk = body[max(0, i - width):i + len(needle) + width]
    return re.sub(r"\s+", " ", chunk).strip()


def reflected_xss_check(client, pages, *, max_requests: int = 40) -> list[Finding]:
    """Probe each GET input across the mapped pages once; report inputs whose raw
    `<tag>` marker survives into the response (so the page does not escape HTML)."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    for page_url, response in pages:
        for where, action, fields, param in _targets(page_url, response.text):
            if sent >= max_requests:
                return findings
            key = (action, param)
            if key in seen:
                continue
            seen.add(key)
            needle = "ws" + secrets.token_hex(4)
            payload = f"{needle}<x>"  # raw < and > come back only if nothing escapes them
            url = _build(action, {**fields, param: payload})
            try:
                reply = client.get(url)
            except Exception:  # off-scope/risky/unreachable: skip this input, keep going
                continue
            sent += 1
            body = reply.text
            # a payload echoed in JSON or another non-HTML body can't run as script
            is_html = "html" in reply.headers.get("content-type", "").lower()
            if payload in body and is_html:  # reflected, not escaped, in an HTML page
                findings.append(Finding(
                    "xss", "high", "Reflected cross-site scripting (XSS)", url,
                    f"The {where} is reflected into the page without escaping, so a crafted "
                    "link can run script in a visitor's browser.",
                    evidence=_snippet(body, needle),
                ))
    return findings
