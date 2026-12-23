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


def prioritise(brain, target: str, pages):
    """Reorder discovered pages so the active checks spend their request budget on the
    most promising first. The model only reorders pages already discovered and scope-
    filtered - it never adds one, and SafeClient still gates every request - and any page
    it leaves out is kept, just last. A no-op without a model that ranks, with one page
    or none, or on any failure (original order kept)."""
    rank = getattr(brain, "rank_inputs", None)
    if rank is None or len(pages) <= 1:
        return pages
    labels = [f"{url}  ({len(list(_targets(url, resp.text)))} input(s))" for url, resp in pages]
    try:
        order = rank(target, labels)
    except Exception:  # any model/network failure: keep the discovered order
        return pages
    chosen = [i for i in dict.fromkeys(order) if 0 <= i < len(pages)]  # unique, in range
    rest = [i for i in range(len(pages)) if i not in chosen]
    return [pages[i] for i in chosen + rest]


def _build(action: str, fields: dict) -> str:
    """The GET URL for `action` with `fields`, dropping any #fragment (a form
    action of "#" would otherwise swallow the query) and keeping action's own
    query params as defaults."""
    parts = urlsplit(action)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(fields)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _in_tag(body: str, idx: int) -> bool:
    """`idx` falls inside an HTML tag: the nearest angle bracket before it is '<'
    (an open tag), not '>'. So a reflected value there sits among attributes."""
    return body.rfind("<", 0, idx) > body.rfind(">", 0, idx)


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
                continue
            # body-tag escaping is not the whole story: a value reflected inside a
            # double-quoted attribute is dangerous if the quote itself survives, even
            # where < and > are escaped. Probe that only when the first probe missed.
            if not is_html or sent >= max_requests:
                continue
            attr = f'{needle}"ws'  # marker, a raw ", then a tail that is clearly ours
            aurl = _build(action, {**fields, param: attr})
            try:
                abody = client.get(aurl).text
            except Exception:
                continue
            sent += 1
            i = abody.find(attr)
            if i != -1 and _in_tag(abody, i):  # our " survived inside a tag
                findings.append(Finding(
                    "xss", "high", "Reflected XSS (HTML attribute)", aurl,
                    f"The {where} is reflected inside an HTML attribute and a double quote "
                    "is not escaped, so a crafted value can add an event handler that runs "
                    "script even though < and > are escaped.",
                    evidence=_snippet(abody, needle),
                ))
    return findings
