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

from .errors import Blocked
from .findings import Finding
from .login import _Forms

# per check: about 80 seconds at the default rate
MAX_REQUESTS = 400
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


def probe(client, url: str):
    """GET an attack-style address. A firewall's refusal says nothing about the page behind it."""
    response = client.get(url)
    if response.status_code in (403, 406):
        raise Blocked(f"the test was refused (HTTP {response.status_code})")
    return response


def unique_inputs(client, targets, limit: int) -> list:
    """The first `limit` different inputs; the rest are counted in client.untested. One input
    with another value (/item?id=1 and /item?id=2) is the same input."""
    found, seen = [], set()
    for target in targets:
        _, action, fields, param = target
        keys = {(action, param), (_build(action, {**fields, param: ""}), param)}
        if not keys & seen:
            found.append(target)
        seen |= keys
    client.untested += max(0, len(found) - limit)
    return found[:limit]


def page_inputs(client, pages, limit: int) -> list:
    return unique_inputs(client, (t for url, r in pages for t in _targets(url, r.text)), limit)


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


def reflected_xss_check(client, pages, *, max_requests: int = MAX_REQUESTS) -> list[Finding]:
    """Probe each GET input across the mapped pages once; report inputs whose raw
    `<tag>` marker survives into the response (so the page does not escape HTML)."""
    findings: list[Finding] = []
    for where, action, fields, param in page_inputs(client, pages, max_requests // 2):
        needle = "ws" + secrets.token_hex(4)
        payload = f"{needle}<x>"  # raw < and > come back only if nothing escapes them
        url = _build(action, {**fields, param: payload})
        # body-tag escaping is not the whole story: a value reflected inside a quoted
        # attribute is dangerous if the attribute's own delimiter quote survives, even
        # where < and > are escaped. One probe carries both a raw ' and a raw ", each
        # after its own marker; we report only the quote that delimits the attribute, so
        # a harmless non-delimiter quote (a raw ' left inside a "..." value) is not a hit.
        attr = f"{needle}a'{needle}b\"ws"  # marker a + raw ', marker b + raw "
        aurl = _build(action, {**fields, param: attr})
        try:
            reply = probe(client, url)
            # a payload echoed in JSON or another non-HTML body can't run as script
            if "html" not in reply.headers.get("content-type", "").lower():
                continue
            if payload in reply.text:  # reflected, not escaped, in an HTML page
                findings.append(Finding(
                    "xss", "high", "Reflected cross-site scripting (XSS)", url,
                    f"The {where} is reflected into the page without escaping, so a crafted "
                    "link can run script in a visitor's browser.",
                    evidence=_snippet(reply.text, needle),
                ))
                continue
            abody = probe(client, aurl).text
        except Exception:  # off-scope/risky/unreachable: skip this input, keep going
            client.untested += 1
            continue
        quote = _attr_breakout(abody, needle)
        if quote:
            findings.append(Finding(
                "xss", "high", "Reflected XSS (HTML attribute)", aurl,
                f"The {where} is reflected inside a {quote}-quoted HTML attribute whose "
                f"{quote} quote is not escaped, so a crafted value can add an event handler "
                "that runs script even though < and > are escaped.",
                evidence=_snippet(abody, needle),
            ))
    return findings


def _attr_breakout(body: str, needle: str) -> str | None:
    """If the attribute probe's marker lands inside a tag and the quote that *delimits* its
    attribute value survived unescaped, return "single" or "double"; else None. Keying on
    the delimiter avoids flagging a harmless non-delimiter quote (e.g. a raw ' left inside a
    double-quoted value)."""
    i = body.find(needle)
    if i == -1 or not _in_tag(body, i):
        return None
    dpos = max(body.rfind('"', 0, i), body.rfind("'", 0, i))  # the attribute's opening quote
    if dpos == -1:
        return None  # unquoted attribute: a different break-out, not covered here
    if body[dpos] == "'":
        return "single" if f"{needle}a'" in body else None
    return "double" if f'{needle}b"' in body else None
