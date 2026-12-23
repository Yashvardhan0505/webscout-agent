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
from html.parser import HTMLParser
from urllib.parse import (
    parse_qsl,
    quote,
    unquote,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

from .errors import Blocked
from .findings import Finding
from .login import _Forms

# per check: about 80 seconds at the default rate
MAX_REQUESTS = 400
# a dropdown counts: its choices are easy to change, and sites often trust them
_TEXT = ("text", "search", "email", "url", "tel", "", "select")
# a value that looks like an object id: a number, or a long hex / ObjectId / UUID
ID = re.compile(r"(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]+)")


class PathId(int):
    """Names an input that is part of the path, as in /item/5: its position between the slashes."""


def path_parts(url: str) -> dict[PathId, str]:
    return {PathId(i): unquote(part) for i, part in enumerate(urlsplit(url).path.split("/"))}


def path_ids(url: str) -> dict[PathId, str]:
    return {i: part for i, part in path_parts(url).items() if ID.fullmatch(part)}


def _targets(page_url: str, html: str, form_values=None):
    """Yield (where, action_url, fields, field_to_inject) for every GET input on
    the page: the ids in its own path, its URL query, and its GET forms."""
    for part, value in path_ids(page_url).items():
        yield f"id {value} in the address", page_url, {part: value}, part

    params = parse_qsl(urlsplit(page_url).query, keep_blank_values=True)
    for name, _ in params:
        yield f"URL parameter {name}", page_url, dict(params), name

    forms = _Forms()
    forms.feed(html or "")
    for attrs, inputs in forms.forms:
        if attrs.get("method", "get").lower() != "get":
            continue  # POST forms change state; left to a later, opt-in check
        action = urljoin(page_url, attrs.get("action", ""))
        fields = {i["name"]: (form_values or {}).get(i["name"], i.get("value", ""))
                  for i in inputs if i.get("name")}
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
    return unique_inputs(client, (
        t for url, r in pages for t in _targets(url, r.text, client.form_values)), limit)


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
    query params as defaults. A PathId field replaces that part of the path."""
    parts = urlsplit(action)
    path = parts.path.split("/")
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    for name, value in fields.items():
        if isinstance(name, PathId):
            path[name] = quote(value, safe="")
        else:
            query[name] = value
    return urlunsplit((parts.scheme, parts.netloc, "/".join(path), urlencode(query), ""))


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
        # The rest is for JavaScript: a backtick, both quotes after a backslash (a site that
        # escapes the quote but not the backslash is still open), and a call for bare code.
        attr = (f"{needle}a'{needle}b\"{needle}c`{needle}d\\'{needle}e\\\""
                f"{needle}f(1){needle}z")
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
        elif (proof := _script_breakout(abody, needle)) is not None:
            findings.append(Finding(
                "xss", "high", "Reflected XSS (inside JavaScript)", aurl,
                f"The {where} is placed inside the page's JavaScript without the escaping that "
                "needs, so a crafted link can run script in a visitor's browser.",
                evidence=_snippet(abody, proof if proof in abody else needle),
            ))
    return findings


class _Scripts(HTMLParser):
    """The JavaScript a browser would run from a page: script tags, on... handlers and
    javascript: links. Handlers arrive with &#39; and the like already decoded, as in a browser."""

    def __init__(self) -> None:
        super().__init__()
        self.code: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag, attrs) -> None:
        for name, value in attrs:
            value = (value or "").strip()
            if name.startswith("on"):
                self.code.append(value)
            elif name in ("href", "src", "action", "formaction") and value.lower().startswith("javascript:"):
                self.code.append(unquote(value[len("javascript:"):]))
        if tag == "script":
            kind = (dict(attrs).get("type") or "").lower()
            self._in_script = not kind or kind == "module" or "javascript" in kind
            self.code.append("")

    def handle_endtag(self, tag) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data) -> None:
        if self._in_script:
            self.code[-1] += data


_JS_NEXT = re.compile("[/'\"`]")
_JS_STRING = {q: re.compile(rf"{q}(?:\\.|[^\\{q}])*", re.S) for q in "'\"`"}
_JS_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/")
# after one of these a slash starts a pattern; after a value it divides
_BEFORE_REGEX = re.compile(r"(?:^|[(,=:\[!&|?{};+\-*%~^<>]|\b(?:return|typeof|case))\s*$")


def _js_state(code: str) -> str:
    """Where JavaScript stands at the end of `code`: inside a quote (which one), inside a
    "comment", or "code".

    shortcut: a `${...}` inside a backtick string counts as the string, so a value there is
    judged by whether a backtick gets through; use a real JavaScript parser if that matters."""
    i = 0
    while found := _JS_NEXT.search(code, i):
        i, char = found.start(), found[0]
        if char != "/":
            i = _JS_STRING[char].match(code, i).end()
            if code[i:i + 1] != char:  # never closed
                return char
            i += 1
        elif code[i:i + 2] in ("//", "/*"):
            end = "\n" if code[i + 1] == "/" else "*/"
            stop = code.find(end, i + 2)
            if stop < 0:
                return "comment"
            i = stop + len(end)
        else:
            pattern = _BEFORE_REGEX.search(code[max(0, i - 40):i]) and _JS_REGEX.match(code, i)
            i = pattern.end() if pattern else i + 1
    return "code"


def _script_breakout(body: str, needle: str) -> str | None:
    """The reflected text that breaks out of the JavaScript around it, or None if every
    reflection there is escaped for the quote it sits in."""
    parser = _Scripts()
    parser.feed(body)
    parser.close()
    probe_text = re.compile(rf"{needle}a.*?{needle}z", re.S)
    for code in parser.code:
        last = 0
        clean = ""  # the code without earlier reflections, which may have broken it already
        for hit in probe_text.finditer(code):
            clean += code[last:hit.start()]
            last = hit.end()
            state = _js_state(clean)
            if state == "code":
                if f"{needle}f(1)" in hit[0]:
                    return hit[0]
            elif state != "comment":
                marks = {"'": "ad", '"': "be", "`": "c"}[state]
                for found in re.finditer(rf"{needle}[{marks}](\\*){state}", hit[0]):
                    if len(found[1]) % 2 == 0:  # an even run of backslashes escapes nothing
                        return hit[0]
    return None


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
