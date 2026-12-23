"""Active SQL-injection probe: safe, read-only, differential.

Two signals, neither of which changes data:
  - error-based: a single quote makes an injectable query fail, so a database
    error appears that neither the normal value nor another harmless one produced;
  - boolean-based: `... AND '1'='1'` reproduces the normal page while
    `... AND '1'='2'` changes it, which only happens if the input reaches a query.
Every probe is a SELECT-shaped read; no UNION, stacked query, time delay or
data-changing payload. A hit carries the URL and the evidence, so it is proof.
"""
from __future__ import annotations

import re
from html import escape as _html_escape
from urllib.parse import parse_qsl, urlsplit
from urllib.parse import quote as _url_quote

from .findings import Finding
from .xss import MAX_REQUESTS, _build, _snippet, page_inputs

BOOLEAN_TITLE = "SQL injection (boolean-based)"
_ERROR = re.compile(
    r"SQL syntax|SQLSTATE|mysqli?_|Unclosed quotation|quoted string not properly terminated"
    r"|ORA-\d|sqlite3|pg_query|syntax error|SQLiteException|Npgsql|ODBC",
    re.IGNORECASE,
)


def _variants(p: str) -> set[str]:
    """`p` as it might be echoed back: raw, HTML-entity-encoded (hex and decimal) and
    percent-encoded. Stripping all of these means a page that reflects the probe in its
    safe, escaped form is still compared on its result, not on our input."""
    decimal = (p.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
               .replace('"', "&#34;").replace("'", "&#39;"))
    return {p, _html_escape(p, quote=True), decimal, _url_quote(p, safe="")}


def _norm(body: str, *payloads: str) -> str:
    """The page with the probe values (in every encoding they might be echoed in) and
    whitespace removed, so two responses differ only where the *result* differs, not
    where the input does. Stripped longest first, so a short value like "1" cannot make
    two otherwise-identical pages differ - the bug that hid blind injection on a page
    that does not reflect its input."""
    for s in sorted({v for p in payloads for v in _variants(p)}, key=len, reverse=True):
        body = body.replace(s, "")
    return re.sub(r"\s+", " ", body).strip()


# string-context first, then numeric-context (an unquoted id); one hit is enough
_PAIRS = (("' AND '1'='1", "' AND '1'='2"), (" AND 1=1", " AND 1=2"))
_COST = 4 + 2 * len(_PAIRS)  # the most requests one input can take


def _boolean_hit(base_val: str, base: str, pair, bodies) -> bool:
    """A true condition reproduces the normal page and a false one changes it."""
    toks = (base_val, base_val + pair[0], base_val + pair[1])  # strip the same from all three
    base_n, true_n, false_n = (_norm(body, *toks) for body in (base, *bodies))
    return true_n == base_n and false_n != base_n


def sqli_check(client, pages, *, max_requests: int = MAX_REQUESTS) -> list[Finding]:
    findings: list[Finding] = []
    for where, action, fields, param in page_inputs(client, pages, max_requests // _COST):
        base_val = fields.get(param) or "1"

        def probe(value: str, action=action, fields=fields, param=param) -> str:
            return client.get(_build(action, {**fields, param: value})).text

        try:
            base = probe(base_val)
            quote = probe(base_val + "'")
            error = _ERROR.search(quote)
            # any unknown value may lead to a page that merely mentions SQL errors
            if error and _ERROR.search(probe(base_val + "x")):
                error = None
            if error and not _ERROR.search(base):
                findings.append(Finding(
                    "sqli", "high", "SQL injection (error-based)",
                    _build(action, {**fields, param: base_val + "'"}),
                    f"The {where} is placed in a database query unescaped: a single quote "
                    "triggers a database error.",
                    evidence=_snippet(quote, error.group(0)),
                ))
                continue
            # a page that differs between two identical requests (a CSRF token, a clock)
            # can't be judged by difference: skip it rather than guess from the churn.
            if _norm(base, base_val) != _norm(probe(base_val), base_val):
                continue
        except Exception:  # off-scope/risky/unreachable: skip this input
            client.untested += 1
            continue
        failed = False
        for pair in _PAIRS:
            try:
                bodies = [probe(base_val + suffix) for suffix in pair]
            except Exception:
                failed = True
                continue
            if _boolean_hit(base_val, base, pair, bodies):
                findings.append(Finding(
                    "sqli", "high", BOOLEAN_TITLE,
                    _build(action, {**fields, param: base_val + pair[0]}),
                    f"The {where} changes the query's logic: a true condition reproduces the "
                    "normal page while a false one changes it, so the input is not parameterised.",
                    evidence=f"true condition: {len(bodies[0])} bytes, "
                             f"false condition: {len(bodies[1])} bytes",
                ))
                break
        else:
            client.untested += failed
    return findings


def confirm_boolean(client, url: str) -> bool:
    """Send the three requests behind a boolean finding again."""
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        for pair in _PAIRS:
            if value.endswith(pair[0]):
                base_val = value.removesuffix(pair[0])
                base, *bodies = (client.get(_build(url, {name: base_val + suffix})).text
                                 for suffix in ("", *pair))
                return _boolean_hit(base_val, base, pair, bodies)
    return False
