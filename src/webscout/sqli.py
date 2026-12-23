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
from urllib.parse import quote as _url_quote

from .findings import Finding
from .xss import _build, _snippet, _targets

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


def sqli_check(client, pages, *, max_requests: int = 40) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    for page_url, response in pages:
        for where, action, fields, param in _targets(page_url, response.text):
            if sent + 3 > max_requests:  # need at least the error pair and its control
                return findings
            key = (action, param)
            if key in seen:
                continue
            seen.add(key)
            base_val = fields.get(param) or "1"

            def probe(value: str, action=action, fields=fields, param=param) -> str:
                nonlocal sent
                sent += 1
                return client.get(_build(action, {**fields, param: value})).text

            try:
                base = probe(base_val)
                quote = probe(base_val + "'")
                error = _ERROR.search(quote)
                # any unknown value may lead to a page that merely mentions SQL errors
                if error and _ERROR.search(probe(base_val + "x")):
                    error = None
            except Exception:  # off-scope/risky/unreachable: skip this input
                continue
            if error and not _ERROR.search(base):
                findings.append(Finding(
                    "sqli", "high", "SQL injection (error-based)",
                    _build(action, {**fields, param: base_val + "'"}),
                    f"The {where} is placed in a database query unescaped: a single quote "
                    "triggers a database error.",
                    evidence=_snippet(quote, error.group(0)),
                ))
                continue
            if sent + 3 > max_requests:  # a stability fetch plus one true/false pair
                continue
            # a page that differs between two identical requests (a CSRF token, a clock)
            # can't be judged by difference: skip it rather than guess from the churn.
            try:
                base2 = probe(base_val)
            except Exception:
                continue
            if _norm(base, base_val) != _norm(base2, base_val):
                continue
            # string-context first, then numeric-context (an unquoted id); one hit is enough
            for t_suffix, f_suffix in (("' AND '1'='1", "' AND '1'='2"),
                                       (" AND 1=1", " AND 1=2")):
                if sent + 2 > max_requests:
                    break
                true_val, false_val = base_val + t_suffix, base_val + f_suffix
                try:
                    is_true, is_false = probe(true_val), probe(false_val)
                except Exception:
                    continue
                toks = (base_val, true_val, false_val)  # strip the same values from all three
                base_n, true_n, false_n = (
                    _norm(base, *toks), _norm(is_true, *toks), _norm(is_false, *toks)
                )
                if true_n == base_n and false_n != base_n:
                    findings.append(Finding(
                        "sqli", "high", "SQL injection (boolean-based)",
                        _build(action, {**fields, param: true_val}),
                        f"The {where} changes the query's logic: a true condition reproduces the "
                        "normal page while a false one changes it, so the input is not parameterised.",
                        evidence=f"true condition: {len(is_true)} bytes, "
                                 f"false condition: {len(is_false)} bytes",
                    ))
                    break
    return findings
