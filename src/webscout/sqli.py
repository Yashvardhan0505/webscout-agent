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

from .findings import Finding
from .xss import _build, _snippet, _targets

_ERROR = re.compile(
    r"SQL syntax|SQLSTATE|mysqli?_|Unclosed quotation|quoted string not properly terminated"
    r"|ORA-\d|sqlite3|pg_query|syntax error|SQLiteException|Npgsql|ODBC",
    re.IGNORECASE,
)


def _norm(body: str, payload: str) -> str:
    """The page with its own reflected payload and whitespace removed, so two
    responses differ only where the *result* differs, not where the input does."""
    return re.sub(r"\s+", " ", body.replace(payload, "")).strip()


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
            if sent + 2 > max_requests:
                continue
            true_val, false_val = base_val + "' AND '1'='1", base_val + "' AND '1'='2"
            try:
                is_true, is_false = probe(true_val), probe(false_val)
            except Exception:
                continue
            base_n, true_n, false_n = (
                _norm(base, base_val), _norm(is_true, true_val), _norm(is_false, false_val)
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
    return findings
