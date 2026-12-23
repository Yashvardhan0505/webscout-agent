"""Active check for server-side template injection (SSTI). When user input is
rendered as a template instead of shown as text, an expression like {{7*7}} comes
back as 49. This sends a harmless arithmetic expression with random factors in the
common template syntaxes and reports an input only when the product appears in place
of the expression - computed, not reflected - so it is proof, not a guess.

Only safe GET requests; the expression does nothing but multiply two numbers.

shortcut: tests GET inputs only (POST forms are left to the opt-in write check), and
one wrapper per engine family, so an exotic template syntax can be missed.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import unquote_plus

from .findings import Finding
from .xss import MAX_REQUESTS, _build, _snippet, page_inputs, probe

# one wrapper per common engine family: Jinja2/Twig, Freemarker/JSP EL, Ruby/Thymeleaf
_WRAP = (("{{", "}}"), ("${", "}"), ("#{", "}"))


def ssti_check(client, pages, *, max_requests: int = MAX_REQUESTS) -> list[Finding]:
    findings: list[Finding] = []
    for where, action, fields, param in page_inputs(client, pages, max_requests // len(_WRAP)):
        a, b = secrets.randbelow(900) + 100, secrets.randbelow(900) + 100
        product = str(a * b)
        failed = False
        for pre, suf in _WRAP:
            marker = "ws" + secrets.token_hex(3)
            expr = f"{pre}{a}*{b}{suf}"
            payload = marker + expr
            try:
                body = probe(client, _build(action, {**fields, param: payload})).text
            except Exception:  # off-scope/risky/unreachable: skip, keep going
                failed = True
                continue
            # evaluated: our marker is now followed by the product, and the raw
            # expression is gone. Random factors make a coincidental product match
            # vanishingly unlikely, and the adjacency rules out a stray number.
            if marker + product in body and payload not in body:
                url = _build(action, {**fields, param: expr})
                findings.append(Finding(
                    "ssti", "high", "Server-side template injection", url,
                    f"The {where} is rendered as a server-side template: the expression "
                    f"{expr} was computed to {product} instead of being shown as text, so "
                    "a crafted value can run code on the server.",
                    evidence=_snippet(body, marker + product)))
                break  # one confirmed engine per input is enough
        else:
            client.untested += failed
    return findings


def confirm_ssti(client, url: str) -> bool:
    """The address of a finding still holds the sum: is it still computed?"""
    expr = re.search(r"[{$#]\{(\d+)\*(\d+)\}", unquote_plus(url))
    if not expr:
        return False
    body = client.get(url).text
    return str(int(expr[1]) * int(expr[2])) in body and expr[0] not in body
