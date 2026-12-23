"""Opt-in, state-changing active check: submit each POST form (that is not a
login) and look for stored or reflected XSS, create-time SQL errors, and OS
command injection.

Unlike every other check, this SUBMITS forms, so it may create data on the
target. It runs only when the Rules of Engagement both list the `post-write`
check AND set `allow_state_changing: true` - set those only on a disposable
test / staging copy you own. It never sends PUT or DELETE; every payload carries
a visible `ws...` marker so you can find and remove what it created; and it is
capped to a small number of submissions.
"""
from __future__ import annotations

import secrets
from urllib.parse import urldefrag, urljoin

from .findings import Finding
from .login import _Forms
from .sqli import _ERROR
from .xss import _snippet

_TEXT = ("text", "search", "email", "url", "tel", "")
_SKIP = ("password",)  # a login form is the auth check's job, not this one


def _placeholder(inp: dict) -> str:
    """A valid-looking value for a field we are not injecting, so a form with other
    required fields still submits (an empty required field would be rejected and nothing
    stored). Shaped by input type where the shape matters."""
    t = inp.get("type", "text").lower()
    tag = "ws" + secrets.token_hex(2)
    if t == "email":
        return f"{tag}@ws.test"
    if t == "url":
        return f"https://ws.test/{tag}"
    if t in ("number", "range"):
        return "1"
    if t == "tel":
        return "5550100"
    return tag


def _post_forms(page_url: str, html: str):
    """(action, fields, text_field_names) for each POST form that is not a login."""
    forms = _Forms()
    forms.feed(html or "")
    for attrs, inputs in forms.forms:
        if attrs.get("method", "get").lower() != "post":
            continue
        if any(i.get("type", "").lower() in _SKIP for i in inputs):
            continue
        text = [i["name"] for i in inputs
                if i.get("name") and i.get("type", "text").lower() in _TEXT]
        if not text:
            continue
        action = urldefrag(urljoin(page_url, attrs.get("action", "") or page_url)).url
        # empty fields get a valid placeholder so other required fields don't block the
        # submit; the field we inject is overwritten with the payload by the caller.
        fields = {i["name"]: (i.get("value") or _placeholder(i))
                  for i in inputs if i.get("name")}
        yield action, fields, text


def _inject(a: int, b: int, prefix: str, sep: str) -> tuple[str, str]:
    """A payload and the output that proves it ran. `echo WSc..=$((a*b))` makes
    the shell compute a*b, so the product can only appear if our input reached a
    shell; a page that merely reflects the input shows the literal `$((a*b))`."""
    tag = f"WSc{a}x{b}"
    return f"{prefix}{sep} echo {tag}=$(({a}*{b}))", f"{tag}={a * b}"


def _command_injection(client, action, fields, field, *, budget):
    """Submit an arithmetic echo through `field` and report OS command injection
    if the shell computed it. Returns (requests used, finding or None).

    shortcut: the arithmetic trick is POSIX-shell only, so a Windows target
    (cmd.exe) is missed; add a `set /a` payload when that matters.
    """
    used = 0
    prefix = fields.get(field) or "127.0.0.1"  # a harmless default for a ping-style field
    for sep in (";", "|"):
        if used >= budget:
            break
        a, b = secrets.randbelow(900) + 100, secrets.randbelow(900) + 100
        payload, signal = _inject(a, b, prefix, sep)
        try:
            r = client.request("POST", action, data={**fields, field: payload})
            used += 1
        except Exception:  # off-scope/risky/refused/unreachable
            continue
        if signal in r.text:  # the shell evaluated our arithmetic: it ran our command
            return used, Finding(
                "command", "critical", "OS command injection", action,
                f"The POST form field {field} is passed to a shell: an injected command "
                "ran and returned its computed output.",
                evidence=_snippet(r.text, signal))
    return used, None


def confirm_command_injection(client, action: str) -> str | None:
    """Re-prove a command injection: fetch the page, find its POST form, and
    submit a fresh arithmetic echo. Returns a proof line or None."""
    try:
        html = client.get(action).text
    except Exception:
        return None
    for act, fields, text in _post_forms(action, html):
        for field in text:
            _used, finding = _command_injection(client, act, fields, field, budget=2)
            if finding:
                return "an injected command ran again and returned its computed output"
    return None


def post_form_check(client, pages, *, max_requests: int = 30) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    submitted: list[tuple[str, str, bool]] = []  # (marker, action, seen_in_post_response)

    for page_url, response in pages:
        for action, fields, text in _post_forms(page_url, response.text):
            for field in text:
                if (action, field) in seen:
                    continue
                seen.add((action, field))
                if sent + 1 > max_requests:
                    client.untested += 1
                    continue
                marker = "ws" + secrets.token_hex(4)
                payload = marker + "<x>"
                try:
                    r = client.request("POST", action, data={**fields, field: payload})
                    sent += 1
                except Exception:  # off-scope/risky/refused/unreachable
                    client.untested += 1
                    continue
                html = "html" in r.headers.get("content-type", "")
                submitted.append((marker, action, html and payload in r.text))
                # a single quote in the same field that errors where the marker did not
                if sent + 1 <= max_requests and not _ERROR.search(r.text):
                    try:
                        rq = client.request("POST", action, data={**fields, field: "ws'z"})
                        sent += 1
                    except Exception:
                        rq = None
                    error = rq and _ERROR.search(rq.text)
                    if error:
                        findings.append(Finding(
                            "sqli", "high", "SQL injection (error-based, form)", action,
                            f"The POST form field {field} is placed in a database query "
                            "unescaped: a single quote triggers a database error.",
                            evidence=_snippet(rq.text, error.group(0))))

                used, cmd = _command_injection(client, action, fields, field,
                                               budget=max_requests - sent)
                sent += used
                if cmd:
                    findings.append(cmd)

    # re-fetch the mapped pages once; a marker that persists is stored XSS
    stored: dict[str, tuple[str, str]] = {}
    for page_url, _ in pages:
        if not submitted:
            break
        if sent + 1 > max_requests:
            client.untested += 1
            continue
        try:
            resp = client.get(page_url)
            sent += 1
        except Exception:
            continue
        if "html" not in resp.headers.get("content-type", ""):
            continue
        for marker, _action, _in_post in submitted:
            if marker not in stored and marker + "<x>" in resp.text:
                stored[marker] = (page_url, resp.text)

    for marker, action, in_post in submitted:
        if marker in stored:
            where, body = stored[marker]
            findings.append(Finding(
                "xss", "high", "Stored cross-site scripting (XSS)", where,
                "Input submitted through a POST form is shown unescaped on this page, so a "
                "crafted entry runs script for every visitor who views it.",
                evidence=_snippet(body, marker)))
        elif in_post:
            findings.append(Finding(
                "xss", "high", "Reflected cross-site scripting (XSS)", action,
                "A POST form field is reflected unescaped in the response, so a crafted "
                "submission can run script in the browser.",
                evidence=f"the marker {marker}<x> came back unescaped"))
    return findings
