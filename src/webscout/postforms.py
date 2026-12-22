"""Opt-in, state-changing active check: submit each POST form (that is not a
login) and look for stored or reflected XSS and create-time SQL errors.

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
        fields = {i["name"]: i.get("value", "") for i in inputs if i.get("name")}
        yield action, fields, text


def post_form_check(client, pages, *, max_requests: int = 30) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    sent = 0
    submitted: list[tuple[str, str, bool]] = []  # (marker, action, seen_in_post_response)

    for page_url, response in pages:
        for action, fields, text in _post_forms(page_url, response.text):
            for field in text:
                if (action, field) in seen or sent + 1 > max_requests:
                    continue
                seen.add((action, field))
                marker = "ws" + secrets.token_hex(4)
                payload = marker + "<x>"
                try:
                    r = client.request("POST", action, data={**fields, field: payload})
                    sent += 1
                except Exception:  # off-scope/risky/refused/unreachable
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

    # re-fetch the mapped pages once; a marker that persists is stored XSS
    stored: dict[str, tuple[str, str]] = {}
    for page_url, _ in pages:
        if not submitted or sent + 1 > max_requests:
            break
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
