"""Built-in checks. First one: security response headers.

Each check is a callable (SafeClient, base_url) -> list[Finding]. The pure
header logic lives in evaluate_headers() so it can be tested without a network.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

import httpx

from .client import SafeClient
from .cookies import cookies_check
from .cors import cors_check
from .errors import ScopeError
from .findings import Finding
from .fixes import GUIDANCE
from .kev import known_exploited_from_header
from .redirectcheck import goes_to_canary
from .sqli import BOOLEAN_TITLE, confirm_boolean
from .ssti import confirm_ssti

# (header name, severity, title, detail, https_only)
_HEADER_RULES = [
    (
        "content-security-policy",
        "medium",
        "Missing Content-Security-Policy",
        "A CSP greatly reduces the impact of cross-site scripting (XSS).",
        False,
    ),
    (
        "x-content-type-options",
        "low",
        "Missing X-Content-Type-Options: nosniff",
        "Without nosniff, a browser may guess a response's type and run it unexpectedly.",
        False,
    ),
    (
        "referrer-policy",
        "low",
        "Missing Referrer-Policy",
        "Set a Referrer-Policy so full URLs are not leaked to other sites.",
        False,
    ),
    (
        "strict-transport-security",
        "medium",
        "Missing Strict-Transport-Security (HSTS)",
        "On an HTTPS site, HSTS keeps browsers from downgrading to HTTP.",
        True,
    ),
]


# browsers use HTTPS for every site under these, header or not. The ones open to the public,
# from https://chromium.googlesource.com/chromium/src/+/main/net/http/transport_security_state_static.json
_ALWAYS_HTTPS = frozenset(
    "app bank boo channel dad day dev esq foo ing insurance meme mov new nexus page phd prof "
    "rsvp zip".split())

WEAK_CSP = "Weak Content-Security-Policy"
_ANY_SOURCE = {"*", "http:", "https:", "data:"}


def _directives(policy: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for part in policy.lower().split(";"):
        if words := part.split():
            found.setdefault(words[0], words[1:])  # browsers use the first of a repeat
    return found


def _limits_scripts(policy: str) -> bool:
    """False if this policy lets injected script run: no rule for scripts, any
    source, or inline script without a nonce or hash (which switch it off)."""
    rules = _directives(policy)
    sources = next((rules[name] for name in ("script-src-elem", "script-src", "default-src")
                    if name in rules), None)
    if sources is None:
        return False
    if any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources):
        return "'strict-dynamic'" in sources or not _ANY_SOURCE & set(sources)
    return "'unsafe-inline'" not in sources and not _ANY_SOURCE & set(sources)


def _useful(name: str, value: str) -> bool:
    """Whether a browser gets any protection from this header value."""
    values = [v.strip().lower() for v in value.split(",")]
    if name == "x-content-type-options":
        return values[0] == "nosniff"
    if name == "referrer-policy":  # the last one a browser knows wins
        known = [v for v in values if v in _REFERRER]
        return bool(known) and known[-1] not in ("unsafe-url", "no-referrer-when-downgrade")
    if name == "strict-transport-security":
        age = re.search(r'max-age\s*=\s*"?(\d+)', value, re.IGNORECASE)
        return age is not None and int(age[1]) > 0
    return True


_REFERRER = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}


def _has_clickjacking_protection(headers: httpx.Headers) -> bool:
    ancestors = [rules["frame-ancestors"]
                 for policy in headers.get("content-security-policy", "").split(",")
                 if "frame-ancestors" in (rules := _directives(policy))]
    if ancestors:  # browsers then ignore X-Frame-Options
        return any(not _ANY_SOURCE & set(sources) for sources in ancestors)
    options = {v.strip().lower() for v in headers.get("x-frame-options", "").split(",")}
    return bool(options & {"deny", "sameorigin"})


class _MetaPolicies(HTMLParser):
    """Collects the policies a page may set in <meta> instead of a header."""

    def __init__(self) -> None:
        super().__init__()
        self.found: dict[str, str] = {}  # header name -> value

    def handle_starttag(self, tag, attrs) -> None:
        meta = {name: value or "" for name, value in attrs}
        if tag != "meta" or not meta.get("content", "").strip():
            return
        if meta.get("http-equiv", "").lower() == "content-security-policy":
            self.found["content-security-policy"] = meta["content"]
        if meta.get("name", "").lower() == "referrer":
            self.found["referrer-policy"] = meta["content"]


def evaluate_headers(response: httpx.Response, url: str) -> list[Finding]:
    headers = response.headers  # httpx.Headers: case-insensitive membership/get
    is_https = str(response.request.url).startswith("https://")
    findings: list[Finding] = []
    meta = _MetaPolicies()
    meta.feed(response.text)

    for name, severity, title, detail, https_only in _HEADER_RULES:
        if https_only and not is_https:
            continue
        sent = [v for v in (headers.get(name), meta.found.get(name)) if v]
        if not any(_useful(name, v) for v in sent):
            domain = response.request.url.host.rstrip(".").rpartition(".")[2].lower()
            if name == "strict-transport-security" and domain in _ALWAYS_HTTPS:
                severity = "info"
                detail = (f"Browsers already use HTTPS for every .{domain} site, so this header "
                          "adds little here.")
            findings.append(Finding(
                "security-headers", severity, title, url,
                detail if not sent else f"It is sent, but this value does not protect. {detail}",
                evidence=f"{name}: {sent[0][:200]}" if sent else ""))

    # every policy applies, so one that limits scripts is enough
    policies = [p for v in (headers.get("content-security-policy"),
                            meta.found.get("content-security-policy")) if v
                for p in v.split(",")]
    if policies and not any(map(_limits_scripts, policies)):
        findings.append(Finding(
            "security-headers", "medium", WEAK_CSP, url,
            "The policy does not stop injected scripts: it has no rule for them, or allows "
            "any site or inline script.",
            evidence=f"content-security-policy: {', '.join(policies)[:200]}"))

    # headers only: browsers ignore frame-ancestors in a <meta> CSP
    if not _has_clickjacking_protection(headers):
        findings.append(
            Finding(
                "security-headers",
                "low",
                "No clickjacking protection",
                url,
                "Set X-Frame-Options or a CSP frame-ancestors directive.",
            )
        )

    server = headers.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(
            Finding(
                "security-headers",
                "info",
                "Server version disclosed",
                url,
                "The Server header reveals software versions that help an attacker.",
                evidence=f"Server: {server}",
            )
        )

    powered_by = headers.get("x-powered-by", "")
    hit = known_exploited_from_header(server, powered_by)
    if hit:
        product, info = hit
        findings.append(Finding(
            "kev", "medium", "Software with known-exploited vulnerabilities", url,
            f"The response reveals {product.title()} ({info['vendor']}), which has "
            f"{info['count']} vulnerability(ies) in CISA's Known Exploited Vulnerabilities "
            f"catalog (most recent added {info['latest']}). Confirm this component is patched "
            "to a version not affected by those CVEs.",
            evidence=f"Server: {server}" + (f" / X-Powered-By: {powered_by}" if powered_by else ""),
        ))
    return findings


_DECIDABLE = {title for _, _, title, _, _ in _HEADER_RULES} | {
    "No clickjacking protection", "Server version disclosed", WEAK_CSP,
}

# only ZAP reports these: (header, values that protect, advice). The model made up values.
_CROSS_ORIGIN = {
    "cross-origin-opener-policy header missing or invalid": (
        "cross-origin-opener-policy",
        {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"},
        "Fix: Cross-Origin-Opener-Policy: same-origin "
        "(same-origin-allow-popups if the site opens login or payment pop-ups).",
    ),
    "cross-origin-embedder-policy header missing or invalid": (
        "cross-origin-embedder-policy",
        {"require-corp", "credentialless"},
        "Fix: Cross-Origin-Embedder-Policy: require-corp. Test it first: it blocks files "
        "from other sites that do not allow it.",
    ),
}


def header_verdict(client: SafeClient, finding: Finding) -> str | None:
    """Settle a header finding by looking, or None if it is not one. A model can
    see that a header is missing and still pick the wrong label; code cannot."""
    cross_origin = _CROSS_ORIGIN.get(finding.title.casefold())
    if finding.title not in _DECIDABLE and not cross_origin:
        return None
    try:
        response = client.get(finding.url)
    except (httpx.HTTPError, ScopeError) as exc:
        return f"INCONCLUSIVE: could not fetch the page again ({exc})"
    if cross_origin:
        header, protects, advice = cross_origin
        value = response.headers.get(header, "").split(";")[0].strip().lower()
        detail = None if value in protects else advice
    else:
        found = evaluate_headers(response, finding.url)
        detail = next((f.detail for f in found if f.title == finding.title), None)
    if detail is None:
        return "FALSE ALARM (checked in code): a fresh response does not have this problem."
    return f"CONFIRMED (checked in code): a fresh response has this problem. {detail}"


def proof_verdict(client: SafeClient, finding: Finding) -> str | None:
    """Confirm a bug one of WebScout's own probes proved, if the same proof comes
    back in a fresh response; otherwise None, so the brain judges it."""
    if finding.check == "sqli" and "login" in finding.title:
        from .authsqli import (
            confirm_login_sqli,  # a login POST, re-proved not re-fetched
        )
        proof = confirm_login_sqli(client, finding.url)
        if not proof:
            return None
        fix = GUIDANCE.get(finding.title, "")
        return "CONFIRMED (checked in code): " + proof + "." + (f" Fix: {fix}." if fix else "")
    if finding.check == "redirect":
        try:
            if not goes_to_canary(client.get(finding.url)):
                return None
        except (httpx.HTTPError, ScopeError):
            return None
        return ("CONFIRMED (checked in code): it forwarded to the test address again. "
                f"Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "command":
        from .postforms import (
            confirm_command_injection,  # a POST re-prove, not a re-fetch
        )
        proof = confirm_command_injection(client, finding.url)
        if not proof:
            return None
        return ("CONFIRMED (checked in code): " + proof + ". "
                f"Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "private":
        from .authz import confirm_private
        if not confirm_private(client, finding.url):
            return None
        return ("CONFIRMED (checked in code): the page opened again with no session. "
                f"Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "authz" and finding.severity != "info":  # re-prove with no session: the page must still leak
        anon = client.without_session()
        try:
            body = anon.get(finding.url).text
        except (httpx.HTTPError, ScopeError):
            return None
        if finding.evidence not in re.sub(r"\s+", " ", body):
            return None
        return ("CONFIRMED (checked in code): the page served its logged-in content to a "
                f"request with no session. Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "kev":  # re-read the headers and re-match the catalog
        try:
            resp = client.get(finding.url)
        except (httpx.HTTPError, ScopeError):
            return None
        hit = known_exploited_from_header(resp.headers.get("server", ""),
                                          resp.headers.get("x-powered-by", ""))
        if not hit:
            return None
        return (f"INCONCLUSIVE (checked in code): the site still says it runs {hit[0].title()}, "
                "which has bugs used in real attacks. Whether yours is patched can't be seen from "
                f"outside, so check the version. Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "idor":  # the cross-account read was proven at scan time
        try:
            body = client.get(finding.url).text  # re-prove the object is still there
        except (httpx.HTTPError, ScopeError):
            return None
        if len(re.sub(r"\s+", " ", body)) < 20:
            return None
        return ("CONFIRMED (checked in code): during the scan a second logged-in account "
                f"read this object for the same id. Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "traversal":
        from .traversal import _MARKER  # re-prove by the file's contents, not a snippet
        try:
            if not _MARKER.search(client.get(finding.url).text):
                return None
        except (httpx.HTTPError, ScopeError):
            return None
        return ("CONFIRMED (checked in code): the same system file came back. "
                f"Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "rfi":
        from .traversal import _RFI_OUT  # the injected code runs again on a re-fetch
        try:
            if not _RFI_OUT.search(client.get(finding.url).text):
                return None
        except (httpx.HTTPError, ScopeError):
            return None
        return ("CONFIRMED (checked in code): the injected code ran again and returned its "
                f"computed output. Fix: {GUIDANCE[finding.title]}.")
    if finding.check in ("cors", "cookies", "ssti") or finding.title == BOOLEAN_TITLE:
        try:
            if finding.check == "ssti":
                again = confirm_ssti(client, finding.url)
            elif finding.title == BOOLEAN_TITLE:
                again = confirm_boolean(client, finding.url)
            else:  # without a session: a site sets its cookie on the first visit only
                look = cors_check if finding.check == "cors" else cookies_check
                again = any((f.title, f.evidence) == (finding.title, finding.evidence)
                            for f in look(client.without_session(), finding.url))
        except (httpx.HTTPError, ScopeError):
            return None
        return ("CONFIRMED (checked in code): the same test gave the same result again. "
                f"Fix: {GUIDANCE[finding.title]}.") if again else None
    if finding.check in ("websocket", "cache"):
        from .cachepoison import (
            poison_finding,  # both repeat the whole test, not a re-fetch
        )
        from .websocket import socket_finding
        try:
            again = (socket_finding if finding.check == "websocket" else poison_finding)(client, finding.url)
        except (httpx.HTTPError, ScopeError):
            return None
        if not again or again.title != finding.title:
            return None
        return ("CONFIRMED (checked in code): the same test gave the same result again. "
                f"Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "csrf":
        from .csrf import csrf_check
        try:
            again = csrf_check(client, [(finding.url, client.get(finding.url))])
        except (httpx.HTTPError, ScopeError):
            return None
        if finding.evidence not in [f.evidence for f in again]:
            return None
        return ("INCONCLUSIVE (checked in code): the form still has no token. Whether the site checks "
                f"something else, such as the Origin header, can't be seen from outside. Fix: {GUIDANCE[finding.title]}.")
    if finding.check == "leaks":
        from .leaks import leak_verdict  # looks again without a session
        return leak_verdict(client, finding, GUIDANCE[finding.title])
    if finding.check not in ("xss", "sqli", "exposure", "framework") or not finding.evidence:
        return None
    try:
        body = client.get(finding.url).text
    except (httpx.HTTPError, ScopeError):
        return None
    if finding.evidence not in re.sub(r"\s+", " ", body):  # evidence has its spaces collapsed
        return None
    fix = GUIDANCE.get(finding.title, "")
    return "CONFIRMED (checked in code): the same proof came back." + (f" Fix: {fix}." if fix else "")


def security_headers_check(client: SafeClient, base_url: str) -> list[Finding]:
    response = client.settle(base_url)
    return evaluate_headers(response, str(response.url))
