"""Ownership verification: prove you control a target before scanning it.

Two ways to prove ownership, same as other scanners use:
  - DNS: add a TXT record containing the token.
  - File: serve the token at /.well-known/webscout-verify.txt.
Local-dev targets (loopback, *.localhost, *.test) skip this; see scope.is_local_target.
"""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

WELL_KNOWN_PATH = "/.well-known/webscout-verify.txt"
_PREFIX = "webscout-verify="
# exactly what make_token() produces: token_urlsafe(24) is 32 url-safe chars
_TOKEN_RE = re.compile(re.escape(_PREFIX) + r"[A-Za-z0-9_-]{32}")


def make_token() -> str:
    """A fresh verification token to place in DNS or the well-known file."""
    return _PREFIX + secrets.token_urlsafe(24)


def saved_token(host: str) -> str:
    """This user's token for a host, made once and kept, so the DNS record or file
    already in place keeps working. It proves nothing by itself: the site is still
    checked for it every time."""
    path = Path.home() / ".webscout" / "tokens.json"
    try:
        tokens = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        tokens = {}
    if not isinstance(tokens, dict):
        tokens = {}
    if is_valid_token(str(tokens.get(host, ""))):
        return tokens[host]
    tokens[host] = make_token()
    try:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(tokens, indent=2), encoding="utf-8")
    except OSError:  # nowhere to keep it: it still works until the app closes
        pass
    return tokens[host]


def is_valid_token(token: str) -> bool:
    """Only tokens shaped like make_token() count; a short guessable token
    (e.g. "html") would otherwise match pages the scanner does not own."""
    return bool(_TOKEN_RE.fullmatch(token or ""))


def text_contains_token(text: str, token: str) -> bool:
    """True if a line of the file is exactly the token. Substring matching
    let any catch-all page (an SPA serving index.html with 200) verify."""
    if not is_valid_token(token):
        return False
    return any(line.strip() == token for line in (text or "").splitlines())


def dns_contains_token(records: list[str], token: str) -> bool:
    """True if a TXT record is exactly the token."""
    return is_valid_token(token) and any(r.strip() == token for r in records)


def verify_via_dns(host: str, token: str, resolver) -> bool:
    """True if any TXT record of `host` contains the token.

    `resolver` is injected (e.g. dns.resolver) so this stays testable offline.
    Any lookup failure (no record, NXDOMAIN, timeout) means 'not verified'.
    """
    try:
        records = [str(r).strip('"') for r in resolver.resolve(host, "TXT")]
    except Exception:
        return False
    return dns_contains_token(records, token)


def verify_via_file(target, token, *, transport=None, timeout=10.0) -> bool:
    """True if the target serves the token at the well-known path, in scope.

    A one-off scoped probe, separate from SafeClient (which is only ever used
    after ownership is proven).
    """
    import httpx

    from .scope import ScopeGuard, root_url

    guard = ScopeGuard(target)
    url = root_url(target).rstrip("/") + WELL_KNOWN_PATH
    try:
        with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as c:
            resp = c.get(url)
    except Exception:
        return False
    if not guard.in_scope(str(resp.request.url)):  # a redirect took us off-site
        return False
    return resp.status_code == 200 and text_contains_token(resp.text, token)


def verify_ownership(target, token, *, resolver=None, transport=None) -> bool:
    """Local targets pass automatically; otherwise try DNS then the well-known file."""
    from .scope import ScopeGuard, is_local_target

    host = ScopeGuard(target).host
    if is_local_target(host):
        return True
    if resolver is not None and verify_via_dns(host, token, resolver):
        return True
    return verify_via_file(target, token, transport=transport)
