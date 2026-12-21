"""Ownership verification: prove you control a target before scanning it.

Two ways to prove ownership, same as other scanners use:
  - DNS: add a TXT record containing the token.
  - File: serve the token at /.well-known/webscout-verify.txt.
Local-dev targets (loopback, *.localhost, *.test) skip this; see scope.is_local_target.
"""
from __future__ import annotations

import secrets

WELL_KNOWN_PATH = "/.well-known/webscout-verify.txt"
_PREFIX = "webscout-verify="


def make_token() -> str:
    """A fresh verification token to place in DNS or the well-known file."""
    return _PREFIX + secrets.token_urlsafe(24)


def text_contains_token(text: str, token: str) -> bool:
    return bool(token) and token in (text or "")


def dns_contains_token(records: list[str], token: str) -> bool:
    return any(token in record for record in records)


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
