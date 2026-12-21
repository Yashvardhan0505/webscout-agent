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
