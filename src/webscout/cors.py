"""Check for a permissive CORS policy. A server that copies any site's Origin into
Access-Control-Allow-Origin lets that site read the response; if it also allows
credentials, that site can read it using the visitor's own session.

A single read-only GET that adds an Origin header. The signal is proof, not a guess:
the server echoes a made-up origin it has never seen, so it is reflecting whatever
origin it is sent. A plain `*` (a public, credential-less API) is not flagged.
"""
from __future__ import annotations

import httpx

from .errors import ScopeError
from .findings import Finding

_PROBE = "https://webscout-cors-probe.example"


def cors_check(client, base_url: str) -> list[Finding]:
    try:
        resp = client.get(base_url, headers={"Origin": _PROBE})
    except (httpx.HTTPError, ScopeError):
        client.untested += 1
        return []
    allow = resp.headers.get("access-control-allow-origin", "").strip()
    creds = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    if allow == _PROBE:  # the server reflected an origin it has never seen: definitive
        extra = (" and allows credentials, so it can read the response using the visitor's "
                 "session" if creds else "")
        return [Finding(
            "cors", "high" if creds else "medium",
            "Permissive CORS policy (any origin reflected)", base_url,
            f"The server copies the request's Origin into Access-Control-Allow-Origin{extra}, "
            "so any website can read this response.",
            evidence=f"sent Origin: {_PROBE}; got Access-Control-Allow-Origin: {allow}"
                     + ("; Access-Control-Allow-Credentials: true" if creds else ""))]
    if allow == "*" and creds:  # browsers block *+credentials, but it is a confused policy
        return [Finding(
            "cors", "low", "CORS allows any origin with credentials", base_url,
            "Access-Control-Allow-Origin is * while credentials are allowed; browsers block "
            "that combination, but it points to a misconfigured policy.",
            evidence="Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true")]
    return []
