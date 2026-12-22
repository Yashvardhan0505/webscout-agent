"""SafeClient: the only way the tool talks to a target.

Every request passes three gates in order:
  1. scope check   - refuse anything off the verified host (raises ScopeError)
  2. rate limit    - never faster than allowed
  3. audit log     - record what was sent
Redirects are never followed automatically; use location_in_scope() to decide.
A remote target must be verified (owned) before any request; local-dev targets
are exempt. This is what makes "only scan what you own" a property of the code,
not a promise in the README.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

import httpx

from .audit import AuditLog
from .errors import ScopeError, VerificationError
from .ratelimit import RateLimiter
from .scope import ScopeGuard

# links a logged-in scan must never open: they end the session or change things
_RISKY = re.compile(
    r"(log|sign)[-_]?(out|off)|delete|remove|destroy|reset|setup|install|passw", re.IGNORECASE
)


class SafeClient:
    def __init__(
        self,
        target: str,
        *,
        verified: bool = False,
        rate_per_second: float = 5.0,
        audit: AuditLog | None = None,
        allowed_ports=(),
        logged_in: bool = False,
        avoid=(),
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.scope = ScopeGuard(target, allowed_ports=allowed_ports)
        if not (verified or self.scope.is_local):
            raise VerificationError(
                f"{self.scope.host} is not verified as owned; "
                "verify ownership or use a local target before scanning"
            )
        self._rl = RateLimiter(rate_per_second)
        self._audit = audit
        self._logged_in = logged_in
        self._avoid = tuple(avoid)
        self._client = httpx.Client(
            transport=transport, timeout=timeout, follow_redirects=False
        )

    def is_risky(self, url: str, *, unlinked: bool = False) -> bool:
        """True for a URL the owner excluded, or one that looks like it changes
        something when this client is used for a logged-in scan. An `unlinked`
        address, read from a script or robots.txt, is held to that even logged out:
        no visitor would click it.

        shortcut: judges by the words in the URL, so a harmless-looking link can
        still change data; list such paths under `avoid` in the RoE.
        """
        parts = urlsplit(url)
        path = unquote(f"{parts.path}?{parts.query}")
        return any(word in path for word in self._avoid) or (
            (self._logged_in or unlinked) and _RISKY.search(path) is not None
        )

    def request(
        self, method: str, url: str, *, data: dict | None = None, json: dict | None = None
    ) -> httpx.Response:
        self.scope.check(url)  # raises before any byte leaves the process
        if self.is_risky(url):
            raise ScopeError(f"{url!r} could change something on the target; refusing")
        self._rl.wait()
        if self._audit is not None:
            self._audit.record(target=self.scope.host, method=method, url=url)
        return self._client.request(method, url, data=data, json=json)

    def get(self, url: str) -> httpx.Response:
        return self.request("GET", url)

    def location_in_scope(self, response: httpx.Response) -> bool:
        """True if this response's redirect target is still in scope."""
        location = response.headers.get("location")
        if not location:
            return False
        absolute = str(httpx.URL(response.request.url).join(location))
        return self.scope.in_scope(absolute)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
