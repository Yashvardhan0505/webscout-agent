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

import httpx

from .audit import AuditLog
from .errors import VerificationError
from .ratelimit import RateLimiter
from .scope import ScopeGuard


class SafeClient:
    def __init__(
        self,
        target: str,
        *,
        verified: bool = False,
        rate_per_second: float = 5.0,
        audit: AuditLog | None = None,
        allowed_ports=(),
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
        self._client = httpx.Client(
            transport=transport, timeout=timeout, follow_redirects=False
        )

    def request(self, method: str, url: str) -> httpx.Response:
        self.scope.check(url)  # raises before any byte leaves the process
        self._rl.wait()
        if self._audit is not None:
            self._audit.record(target=self.scope.host, method=method, url=url)
        return self._client.request(method, url)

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

    def __enter__(self) -> "SafeClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
