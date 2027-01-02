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
from .errors import Blocked, ScopeError, VerificationError
from .ratelimit import RateLimiter
from .scope import ScopeGuard

# links a scan must never open: they end the session or change things
_RISKY = re.compile(
    r"(log|sign)[-_]?(out|off)|delete|remove|destroy|reset|setup|install|passw", re.IGNORECASE
)


# larger bodies are cut, so one big download cannot fill the memory
MAX_BODY = 5_000_000


class SafeClient:
    def __init__(
        self,
        target: str,
        *,
        verified: bool = False,
        rate_per_second: float = 5.0,
        audit: AuditLog | None = None,
        allowed_ports=(),
        avoid=(),
        form_values: dict[str, str] | None = None,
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
        self._avoid = tuple(avoid)
        self.form_values = form_values or {}  # field name -> a value the owner says is valid
        self.cut_short = 0  # responses larger than MAX_BODY
        self.untested = 0  # inputs, pages and scripts a check had to skip; reports must say so
        self._client = httpx.Client(
            transport=transport, timeout=timeout, follow_redirects=False
        )
        self._config = dict(  # to clone a fresh, cookie-less client with the same rules
            target=target, verified=verified, rate_per_second=rate_per_second,
            audit=audit, allowed_ports=allowed_ports, avoid=avoid,
            form_values=form_values,
            transport=transport, timeout=timeout,
        )

    def without_session(self) -> SafeClient:
        """A new client with the same scope, ports and limits but a fresh cookie
        jar, to test whether a page is served to a visitor who is not logged in."""
        return SafeClient(**self._config)

    @property
    def cookies(self) -> httpx.Cookies:
        return self._client.cookies

    def is_risky(self, url: str) -> bool:
        """True for a URL the owner excluded, or one that looks like it changes
        something. Being logged out does not make such a link safe.

        shortcut: judges by the words in the URL, so a harmless-looking link can
        still change data; list such paths under `avoid` in the RoE.
        """
        parts = urlsplit(url)
        path = unquote(f"{parts.path}?{parts.query}")
        return any(word in path for word in self._avoid) or _RISKY.search(path) is not None

    def request(
        self, method: str, url: str, *, data: dict | None = None, json: dict | None = None,
        headers: dict | None = None,
    ) -> httpx.Response:
        self.scope.check(url)  # raises before any byte leaves the process
        if self.is_risky(url):
            raise ScopeError(f"{url!r} could change something on the target; refusing")
        self._rl.wait()
        if self._audit is not None:
            self._audit.record(target=self.scope.host, method=method, url=url)
        with self._client.stream(method, url, data=data, json=json, headers=headers) as response:
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_BODY:
                    self.cut_short += 1
                    break
        if response.status_code in (429, 503):  # too many requests, or down for now
            raise Blocked(f"the site is refusing requests for now (HTTP {response.status_code})")
        # the body is already decoded, so the headers that describe its encoding must go
        headers = [(k, v) for k, v in response.headers.multi_items()
                   if k not in ("content-encoding", "content-length", "transfer-encoding")]
        return httpx.Response(response.status_code, headers=headers,
                              content=bytes(body[:MAX_BODY]), request=response.request)

    def get(self, url: str, *, headers: dict | None = None) -> httpx.Response:
        return self.request("GET", url, headers=headers)

    def settle(self, url: str) -> httpx.Response:
        """GET a start address, following redirects that stay in scope (http to
        https, usually), so the real page is judged and not the redirect."""
        for _ in range(5):
            response = self.get(url)
            if not response.has_redirect_location:
                return response
            url = str(response.url.join(response.headers["location"]))
            if not self.scope.in_scope(url):
                raise ScopeError(f"{response.url} redirects to {url}, which is outside the "
                                 "approved scope; to scan it, make it the target")
        raise ScopeError(f"{response.url} redirects too many times")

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
