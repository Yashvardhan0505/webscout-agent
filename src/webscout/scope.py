"""Scope guard: the single chokepoint that keeps every request on the target.

Every outgoing request is checked here. If a URL is not the exact verified host
over http/https, it is refused -- including off-site redirects. This is what
stops the tool (or a crafted redirect, or a prompt-injected instruction) from
ever touching a site you did not ask it to.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from .errors import ScopeError


def is_local_target(host: str) -> bool:
    """True for loopback / local-dev hosts, which need no ownership proof."""
    host = host.rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".test"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").rstrip(".").lower()


class ScopeGuard:
    """Decides whether a URL is inside the verified target's scope."""

    def __init__(self, target: str, *, allowed_ports=()) -> None:
        if "://" not in target:
            target = "http://" + target
        host = _host_of(target)
        if not host:
            raise ValueError(f"target has no host: {target!r}")
        self.host = host
        self.is_local = is_local_target(host)
        self.allowed_ports = tuple(allowed_ports)  # empty = any port

    def in_scope(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        if _host_of(url) != self.host:
            return False
        if self.allowed_ports:
            port = parts.port or (443 if parts.scheme == "https" else 80)
            if port not in self.allowed_ports:
                return False
        return True

    def check(self, url: str) -> None:
        """Raise ScopeError if the URL is outside scope."""
        if not self.in_scope(url):
            raise ScopeError(f"{url!r} is outside the allowed scope ({self.host})")


def root_url(target: str) -> str:
    """The scheme://host[:port]/ root of a target, defaulting to http."""
    if "://" not in target:
        target = "http://" + target
    parts = urlsplit(target)
    return f"{parts.scheme}://{parts.netloc}/"


def page_url(target: str) -> str:
    """The exact page to scan: the target with its path kept (a site may live
    below the root), defaulting to http and dropping any #fragment."""
    if "://" not in target:
        target = "http://" + target
    parts = urlsplit(target)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
