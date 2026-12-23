"""Exceptions raised by the safety core."""
import httpx


class ScopeError(Exception):
    """Raised when a URL falls outside the verified target's scope."""


class Blocked(httpx.HTTPError):
    """The site refused to answer, so nothing was learned: never read it as a clean page."""


class VerificationError(Exception):
    """Raised when a target has not been verified as owned/permitted."""
