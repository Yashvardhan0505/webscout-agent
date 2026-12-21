"""Exceptions raised by the safety core."""


class ScopeError(Exception):
    """Raised when a URL falls outside the verified target's scope."""


class VerificationError(Exception):
    """Raised when a target has not been verified as owned/permitted."""
