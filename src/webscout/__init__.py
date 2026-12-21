"""WebScout Agent: scan websites you own, confirm findings, propose reviewed fixes."""

from .audit import AuditLog
from .client import SafeClient
from .errors import ScopeError, VerificationError
from .ratelimit import RateLimiter
from .scope import ScopeGuard, is_local_target

__version__ = "0.1.0"

__all__ = [
    "AuditLog",
    "RateLimiter",
    "SafeClient",
    "ScopeError",
    "ScopeGuard",
    "VerificationError",
    "is_local_target",
    "__version__",
]
