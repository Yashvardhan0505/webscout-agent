"""WebScout Agent: scan websites you own, confirm findings, propose reviewed fixes."""

from .audit import AuditLog
from .client import SafeClient
from .errors import ScopeError, VerificationError
from .findings import Finding
from .ratelimit import RateLimiter
from .runner import run_scan
from .scope import ScopeGuard, is_local_target
from .verify import make_token, verify_ownership

__version__ = "0.1.0"

__all__ = [
    "AuditLog",
    "Finding",
    "RateLimiter",
    "SafeClient",
    "ScopeError",
    "ScopeGuard",
    "VerificationError",
    "is_local_target",
    "make_token",
    "run_scan",
    "verify_ownership",
    "__version__",
]
