"""WebScout Agent: scan websites you own, confirm findings, propose reviewed fixes."""

from .agent import dedupe, rank, triage
from .agentloop import Done, MockLLM, StubBrain, ToolCall, fetch_tool, run_agent
from .audit import AuditLog
from .claude import ClaudeBrain
from .client import SafeClient
from .errors import ScopeError, VerificationError
from .findings import Finding
from .nuclei import parse_nuclei_jsonl, run_nuclei
from .pipeline import Assessment, format_report, investigate
from .ratelimit import RateLimiter
from .roe import RoE, load_roe
from .runner import run_scan
from .scope import ScopeGuard, is_local_target
from .store import FindingStore
from .verify import make_token, verify_ownership
from .zap import parse_zap_json, run_zap_baseline

__version__ = "0.4.0"

__all__ = [
    "Assessment",
    "AuditLog",
    "ClaudeBrain",
    "Done",
    "Finding",
    "format_report",
    "investigate",
    "FindingStore",
    "MockLLM",
    "StubBrain",
    "ToolCall",
    "fetch_tool",
    "run_agent",
    "RateLimiter",
    "RoE",
    "load_roe",
    "dedupe",
    "rank",
    "triage",
    "SafeClient",
    "ScopeError",
    "ScopeGuard",
    "VerificationError",
    "is_local_target",
    "make_token",
    "parse_nuclei_jsonl",
    "parse_zap_json",
    "run_nuclei",
    "run_scan",
    "run_zap_baseline",
    "verify_ownership",
    "__version__",
]
