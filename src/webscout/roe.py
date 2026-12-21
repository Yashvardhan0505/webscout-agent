"""Rules of Engagement loaded from a YAML file and enforced in code.

The RoE says what a scan is allowed to touch (one host, which ports), how hard
(rate), which scanners may run, and the per-scan AI budget. ScopeGuard and
SafeClient enforce the host/port/rate parts; the budget is used in the agent
stage. Rules in code, not just in a document.
"""
from __future__ import annotations

from dataclasses import dataclass

import yaml


@dataclass(frozen=True)
class RoE:
    target: str
    allowed_ports: tuple[int, ...] = ()  # empty = any port on the host
    rate_per_second: float = 5.0
    max_cost_usd: float = 0.50  # per-scan AI budget (enforced in the agent stage)
    checks: tuple[str, ...] = ("security-headers", "nuclei", "zap")


def load_roe(path: str) -> RoE:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("roe file must be a mapping of settings")
    if not data.get("target"):
        raise ValueError("roe: 'target' is required")
    return RoE(
        target=str(data["target"]),
        allowed_ports=tuple(int(p) for p in (data.get("allowed_ports") or [])),
        rate_per_second=float(data.get("rate_per_second", 5.0)),
        max_cost_usd=float(data.get("max_cost_usd", 0.50)),
        checks=tuple(data.get("checks") or ("security-headers", "nuclei", "zap")),
    )
