"""Rules of Engagement loaded from a YAML file and enforced in code.

The RoE says what a scan is allowed to touch (one host, which ports), how hard
(rate), which scanners may run, and the per-scan AI budget. ScopeGuard and
SafeClient enforce the host/port/rate parts; the budget is used in the agent
stage. Rules in code, not just in a document.
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields

import yaml

from .login import Login

MAX_LINKS = 100  # followed to find pages: about 20 seconds at the default rate


@dataclass(frozen=True)
class RoE:
    target: str
    allowed_ports: tuple[int, ...] = ()  # empty = any port on the host
    rate_per_second: float = 5.0
    max_cost_usd: float = 0.50  # per-scan AI budget (enforced in the agent stage)
    max_links: int = MAX_LINKS  # links followed to find pages
    checks: tuple[str, ...] = (
        "security-headers", "nuclei", "zap", "xss", "sqli", "ssti", "traversal", "exposure", "leaks",
        "redirect", "cookies", "websocket", "cache", "access-control")
    avoid: tuple[str, ...] = ()  # never request a URL whose path contains one of these
    private: tuple[str, ...] = ()  # pages under these paths must not open without a login
    form_values: dict[str, str] = field(default_factory=dict)  # field name -> a valid value
    login: Login | None = None
    login2: Login | None = None  # a second account, only for the opt-in `idor` check
    # second opt-in for the `post-write` check, which submits forms and may create
    # data; set true only on a disposable test/staging copy you own
    allow_state_changing: bool = False


OPT_IN_CHECKS = ("auth-post", "post-write", "idor", "browser")


def load_roe(path: str) -> RoE:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("roe file must be a mapping of settings")
    if not data.get("target"):
        raise ValueError("roe: 'target' is required")
    # a misspelled safety setting must not be silently ignored
    unknown = set(data) - {f.name for f in fields(RoE)}
    if unknown:
        raise ValueError(f"roe: unknown setting(s): {', '.join(sorted(map(str, unknown)))}")
    checks = data.get("checks")
    if checks is None:  # left out; an empty list means no optional checks
        checks = list(RoE.checks)
    known = (*RoE.checks, *OPT_IN_CHECKS)
    if not isinstance(checks, list) or any(c not in known for c in checks):
        raise ValueError(f"roe: 'checks' must be a list from: {', '.join(known)}")
    allow_state_changing = data.get("allow_state_changing", False)
    if not isinstance(allow_state_changing, bool):  # the text "false" would count as true
        raise ValueError("roe: 'allow_state_changing' must be true or false, without quotes")
    avoid = data.get("avoid") or []
    if not isinstance(avoid, list) or not all(isinstance(a, str) and a for a in avoid):
        raise ValueError("roe: 'avoid' must be a list of paths")
    private = data.get("private") or []
    if not isinstance(private, list) or not all(
            isinstance(p, str) and p.startswith("/") and not p.startswith("//") for p in private):
        raise ValueError("roe: 'private' must be a list of paths that start with /")
    form_values = data.get("form_values") or {}
    if not isinstance(form_values, dict) or not all(
            isinstance(x, str) for pair in form_values.items() for x in pair):
        raise ValueError("roe: 'form_values' must be field names with values in quotes")
    login = data.get("login")
    if login is not None:
        needed = ("url", "username", "logged_in_text")
        if not isinstance(login, dict) or not all(login.get(k) for k in needed):
            raise ValueError(f"roe: 'login' needs {', '.join(needed)}")
        login = Login(**{k: str(login[k]) for k in needed})
    login2 = data.get("login2")
    if login2 is not None:
        needed = ("url", "username", "logged_in_text")
        if not isinstance(login2, dict) or not all(login2.get(k) for k in needed):
            raise ValueError(f"roe: 'login2' needs {', '.join(needed)}")
        login2 = Login(**{k: str(login2[k]) for k in needed})
    max_links = data.get("max_links", MAX_LINKS)
    if type(max_links) is not int or max_links < 1:  # true would count as 1
        raise ValueError("roe: 'max_links' must be a whole number, 1 or more")
    return RoE(
        target=str(data["target"]),
        allowed_ports=tuple(int(p) for p in (data.get("allowed_ports") or [])),
        rate_per_second=float(data.get("rate_per_second", 5.0)),
        max_cost_usd=float(data.get("max_cost_usd", 0.50)),
        max_links=max_links,
        checks=tuple(checks),
        avoid=tuple(avoid),
        private=tuple(private),
        form_values=form_values,
        login=login,
        login2=login2,
        allow_state_changing=allow_state_changing,
    )
