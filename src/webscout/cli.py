"""`python -m webscout scan <target>` and `python -m webscout token`."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import dns.resolver
import httpx
import yaml

from .agentloop import BudgetExceeded, StubBrain
from .audit import AuditLog
from .claude import BrainError, ClaudeBrain
from .client import SafeClient
from .findings import SEVERITIES, Finding
from .nuclei import run_nuclei
from .pipeline import format_report, investigate
from .roe import load_roe
from .runner import run_scan
from .scope import ScopeGuard, is_local_target, page_url, root_url
from .store import FindingStore
from .verify import WELL_KNOWN_PATH, is_valid_token, make_token, verify_ownership
from .zap import run_zap_baseline

# print most severe first; derived from SEVERITIES so it can't drift out of sync
_ORDER = {sev: i for i, sev in enumerate(reversed(SEVERITIES))}


def _run_scanner(fn, target: str, name: str, *, audit: AuditLog | None = None, **kwargs):
    """Run an external scanner. Returns (findings, status); on failure returns
    ([], "error: ...") so a scan that did not run is never shown as clean."""
    if audit is not None:
        audit.record(target=target, tool=name, action="external-scan")
    try:
        return fn(target, **kwargs), "ok"
    except Exception as exc:  # external tool orchestration: many failure modes
        print(f"{name} did not run: {exc}", file=sys.stderr)
        return [], f"error: {exc}"


def _load_env(path: str = ".env") -> None:
    """Read KEY=value lines into the environment; variables already set win."""
    if not Path(path).is_file():
        return
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def _print(findings: list[Finding], host: str) -> None:
    if not findings:
        print(f"{host}: no issues from the built-in checks.")
        return
    previous = None
    for f in sorted(findings, key=lambda f: (_ORDER.get(f.severity, 9), f.title)):
        heading = (f.severity, f.title, f.detail)
        if heading != previous:  # one issue on many pages: explain it once
            print(f"[{f.severity.upper():>6}] {f.title}")
            if f.detail:
                print(f"         {f.detail}")
            previous = heading
        print(f"         at {f.url}")
        if f.evidence:
            print(f"         evidence: {f.evidence}")
    print(f"\n{len(findings)} finding(s) for {host}.")


def _scan(args) -> int:
    if args.roe:
        try:
            roe = load_roe(args.roe)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"roe error: {exc}", file=sys.stderr)
            return 2
        target, rate = roe.target, roe.rate_per_second
        allowed_ports, allowed_checks = roe.allowed_ports, set(roe.checks)
        budget = roe.max_cost_usd
        if args.target and ScopeGuard(args.target).host != ScopeGuard(target).host:
            print("target does not match the roe; refusing", file=sys.stderr)
            return 2
    else:
        if not args.target:
            print("give a target, or --roe <file>", file=sys.stderr)
            return 2
        target, rate = args.target, args.rate
        allowed_ports, allowed_checks = (), {"security-headers", "nuclei", "zap"}
        budget = 0.50

    try:
        guard = ScopeGuard(target, allowed_ports=allowed_ports)
    except ValueError as exc:
        print(f"invalid target: {exc}", file=sys.stderr)
        return 2
    host = guard.host

    if allowed_ports and not guard.in_scope(root_url(target)):
        print(
            f"{target}'s port is not in the roe allowed_ports {list(allowed_ports)}; refusing",
            file=sys.stderr,
        )
        return 2
    for name, requested in (("nuclei", args.nuclei), ("zap", args.zap)):
        if requested and name not in allowed_checks:
            print(f"{name} is not in the roe allowed checks; refusing", file=sys.stderr)
            return 2

    verified = False
    if not is_local_target(host):
        if not args.token:
            print(
                f"refusing to scan {host}: prove ownership with --token "
                "(run `webscout token`, see SECURITY.md)",
                file=sys.stderr,
            )
            return 2
        if not is_valid_token(args.token):
            print("malformed --token: generate one with `webscout token`", file=sys.stderr)
            return 2
        if not verify_ownership(target, args.token, resolver=dns.resolver):
            print(f"ownership of {host} could not be verified", file=sys.stderr)
            return 2
        verified = True

    brain = StubBrain()
    if args.live:  # before the scan, so a missing setup fails at once
        _load_env()
        try:
            brain = ClaudeBrain()
        except ImportError:
            print('--live needs the Claude SDK: pip install -e ".[live]"', file=sys.stderr)
            return 2

    audit = AuditLog(args.audit)
    try:
        findings = run_scan(
            target, verified=verified, rate_per_second=rate, audit=audit,
            allowed_ports=allowed_ports,
        )
    except httpx.HTTPError as exc:  # target down/unreachable: report, don't crash
        print(f"could not reach {host}: {exc}", file=sys.stderr)
        return 3
    sources = {"security-headers": "ok"}

    scan_url = page_url(target)
    if args.nuclei:
        found, sources["nuclei"] = _run_scanner(
            run_nuclei, scan_url, "nuclei", audit=audit, rate_per_second=rate
        )
        findings += found
    if args.zap:
        found, sources["zap"] = _run_scanner(run_zap_baseline, scan_url, "zap", audit=audit)
        findings += found

    _print(findings, host)
    print("scanners: " + ", ".join(f"{k}={v}" for k, v in sources.items()))
    if args.db:
        with FindingStore(args.db) as store:
            scan_id = store.save_scan(target, findings, sources)
        print(f"saved as scan #{scan_id} in {args.db}")

    if args.agent or args.live:
        with SafeClient(
            target, verified=verified, rate_per_second=rate, audit=audit,
            allowed_ports=allowed_ports,
        ) as client:
            try:
                assessments = investigate(findings, client, brain, max_cost_usd=budget)
            except (BrainError, BudgetExceeded) as exc:
                print(f"agent stopped: {exc} (spent ${brain.cost_usd:.4f})", file=sys.stderr)
                return 4
        print()
        print(format_report(target, assessments))
        if args.live:
            print(f"\nAI cost: ${brain.cost_usd:.4f}")
    return 0


def _token() -> int:
    print(make_token())
    print(
        f"Put this on its own line at {WELL_KNOWN_PATH} on the target, "
        "or in a DNS TXT record for the host, then pass it with --token.",
        file=sys.stderr,
    )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="webscout", description="Scan a website you own for security issues."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a target you own")
    scan.add_argument(
        "target", nargs="?", help="e.g. http://127.0.0.1:3000 (omit if --roe sets it)"
    )
    scan.add_argument("--roe", help="Rules of Engagement YAML (sets target/ports/rate/checks)")
    scan.add_argument("--token", help="ownership token (required for non-local targets)")
    scan.add_argument("--rate", type=float, default=5.0, help="max requests per second")
    scan.add_argument("--db", help="save findings to this SQLite file")
    scan.add_argument("--audit", default="scans/audit.jsonl", help="request audit log path")
    scan.add_argument("--nuclei", action="store_true", help="also run Nuclei (safe templates)")
    scan.add_argument("--zap", action="store_true", help="also run the ZAP baseline (passive) scan")
    scan.add_argument(
        "--agent",
        action="store_true",
        help="confirm findings with evidence and print a report (free stub brain, no AI)",
    )
    scan.add_argument(
        "--live",
        action="store_true",
        help="like --agent, but Claude Haiku judges each finding; costs money and "
        "sends findings and fetched pages to the Claude API",
    )

    sub.add_parser("token", help="print a fresh ownership token")

    args = parser.parse_args(argv)
    if args.command == "token":
        return _token()
    return _scan(args)
