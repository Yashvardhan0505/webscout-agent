"""`python -m webscout scan <target>` -- the one command."""
from __future__ import annotations

import argparse
import sys

from .findings import SEVERITIES, Finding
from .nuclei import run_nuclei
from .runner import run_scan
from .scope import ScopeGuard, is_local_target, root_url
from .store import FindingStore
from .verify import is_valid_token, verify_ownership
from .zap import run_zap_baseline

# print most severe first; derived from SEVERITIES so it can't drift out of sync
_ORDER = {sev: i for i, sev in enumerate(reversed(SEVERITIES))}


def _run_scanner(fn, target: str, name: str) -> list[Finding]:
    """Run an external scanner, but keep going (with a note) if it is missing or fails."""
    try:
        return fn(target)
    except Exception as exc:  # external tool orchestration: many failure modes, degrade gracefully
        print(f"{name} did not run: {exc}", file=sys.stderr)
        return []


def _print(findings: list[Finding], host: str) -> None:
    if not findings:
        print(f"{host}: no issues from the built-in checks.")
        return
    for f in sorted(findings, key=lambda f: _ORDER.get(f.severity, 9)):
        print(f"[{f.severity.upper():>6}] {f.title}")
        if f.detail:
            print(f"         {f.detail}")
        if f.evidence:
            print(f"         evidence: {f.evidence}")
    print(f"\n{len(findings)} finding(s) for {host}.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="webscout", description="Scan a website you own for security issues."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a target you own")
    scan.add_argument("target", help="e.g. http://127.0.0.1:3000 or https://example.com")
    scan.add_argument("--token", help="ownership token (required for non-local targets)")
    scan.add_argument("--rate", type=float, default=5.0, help="max requests per second")
    scan.add_argument("--db", help="save findings to this SQLite file")
    scan.add_argument("--nuclei", action="store_true", help="also run Nuclei (safe templates)")
    scan.add_argument("--zap", action="store_true", help="also run the ZAP baseline (passive) scan")
    args = parser.parse_args(argv)

    try:
        host = ScopeGuard(args.target).host
    except ValueError as exc:
        print(f"invalid target: {exc}", file=sys.stderr)
        return 2

    verified = False
    if not is_local_target(host):
        if not args.token:
            print(
                f"refusing to scan {host}: prove ownership with --token (see SECURITY.md)",
                file=sys.stderr,
            )
            return 2
        if not is_valid_token(args.token):
            print(
                "malformed --token: generate one with webscout.make_token()",
                file=sys.stderr,
            )
            return 2
        if not verify_ownership(args.target, args.token):
            print(f"ownership of {host} could not be verified", file=sys.stderr)
            return 2
        verified = True

    findings = run_scan(args.target, verified=verified, rate_per_second=args.rate)
    scan_url = root_url(args.target)
    if args.nuclei:
        findings += _run_scanner(run_nuclei, scan_url, "nuclei")
    if args.zap:
        findings += _run_scanner(run_zap_baseline, scan_url, "zap")
    _print(findings, host)
    if args.db:
        with FindingStore(args.db) as store:
            scan_id = store.save_scan(args.target, findings)
        print(f"saved as scan #{scan_id} in {args.db}")
    return 0
