"""`python -m webscout scan <target>` -- the one command."""
from __future__ import annotations

import argparse
import sys

from .findings import Finding
from .runner import run_scan
from .scope import ScopeGuard, is_local_target
from .store import FindingStore
from .verify import verify_ownership

_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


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
    args = parser.parse_args(argv)

    host = ScopeGuard(args.target).host

    verified = False
    if not is_local_target(host):
        if not args.token:
            print(
                f"refusing to scan {host}: prove ownership with --token (see SECURITY.md)",
                file=sys.stderr,
            )
            return 2
        if not verify_ownership(args.target, args.token):
            print(f"ownership of {host} could not be verified", file=sys.stderr)
            return 2
        verified = True

    findings = run_scan(args.target, verified=verified, rate_per_second=args.rate)
    _print(findings, host)
    if args.db:
        with FindingStore(args.db) as store:
            scan_id = store.save_scan(args.target, findings)
        print(f"saved as scan #{scan_id} in {args.db}")
    return 0
