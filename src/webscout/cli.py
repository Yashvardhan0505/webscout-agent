"""`python -m webscout`: the scan, engage, bots, fix and token commands."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import dns.resolver
import httpx
import yaml

from .agentloop import BudgetExceeded, StubBrain
from .app import run_app
from .audit import AuditLog
from .bottrap import NOT_TESTED, check_caught, describe, load_caught
from .claude import BrainError, ClaudeBrain
from .client import SafeClient
from .engagement import Engagement
from .errors import ScopeError
from .findings import SEVERITIES, Finding, diff_findings
from .fixes import APPLY, FILENAME, detect_stack, fix_config, fix_hint, propose_fixes
from .login import PASSWORD2_VARIABLE, PASSWORD_VARIABLE
from .nuclei import run_nuclei
from .ollama import OllamaBrain
from .openai_brain import OpenAIBrain
from .pipeline import format_report, investigate
from .roe import RoE, load_roe
from .runner import run_scan
from .scope import ScopeGuard, is_local_target, page_url, root_url
from .store import FindingStore
from .verify import (
    WELL_KNOWN_PATH,
    check_ownership,
    is_valid_token,
    make_token,
    meta_tag,
)
from .webrun import GENTLE, incomplete_note, scan_site, step_statuses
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
            print(f"         fix: {fix_hint(f.title)}")
            if (cfg := fix_config(f.title)):
                for line in cfg.splitlines():
                    print(f"           {line}")
            previous = heading
        print(f"         at {f.url}")
        if f.evidence:
            print(f"         evidence: {f.evidence}")
    print(f"\n{len(findings)} finding(s) for {host}.")


def _json_report(target, host, findings, sources, verdicts) -> str:
    """Findings as structured JSON for scripts and CI. verdicts maps a
    finding to its agent verdict, empty when the agent did not run."""
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    items = []
    for f in sorted(findings, key=lambda f: (_ORDER.get(f.severity, 9), f.title)):
        item = {"severity": f.severity, "title": f.title, "url": f.url,
                "detail": f.detail, "evidence": f.evidence, "fix": fix_hint(f.title)}
        if (cfg := fix_config(f.title)):
            item["config"] = cfg
        if f in verdicts:
            item["verdict"] = verdicts[f]
        items.append(item)
    return json.dumps({
        "target": target, "host": host,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanners": sources, "counts": counts, "findings": items,
    }, indent=2)


def _ownership_steps(target: str, token: str) -> str:
    """Exact, copy-pasteable instructions to prove ownership of a remote target."""
    well_known = root_url(target).rstrip("/") + WELL_KNOWN_PATH
    host = ScopeGuard(target).host
    return (
        f"To prove you own {host}, put this exact line in one of these places:\n"
        f"    {token}\n"
        f"  - a file served at {well_known} (the whole file is just that line), or\n"
        f"  - a DNS TXT record for {host} (its value is that line), or\n"
        f"  - this tag inside the <head> of your home page, {root_url(target)}\n"
        f"    {meta_tag(token)}\n"
        f"Then confirm with:  webscout verify {target} --token {token}"
    )


def _authorize(args) -> tuple[RoE, bool] | None:
    """The gate in front of every command that touches a target: the rules to
    follow and whether ownership was proven, or None if refused."""
    if args.roe:
        try:
            roe = load_roe(args.roe)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"roe error: {exc}", file=sys.stderr)
            return None
        if args.target and ScopeGuard(args.target).host != ScopeGuard(roe.target).host:
            print("target does not match the roe; refusing", file=sys.stderr)
            return None
    else:
        if not args.target:
            print("give a target, or --roe <file>", file=sys.stderr)
            return None
        roe = RoE(target=args.target, rate_per_second=args.rate)
    if not roe.rate_per_second > 0:
        print("the request rate must be more than 0", file=sys.stderr)
        return None

    try:
        guard = ScopeGuard(roe.target, allowed_ports=roe.allowed_ports)
    except ValueError as exc:
        print(f"invalid target: {exc}", file=sys.stderr)
        return None
    host = guard.host

    if roe.allowed_ports and not guard.in_scope(root_url(roe.target)):
        print(
            f"{roe.target}'s port is not in the roe allowed_ports {list(roe.allowed_ports)}; "
            "refusing",
            file=sys.stderr,
        )
        return None
    if roe.login and not guard.in_scope(roe.login.url):
        print("the roe login url is outside the target; refusing", file=sys.stderr)
        return None
    for name, requested in (("nuclei", args.nuclei), ("zap", args.zap)):
        if requested and name not in roe.checks:
            print(f"{name} is not in the roe allowed checks; refusing", file=sys.stderr)
            return None

    if is_local_target(host):
        return roe, False
    if not args.token:
        print(
            f"refusing to scan {host}: prove ownership with --token "
            "(run `webscout token`, see SECURITY.md)",
            file=sys.stderr,
        )
        return None
    if not is_valid_token(args.token):
        print("malformed --token: generate one with `webscout token`", file=sys.stderr)
        return None
    if not (owned := check_ownership(roe.target, args.token, resolver=dns.resolver)):
        print(owned.problem, file=sys.stderr)
        print(f"could not verify that you own {host}.", file=sys.stderr)
        print(_ownership_steps(roe.target, args.token), file=sys.stderr)
        return None
    return roe, True


def _brain(args):
    """The brain the flags ask for, or None if it is not set up."""
    if args.ollama:
        return OllamaBrain(args.ollama)
    if args.live:
        _load_env()
        try:
            return ClaudeBrain()
        except ImportError:
            print('--live needs the Claude SDK: pip install "webscout-agent[live]"', file=sys.stderr)
            return None
    if args.openai:
        _load_env()
        try:
            return OpenAIBrain(args.openai)
        except ImportError:
            print('--openai needs the OpenAI SDK: pip install "webscout-agent[openai]"',
                  file=sys.stderr)
            return None
    return StubBrain()


def _engage(args) -> int:
    authorized = _authorize(args)
    if authorized is None:
        return 2
    roe, verified = authorized
    password = ""
    if roe.login:
        _load_env()
        password = os.environ.get(PASSWORD_VARIABLE, "")
        if not password:
            print(f"the roe has a login: put {PASSWORD_VARIABLE}=... in .env", file=sys.stderr)
            return 2
    password2 = ""
    if roe.login2:
        _load_env()
        password2 = os.environ.get(PASSWORD2_VARIABLE, "")
        if not password2:
            print(f"the roe has login2: put {PASSWORD2_VARIABLE}=... in .env", file=sys.stderr)
            return 2
    brain = _brain(args)
    if brain is None:
        return 2
    audit = AuditLog(args.audit)

    def external(name, fn, **kwargs):
        audit.record(target=roe.target, tool=name, action="external-scan")
        return fn(page_url(roe.target), **kwargs)

    scanners = {}
    if args.nuclei:
        scanners["Nuclei"] = lambda: external(
            "nuclei", run_nuclei, rate_per_second=roe.rate_per_second,
            update_templates=args.nuclei_update,
        )
    if args.zap:
        scanners["ZAP"] = lambda: external("zap", run_zap_baseline)
    with SafeClient(
        roe.target, verified=verified, rate_per_second=roe.rate_per_second, audit=audit,
        allowed_ports=roe.allowed_ports, avoid=roe.avoid, form_values=roe.form_values,
    ) as client:
        engagement = Engagement(
            roe.target, client, brain, scanners=scanners, max_cost_usd=roe.max_cost_usd,
            login=roe.login, password=password,
            login2=roe.login2, password2=password2, test_idor="idor" in roe.checks,
            test_xss="xss" in roe.checks, test_sqli="sqli" in roe.checks,
            test_ssti="ssti" in roe.checks,
            test_traversal="traversal" in roe.checks,
            test_exposure="exposure" in roe.checks,
            test_leaks="leaks" in roe.checks,
            test_redirect="redirect" in roe.checks,
            test_cookies="cookies" in roe.checks,
            test_websocket="websocket" in roe.checks,
            test_cache="cache" in roe.checks,
            test_browser="browser" in roe.checks,
            test_auth_post="auth-post" in roe.checks,
            test_post_write="post-write" in roe.checks,
            test_authz="access-control" in roe.checks,
            allow_state_changing=roe.allow_state_changing,
            max_links=roe.max_links,
            private=roe.private if "access-control" in roe.checks else (),
        )
        run_app(engagement, roe)
    if args.db and engagement.findings:
        with FindingStore(args.db) as store:
            scan_id = store.save_scan(
                roe.target, engagement.reviewed_findings(),
                {o.title: o.status for o in engagement.objectives},
            )
        print(f"saved as scan #{scan_id} in {args.db}")
    return 0


def _fails(findings, threshold: str) -> bool:
    """True if any finding is at or above the fail-on severity ('never' is off)."""
    if threshold == "never":
        return False
    bar = SEVERITIES.index(threshold)
    return any(SEVERITIES.index(f.severity) >= bar for f in findings)


def _scan(args) -> int:
    authorized = _authorize(args)
    if authorized is None:
        return 2
    roe, verified = authorized
    target, rate, allowed_ports = roe.target, roe.rate_per_second, roe.allowed_ports
    host = ScopeGuard(target).host
    if roe.login or roe.avoid or roe.private:
        print("scan ignores the roe's login, avoid and private; use `engage` for them",
              file=sys.stderr)
        return 2
    brain = _brain(args)  # before the scan, so a missing setup fails at once
    if brain is None:
        return 2

    audit = AuditLog(args.audit)
    unfinished = False
    sources = {"security-headers": "ok"}
    try:
        if args.gentle:
            engagement = scan_site(
                target, verified=verified, checks=[c for c in GENTLE if c in roe.checks],
                rate_per_second=rate,
                audit_path=args.audit, allowed_ports=allowed_ports, max_links=roe.max_links,
            )
            findings = engagement.findings
            unfinished = any(o.status != "done" for o in engagement.objectives)
            sources = {step: status for step, status in step_statuses(engagement).items()
                       if status != "ok" or not step.startswith("Confirm ")}
            if note := incomplete_note(engagement):
                print(note, file=sys.stderr)
        else:
            findings = run_scan(
                target, verified=verified, rate_per_second=rate, audit=audit,
                allowed_ports=allowed_ports,
            )
    except httpx.HTTPError as exc:  # target down/unreachable: report, don't crash
        print(f"could not reach {host}: {exc}", file=sys.stderr)
        return 3
    except ScopeError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2

    scan_url = page_url(target)
    if args.nuclei:
        found, sources["nuclei"] = _run_scanner(
            run_nuclei, scan_url, "nuclei", audit=audit, rate_per_second=rate,
            update_templates=args.nuclei_update,
        )
        findings += found
    if args.zap:
        found, sources["zap"] = _run_scanner(run_zap_baseline, scan_url, "zap", audit=audit)
        findings += found

    assessments = None
    if args.agent or args.live or args.ollama or args.openai:
        with SafeClient(
            target, verified=verified, rate_per_second=rate, audit=audit,
            allowed_ports=allowed_ports,
        ) as client:
            try:
                assessments = investigate(findings, client, brain, max_cost_usd=roe.max_cost_usd)
            except (BrainError, BudgetExceeded) as exc:
                print(f"agent stopped: {exc} (spent ${brain.cost_usd:.4f})", file=sys.stderr)
                return 4
    verdicts = {a.finding: a.verdict for a in (assessments or [])}
    failed = _fails(findings, args.fail_on)
    exit_code = 1 if failed else 3 if unfinished else 0  # a scan that broke off is not a pass

    if args.db:
        with FindingStore(args.db) as store:
            scan_id = store.save_scan(target, findings, sources)
        # keep stdout pure JSON when --json; otherwise report inline
        print(f"saved as scan #{scan_id} in {args.db}", file=sys.stderr if args.json else sys.stdout)

    if args.json:
        print(_json_report(target, host, findings, sources, verdicts))
        return exit_code

    if findings or not unfinished:  # never "no issues" for a scan that broke off
        _print(findings, host)
    print("scanners: " + ", ".join(f"{k}={v}" for k, v in sources.items()))
    if assessments is not None:
        print()
        print(format_report(target, assessments))
        if args.live or args.openai:
            print(f"\nAI cost: ${brain.cost_usd:.4f}")
    if failed:
        print(f"fail-on: a finding is at or above '{args.fail_on}' severity", file=sys.stderr)
    return exit_code


def _bots(args) -> int:
    """Check the places a bot trap saw being attacked. Same gate and limits as a scan."""
    try:
        places = load_caught(args.caught)
    except (OSError, ValueError) as exc:
        print(f"cannot use {args.caught}: {exc}", file=sys.stderr)
        return 2
    authorized = _authorize(args)
    if authorized is None:
        return 2
    roe, verified = authorized
    host = ScopeGuard(roe.target).host
    print("Checking the places likely bots attacked. Being listed is not proof of a weakness.\n")
    outcomes = []
    try:
        with SafeClient(
            roe.target, verified=verified, rate_per_second=roe.rate_per_second,
            audit=AuditLog(args.audit), allowed_ports=roe.allowed_ports, avoid=roe.avoid,
        ) as client:
            for place, outcome, why in check_caught(client, roe.target, places, roe.checks):
                outcomes.append(outcome)
                print(describe(place, outcome, why) + "\n", flush=True)
    except httpx.HTTPError as exc:
        print(f"could not reach {host}: {exc}", file=sys.stderr)
        return 3
    except ScopeError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2
    counts = ", ".join(f"{outcomes.count(o)} {o.lower()}" for o in dict.fromkeys(outcomes))
    print(f"{len(outcomes)} attacked place(s) on {host}" + (f": {counts}." if counts else "."))
    if NOT_TESTED in outcomes:
        print("Not tested does not mean safe.")
    if guessed := len(places) - len(outcomes):
        print(f"{guessed} guessed address(es) in the file need no check.")
    return 0


def _diff(args) -> int:
    """Show what changed between the two most recent scans of a target, and, with
    --fail-on, exit non-zero when a new finding is at or above a severity - so a
    scheduled scan can fail CI on a regression, not on the same known issues."""
    with FindingStore(args.db) as store:
        latest = store.latest_scan()
        if latest is None:
            print(f"no scans in {args.db}; run `scan --db {args.db}` first", file=sys.stderr)
            return 2
        target = args.target or latest[0]
        scans = store.recent_scans(target, limit=2)
        if not scans:
            print(f"no scans for {target} in {args.db}", file=sys.stderr)
            return 2
        current = store.findings_for(scans[0][0])
        if len(scans) < 2:
            print(f"first scan for {target} (#{scans[0][0]}); no baseline to compare yet")
            return 0
        appeared, gone = diff_findings(store.findings_for(scans[1][0]), current)
        print(f"since scan #{scans[1][0]} ({scans[1][1][:19]}): "
              f"{len(appeared)} new, {len(gone)} fixed")
        for f in appeared:
            print(f"  + [{f.severity}] {f.title} at {f.url}")
        for f in gone:
            print(f"  - [fixed] {f.title} at {f.url}")
        if _fails(appeared, args.fail_on):
            print(f"fail-on: a new finding is at or above '{args.fail_on}' severity",
                  file=sys.stderr)
            return 1
        return 0


def _fix(args) -> int:
    """Write proposed header fixes into a repo and print the git/PR commands."""
    if not (Path(args.repo) / ".git").exists():
        print(f"{args.repo} is not a git repository", file=sys.stderr)
        return 2
    latest = None
    if Path(args.db).is_file():  # opening a missing file would create it
        with FindingStore(args.db) as store:
            latest = store.latest_scan()
    if latest is None:
        print(f"no scan in {args.db}; run scan or engage with --db first", file=sys.stderr)
        return 2
    target, findings = latest
    server = args.server or detect_stack(args.repo)
    if server is None:
        print(f"could not detect the hosting platform from {args.repo}; "
              f"pass --server ({', '.join(FILENAME)})", file=sys.stderr)
        return 2
    print(f"Fixes for {target} (newest scan in {args.db})")
    if args.server is None:
        print(f"detected platform: {server}")
    files, notes = propose_fixes(findings, server)
    for name, content in files.items():
        dest = Path(args.repo) / name
        if dest.exists():
            print(f"{name} already exists; not overwriting. Add this to it by hand:\n\n{content}",
                  file=sys.stderr)
            return 2
        dest.write_text(content + "\n", encoding="utf-8")
        print(f"wrote {name}")
    for note in notes:
        print(f"not auto-fixed - {note}")
    if files:
        name = FILENAME[server]
        print(f"\n{APPLY[server]}")
        print("Check the Content-Security-Policy against your pages: it can block inline scripts "
              "and other sites' files.")
        print("\nReview it, then:")
        print("  git switch -c webscout/security-headers")
        print(f"  git add {name}")
        print('  git commit -m "Add security headers"')
        print("  git push -u origin webscout/security-headers")
        print("  gh pr create --fill")
        print("\nAfter you merge and deploy, scan again to prove the findings are gone.")
    return 0


_SERVE_OPTIONS = (
    "--server.address=127.0.0.1",  # Streamlit's default lets the whole network in
    "--server.showEmailPrompt=false", "--browser.gatherUsageStats=false",
    "--client.toolbarMode=minimal",
    "--theme.base=dark", "--theme.primaryColor=#ee6674", "--theme.backgroundColor=#0e1c20",
    "--theme.secondaryBackgroundColor=#1c2527", "--theme.textColor=#f0f5f4",
    "--theme.borderColor=#4a5558", "--theme.baseRadius=12px",
)


def _serve_options(port: int | None) -> list[str]:
    return [*_SERVE_OPTIONS, *([f"--server.port={port}"] if port else [])]


def _serve(args) -> int:
    """Open the web app in the browser (needs the `app` extra)."""
    import importlib.util
    import subprocess
    if importlib.util.find_spec("streamlit") is None:
        print('the web app needs Streamlit: pip install "webscout-agent[app]"', file=sys.stderr)
        return 2
    app = Path(__file__).with_name("webapp.py")
    return subprocess.call([sys.executable, "-m", "streamlit", "run", str(app),
                            *_serve_options(args.port)])


def _token() -> int:
    print(make_token())
    print(
        f"Put this on its own line at {WELL_KNOWN_PATH} on the target, "
        "in a DNS TXT record for the host, or in a home-page meta tag, then pass it with --token. "
        "Confirm it is live with `webscout verify <target> --token ...` before scanning.",
        file=sys.stderr,
    )
    return 0


def _kev_update() -> int:
    from .kev import DEFAULT_KEV_URL, update_kev_catalog
    try:
        version, count = update_kev_catalog()
    except Exception as exc:  # network or feed problems
        print(f"could not refresh the KEV catalog from {DEFAULT_KEV_URL}: {exc}", file=sys.stderr)
        return 1
    print(f"KEV catalog updated to {version}: {count} products")
    return 0


def _verify(args) -> int:
    """Check a token is live for a target before a scan, with clear next steps."""
    if not args.target:
        print("give a target, e.g. webscout verify https://example.com --token ...",
              file=sys.stderr)
        return 2
    try:
        host = ScopeGuard(args.target).host
    except ValueError as exc:
        print(f"invalid target: {exc}", file=sys.stderr)
        return 2
    if is_local_target(host):
        print(f"{host} is local, so it needs no ownership check - you can scan it now.")
        return 0
    if not args.token:
        print("pass your token with --token (get one from `webscout token`)", file=sys.stderr)
        return 2
    if not is_valid_token(args.token):
        print("malformed --token: generate a fresh one with `webscout token`", file=sys.stderr)
        return 2
    if (owned := check_ownership(args.target, args.token, resolver=dns.resolver)):
        print(f"verified: you own {host}. You can scan it now.")
        return 0
    print(owned.problem, file=sys.stderr)
    print(f"not verified yet for {host}.", file=sys.stderr)
    print(_ownership_steps(args.target, args.token), file=sys.stderr)
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="webscout", description="Scan a website you own for security issues."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gate = argparse.ArgumentParser(add_help=False)  # options every target command shares
    gate.add_argument(
        "target", nargs="?", help="e.g. http://127.0.0.1:3000 (omit if --roe sets it)"
    )
    gate.add_argument("--roe", help="Rules of Engagement YAML (sets target/ports/rate/checks)")
    gate.add_argument("--token", help="ownership token (required for non-local targets)")
    gate.add_argument("--rate", type=float, default=5.0, help="max requests per second")
    gate.add_argument("--audit", default="scans/audit.jsonl", help="request audit log path")
    target = argparse.ArgumentParser(add_help=False, parents=[gate])  # and what a scan adds
    target.add_argument("--nuclei", action="store_true", help="also run Nuclei (safe templates)")
    target.add_argument("--nuclei-update", action="store_true",
                        help="refresh Nuclei templates first, to include new CVE checks")
    target.add_argument(
        "--zap", action="store_true", help="also run the ZAP baseline (passive) scan"
    )
    target.add_argument("--db", help="save findings to this SQLite file")
    brain = target.add_mutually_exclusive_group()
    brain.add_argument(
        "--ollama", metavar="MODEL",
        help="judge findings with a free local Ollama model, e.g. qwen3:8b",
    )
    brain.add_argument(
        "--live",
        action="store_true",
        help="judge findings with Claude Haiku; costs money and sends findings and "
        "fetched pages to the Claude API",
    )
    brain.add_argument(
        "--openai", nargs="?", const="gpt-4o-mini", metavar="MODEL",
        help="judge findings with an OpenAI model (default gpt-4o-mini); costs money and "
        "sends findings and fetched pages to the OpenAI API",
    )

    scan = sub.add_parser("scan", parents=[target], help="scan a target you own")
    scan.add_argument(
        "--agent",
        action="store_true",
        help="confirm findings with evidence and print a report (free stub brain, no AI)",
    )
    scan.add_argument(
        "--gentle", action="store_true",
        help="also look for exposed files, leaked keys and unsafe cookies on every page found "
        "(no attack-style tests)",
    )
    scan.add_argument(
        "--json", action="store_true",
        help="print findings as JSON (for scripts/CI) instead of text",
    )
    scan.add_argument(
        "--fail-on", choices=(*SEVERITIES, "never"), default="never",
        help="exit non-zero if any finding is at or above this severity (for CI gating)",
    )
    sub.add_parser(
        "engage", parents=[target], help="open the app: approve a plan, then watch it run"
    )
    bots = sub.add_parser(
        "bots", parents=[gate], help="check the places an AI bot trap saw being attacked"
    )
    bots.add_argument("--caught", required=True, metavar="FILE", help="the trap's caught.json")
    bots.set_defaults(nuclei=False, zap=False)

    diff_p = sub.add_parser("diff", help="show what changed since the last scan (needs --db)")
    diff_p.add_argument("target", nargs="?",
                        help="which target to compare (default: the most recent scan's)")
    diff_p.add_argument("--db", required=True, help="the SQLite file scan --db wrote")
    diff_p.add_argument(
        "--fail-on", choices=(*SEVERITIES, "never"), default="never",
        help="exit non-zero if any NEW finding is at or above this severity (CI gate)",
    )

    fix = sub.add_parser("fix", help="write proposed header fixes into a repo you review")
    fix.add_argument("--db", required=True, help="results saved with --db by scan or engage")
    fix.add_argument("--repo", required=True, help="path to the site's git repository")
    fix.add_argument("--server", choices=list(FILENAME),
                     help="how the site is served (apache, nginx, static, netlify, "
                     "cloudflare, vercel); auto-detected from the repo if omitted")
    serve_p = sub.add_parser("serve", help="open the web app in your browser")
    serve_p.add_argument("--port", type=int, help="port for the web app")
    sub.add_parser("token", help="print a fresh ownership token")
    sub.add_parser("kev-update", help="refresh the bundled CISA known-exploited-vulns catalog")
    verify_p = sub.add_parser("verify", help="check an ownership token is live before scanning")
    verify_p.add_argument("target", nargs="?", help="e.g. https://example.com")
    verify_p.add_argument("--token", help="ownership token from `webscout token`")

    args = parser.parse_args(argv)
    if args.command == "serve":
        return _serve(args)
    if args.command == "token":
        return _token()
    if args.command == "kev-update":
        return _kev_update()
    if args.command == "verify":
        return _verify(args)
    if args.command == "bots":
        return _bots(args)
    if args.command == "engage":
        return _engage(args)
    if args.command == "fix":
        return _fix(args)
    if args.command == "diff":
        return _diff(args)
    return _scan(args)
