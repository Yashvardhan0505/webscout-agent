"""WebScout's local web app (Streamlit). Launch it with `webscout serve`.

Scan a site you own from the browser: prove ownership, pick checks, watch the
plan run, see each finding with its fix, and download the report. It is a thin UI
over the same pipeline the CLI uses, and it never scans a remote site until
ownership is proven - the Scan button stays locked until the check passes.
"""
from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path
from textwrap import shorten

import dns.resolver
import streamlit as st

# absolute imports: Streamlit execs this file as a loose script, with no package
from webscout import aikey
from webscout.cli import _json_report, _load_env, _ownership_steps
from webscout.fixes import fix_config, fix_hint
from webscout.login import Login
from webscout.report import checklist_html, html_report
from webscout.scope import ScopeGuard, is_local_target
from webscout.shopcheck import CHECKLIST_TITLE, fixes_heading, top_fixes, verdict
from webscout.verify import check_ownership, saved_token
from webscout.webrun import (
    CHECKS,
    GENTLE,
    GLYPH,
    SEVERITIES,
    ai_providers,
    build_brain,
    incomplete_note,
    scan_site,
    step_statuses,
)

_load_env()  # pick up ANTHROPIC_API_KEY from a .env, as the CLI does
aikey.load_saved()


def _label(text: str, right="") -> str:
    return f'<div class="ws-label"><span>{escape(text)}</span><span>{escape(str(right))}</span></div>'


def _rail_html(engagement) -> str:
    """Activity, plan and finding counts. Titles and results can quote the scanned
    site, so everything is escaped."""
    steps = engagement.objectives if engagement else []
    lines = [f"{GLYPH[o.status]} {o.result or o.title}" for o in steps if o.status != "pending"]
    log = "<br>".join(escape(shorten(line, 80, placeholder="...")) for line in lines[-7:]) or "Waiting for a target."
    done = sum(o.status == "done" for o in steps)
    out = [_label("Activity"), f'<div class="ws-term">{log}</div><br>',
           _label("Plan", f"{done}/{len(steps)}" if steps else "")]
    out += [f'<div class="ws-row ws-{o.status}">{GLYPH[o.status]} {escape(o.title)}'
            f"<small>{escape(o.status)}</small></div>" for o in steps]
    if not steps:
        out.append('<div class="ws-row ws-pending">The steps appear here when a scan starts.</div>')
    return "".join(out)


def _show_results(engagement, host: str) -> None:
    assessments = engagement.assessments
    headline, meaning = verdict(engagement)
    st.subheader(headline)
    st.html(f"<p>{escape(meaning)}</p>")
    if fixes := top_fixes(engagement):
        st.html(f"<b>{fixes_heading(headline)}</b><ol>" + "".join(
            f"<li>{escape(harm)} {escape(todo)} Send this to {escape(who)}.</li>"
            for harm, todo, who in fixes) + "</ol>")
    counts = Counter(a.finding.severity for a in assessments)
    summary = " · ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
    st.html(_label("Findings", len(assessments)) + f'<div class="ws-sub">{escape(summary)}</div>')
    if (note := incomplete_note(engagement)):
        st.warning(note)
    elif not assessments:
        st.success("No issues were found by these checks.")
    for a in assessments:
        f = a.finding
        with st.expander(f"{f.severity.upper()} · {f.title}"):
            st.html(f"<p>{escape(a.verdict)}</p>")
            if f.detail and f.detail not in a.verdict:
                st.html(f"<p>{escape(f.detail)}</p>")
            if f.evidence:
                st.code(f.evidence, language=None)
            st.markdown(f"**Fix:** {fix_hint(f.title)}")
            if (cfg := fix_config(f.title)):
                st.code(cfg, language=None)
            st.html(f'<div class="ws-sub">Checked at {escape(f.url)}</div>')
            if (others := engagement.also_reported(f)):
                st.html('<div class="ws-sub">Also reported, not checked one by one:<br>'
                        + "<br>".join(map(escape, others)) + "</div>")
    with st.expander(CHECKLIST_TITLE):
        st.html(checklist_html())
    verdicts = {a.finding: a.verdict for a in assessments}
    prepared_by = st.text_input("Prepared by (optional, shown on the report)").strip()
    col1, col2 = st.columns(2)
    col1.download_button("Download HTML report",
                         html_report(engagement, prepared_by=prepared_by, ai_summary=True),
                         file_name="webscout-report.html", mime="text/html")
    col2.download_button(
        "Download JSON",
        _json_report(engagement.target, host, engagement.findings,
                     step_statuses(engagement), verdicts),
        file_name="webscout-findings.json", mime="application/json")


def _owned(target: str, host: str) -> bool:
    """The ownership gate: local targets pass, remote ones must show the token."""
    if is_local_target(host):
        st.html(f'<div class="ws-sub">● {escape(host)} is local, so no ownership check is needed.</div>')
        return True
    token = st.session_state.setdefault(f"token {host}", saved_token(host))
    first_look = st.session_state.get("looked_at") != host  # the proof may be in place already
    if first_look:
        st.session_state["looked_at"] = host
        with st.spinner("Checking whether you already proved this site..."):
            if check_ownership(target, token, resolver=dns.resolver):
                st.session_state["verified_host"] = host
    if st.session_state.get("verified_host") != host:
        st.html(_label("Prove you own this site"))
        st.code(_ownership_steps(target, token), language=None, wrap_lines=True)
        if st.button("Verify ownership"):
            if (owned := check_ownership(target, token, resolver=dns.resolver)):
                st.session_state["verified_host"] = host
                st.rerun()
            st.error(owned.problem.replace("<", "&lt;"))
        st.html('<div class="ws-sub">The scan unlocks once the token is found.</div>')
        return False
    st.html(f'<div class="ws-sub">✓ Verified: you own {escape(host)}.</div>')
    return True


def _ai_key_input() -> None:
    """Paste a key once, instead of editing a file. It is never shown again."""
    with st.expander("Add an AI key (optional) — writes the report summary"):
        kept = ("Windows encrypts it for your account on this PC." if aikey.CAN_SAVE
                else "It is kept only until you close the app.")
        st.markdown(f"Paste a key from [Claude](https://platform.claude.com/settings/keys) or "
                    f"[OpenAI](https://platform.openai.com/api-keys). {kept} It is sent only to "
                    "that provider, which charges you for AI scans.")
        with st.form("ai key", clear_on_submit=True, border=False):
            key = st.text_input("AI key", type="password", placeholder="sk-...").strip()
            if not st.form_submit_button("Save key"):
                return
        name = aikey.env_name(key)
        if name is None:
            st.error("That does not look like a Claude or OpenAI key. They start with sk-.")
            return
        with st.spinner("Checking the key..."):
            problem = aikey.problem_with(name, key)
        if problem:
            st.error(problem)
            return
        try:
            aikey.remember(name, key)
        except OSError:
            st.error("Windows could not save the key.")
            return
    st.rerun()


def _login_inputs(target: str) -> tuple[Login | None, str]:
    """Optional login, so the scan runs as a signed-in user and can check broken
    access control. All four fields are needed; the password stays in this session
    only and is sent only to the target's own login form."""
    with st.expander("Log in first (optional) — enables the access-control check"):
        url = st.text_input("Login page URL", placeholder=f"{target.rstrip('/')}/login").strip()
        username = st.text_input("Username").strip()
        password = st.text_input("Password", type="password")
        marker = st.text_input("Text shown only once logged in", placeholder="Logout").strip()
    if url and username and password and marker:
        return Login(url, username, marker), password
    return None, ""


def _workspace(rail) -> None:
    with st.container(key="composer"):
        target = st.text_input("Target URL",
                               placeholder="https://example.com or http://127.0.0.1:3000").strip()
        if not target:
            return
        try:
            host = ScopeGuard(target).host
        except ValueError as exc:
            st.error(f"Invalid target: {exc}")
            return
        if not _owned(target, host):
            return
        chosen = st.pills("Checks", list(CHECKS), default=list(CHECKS),
                          selection_mode="multi", format_func=CHECKS.get)
        st.html('<div class="ws-sub">Security headers are always checked. The checks above send '
                "harmless test requests to your site.</div>")
        providers = ai_providers()
        use_ai, brain_kind = False, None
        if providers:
            use_ai = st.checkbox("Use AI (writes the report summary and prioritises pages) — "
                                 "uses your API key", value=False)
            if use_ai and len(providers) > 1:
                brain_kind = providers[st.selectbox("AI provider", list(providers))]
            elif use_ai:
                brain_kind = next(iter(providers.values()))
        else:
            _ai_key_input()
        if aikey.has_saved() and st.button("Remove saved AI key"):
            aikey.forget()
            st.rerun()
        login, password = _login_inputs(target)
        scan = st.button("Scan", type="primary", key="scan")
        shop_check = st.button("Shop check", key="shop",
                               help="Runs only the gentle checks, whatever is ticked above. Use it on a busy site.")

    if scan or shop_check:
        if shop_check:
            chosen = GENTLE
        st.session_state.pop("engagement", None)
        brain = None
        if use_ai and brain_kind:
            try:
                brain = build_brain(brain_kind)
            except Exception as exc:  # SDK missing / bad setup: scan without AI
                st.warning(f"AI unavailable ({exc}); scanning without it.")
        with st.spinner("Scanning..."):
            st.session_state["engagement"] = scan_site(
                target, verified=True, checks=chosen, login=login, password=password,
                brain=brain, timeout=10.0 if is_local_target(host) else 20.0,
                on_update=lambda e: rail.html(_rail_html(e)))
    engagement = st.session_state.get("engagement")
    if engagement is not None and engagement.target == target:  # never show another site's results
        rail.html(_rail_html(engagement))
        _show_results(engagement, host)


st.set_page_config(page_title="WebScout", layout="wide",
                   page_icon=str(Path(__file__).with_name("icon.png")))
st.html(f"<style>{Path(__file__).with_name('webapp.css').read_text(encoding='utf-8')}</style>")
with st.container(key="panel"):
    main, side = st.columns([2, 1], gap="medium")
    with side, st.container(key="rail"):
        rail_slot = st.empty()
        rail_slot.html(_rail_html(None))
    with main:
        st.title("WebScout")
        st.html('<div class="ws-sub">Scan a website you own for security issues. '
                "It never scans a site until you prove you own it.</div>")
        _workspace(rail_slot)
