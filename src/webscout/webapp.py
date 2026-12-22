"""WebScout's local web app (Streamlit). Launch it with `webscout serve`.

Scan a site you own from the browser: prove ownership, pick checks, see each
finding with its fix, and download the report. It is a thin UI over the same
pipeline the CLI uses, and it never scans a remote site until ownership is proven
- the Scan button stays locked until the check passes.
"""
from __future__ import annotations

import dns.resolver
import streamlit as st

# absolute imports: Streamlit execs this file as a loose script, with no package
from webscout.cli import _json_report, _ownership_steps
from webscout.fixes import fix_config, fix_hint
from webscout.report import html_report
from webscout.scope import ScopeGuard, is_local_target
from webscout.verify import make_token, verify_ownership
from webscout.webrun import scan_site

_CHECKS = {
    "xss": "Reflected XSS", "sqli": "SQL injection", "exposure": "Exposed files",
    "redirect": "Open redirects", "cookies": "Cookie flags",
}


def _show_results(engagement, host: str) -> None:
    assessments = engagement.assessments
    st.subheader(f"{len(assessments)} finding(s)")
    if not assessments:
        st.success("No issues were confirmed.")
    for a in assessments:
        f = a.finding
        with st.container(border=True):
            st.markdown(f"**[{f.severity.upper()}] {f.title}**")
            st.write(a.verdict)
            if f.detail:
                st.write(f.detail)
            if f.evidence:
                st.code(f.evidence)
            st.markdown(f"**Fix:** {fix_hint(f.title)}")
            if (cfg := fix_config(f.title)):
                st.code(cfg)
            st.caption(f"Checked at {f.url}")
    verdicts = {(a.finding.title, a.finding.url): a.verdict for a in assessments}
    sources = {"security-headers": "ok"}
    col1, col2 = st.columns(2)
    col1.download_button("Download HTML report", html_report(engagement),
                         file_name="webscout-report.html", mime="text/html")
    col2.download_button(
        "Download JSON",
        _json_report(engagement.target, host, engagement.findings, sources, verdicts),
        file_name="webscout-findings.json", mime="application/json")


st.set_page_config(page_title="WebScout", page_icon="🛡️")
st.title("🛡️ WebScout")
st.caption("Scan a website **you own** for security issues. It never scans a site "
           "until you prove you own it.")

target = st.text_input("Target URL", placeholder="https://example.com or http://127.0.0.1:3000")
if not target:
    st.stop()

try:
    host = ScopeGuard(target).host
except ValueError as exc:
    st.error(f"Invalid target: {exc}")
    st.stop()

if is_local_target(host):
    st.success(f"{host} is local - no ownership check needed.")
    verified = True
else:
    st.subheader("Prove you own this site")
    token = st.session_state.setdefault("token", make_token())
    st.code(_ownership_steps(target, token), language="text")
    if st.button("Verify ownership"):
        owned = verify_ownership(target, token, resolver=dns.resolver)
        st.session_state["verified_host"] = host if owned else None
    verified = st.session_state.get("verified_host") == host
    if verified:
        st.success(f"Verified - you own {host}.")
    else:
        st.info("Add the token above to your site, then click Verify. "
                "The scan unlocks once it checks out.")

if not verified:
    st.stop()

st.subheader("Checks")
chosen = [key for key, label in _CHECKS.items() if st.checkbox(label, value=True)]
st.caption("Security headers are always checked. The active checks above send "
           "harmless test requests to your own site.")

if st.button("Scan", type="primary"):
    with st.spinner("Scanning..."):
        st.session_state["engagement"] = scan_site(target, verified=verified, checks=chosen)

if st.session_state.get("engagement") is not None:
    _show_results(st.session_state["engagement"], host)
