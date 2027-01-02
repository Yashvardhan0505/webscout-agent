"""The plain-words verdict must match what the scan really did and found."""
from html import unescape

import httpx
import pytest

from webscout import SafeClient, fixes
from webscout.app import _report
from webscout.engagement import Engagement
from webscout.report import html_report
from webscout.shopcheck import (
    _PLAIN,
    CHECKLIST,
    FIX_FIRST,
    NOT_ALL_CHECKED,
    NOTHING_SERIOUS,
    PREVENT,
    plain,
    top_fixes,
    verdict,
)
from webscout.traversal import path_traversal_check
from webscout.webrun import CHECKS, GENTLE, scan_site
from webscout.xss import reflected_xss_check

URL = "http://127.0.0.1:3000/"
SAFE = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}
HOME = '<a href="/search?q=lamp">search</a>'


@pytest.fixture(autouse=True)
def _in_a_temporary_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def scan(answer, checks=CHECKS, sent=None):
    def handler(request):
        if sent is not None:
            sent.append(str(request.url))
        reply = answer(request)
        return reply or httpx.Response(200 if request.url.path in ("/", "/search") else 404,
                                       html=HOME, headers=SAFE)
    return scan_site(URL, verified=True, checks=list(checks), rate_per_second=1e6,
                     transport=httpx.MockTransport(handler), audit_path="audit.jsonl")


def echo(request):
    if request.url.path == "/search":
        return httpx.Response(200, html=f"<p>{request.url.params['q']}</p>", headers=SAFE)


def test_every_problem_we_can_report_has_plain_words():
    ours = set(fixes.GUIDANCE) | set(fixes._HEADERS)
    missing = [t for t in ours if t not in _PLAIN and not t.startswith("Framework that")]
    assert missing == []
    assert set(_PLAIN) <= ours  # and no wording is left behind for a title that changed
    assert "WordPress" in plain("Framework that attackers target: WordPress")[1]


def test_a_serious_problem_says_fix_first_and_leads_the_list():
    e = scan(echo)
    assert verdict(e)[0] == FIX_FIRST
    assert "steal a login" in top_fixes(e)[0][0]
    report = html_report(e)
    assert FIX_FIRST in report and "steal a login" in report and "Send this to" in report


def test_a_clean_full_scan_never_claims_the_site_is_safe():
    e = scan(lambda r: None)
    headline, meaning = verdict(e)
    assert headline == NOTHING_SERIOUS and "does not prove" in meaning and top_fixes(e) == []
    assert "attack-style" not in meaning


def test_every_report_ends_with_the_owner_checklist():
    e = scan(lambda r: None)  # also when the scan finds nothing
    html, text = unescape(html_report(e)), _report(e)
    for question, todo in CHECKLIST:
        assert question in html and todo in html
        assert f"- [ ] {question} If not: {todo}" in text
    for attack, todo in PREVENT:
        assert attack in html and todo in html and f"- {attack}: {todo}" in text


@pytest.mark.parametrize("status", [429, 503, 403])
def test_a_site_that_blocks_the_scan_never_looks_clean(status):
    def blocks(request):
        if request.url.path == "/search" and request.url.params["q"] != "lamp":
            return httpx.Response(status, html="Slow down", headers=SAFE)
    e = scan(blocks)
    assert e.assessments == [] and verdict(e)[0] == NOT_ALL_CHECKED
    assert '">?</div>' in html_report(e)


def test_a_protected_page_is_not_mistaken_for_a_blocked_scan():
    e = scan(lambda r: httpx.Response(403) if r.url.path == "/.env" else None)
    assert verdict(e)[0] == NOTHING_SERIOUS


def test_one_refused_test_still_lets_the_others_run():
    def handler(request):
        value = request.url.params["q"]
        if value.startswith("data:"):
            return httpx.Response(403)
        return httpx.Response(200, html="Linux version 6.1" if "proc/version" in value else "page")
    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))
    page = [(URL + "f?q=a", httpx.Response(200, html="page"))]
    assert len(path_traversal_check(client, page)) == 1 and client.untested == 0
    assert reflected_xss_check(client, page) == []


def test_the_gentle_check_sends_no_attacks_and_says_so():
    sent = []
    e = scan(echo, checks=GENTLE, sent=sent)
    assert {u for u in sent if "search?" in u} == {URL + "search?q=lamp"}
    headline, meaning = verdict(e)
    assert headline == NOTHING_SERIOUS and "SQL injection could be missed" in meaning


def test_an_unfinished_scan_is_not_a_verdict_on_the_site():
    e = Engagement(URL, SafeClient(URL), None)  # nothing has run yet
    assert verdict(e)[0] == NOT_ALL_CHECKED
