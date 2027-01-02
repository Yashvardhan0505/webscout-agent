"""A scan must cover the inputs it finds, and say so when it could not."""
import json

import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.redirectcheck import open_redirect_check
from webscout.report import html_report
from webscout.sqli import sqli_check
from webscout.ssti import ssti_check
from webscout.traversal import path_traversal_check
from webscout.webrun import CHECKS, incomplete_note, scan_site, step_statuses
from webscout.xss import reflected_xss_check

URL = "http://127.0.0.1:3000/"


@pytest.fixture(autouse=True)
def _in_a_temporary_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def client_for(handler):
    return SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))


def pages(addresses):
    return [(URL + a, httpx.Response(200, html="<p>page</p>")) for a in addresses]


def scan(handler, checks=CHECKS):
    return scan_site(URL, verified=True, checks=list(checks), rate_per_second=1e6,
                     brain=StubBrain(), transport=httpx.MockTransport(handler), audit_path="audit.jsonl")


@pytest.mark.parametrize("check", [reflected_xss_check, sqli_check, ssti_check,
                                   path_traversal_check, open_redirect_check])
def test_every_input_is_either_tested_or_counted(check):
    tested = set()

    def handler(request):
        if request.url.params["next"] != "x":
            tested.add(request.url.path)
        return httpx.Response(200, html="<p>page</p>")
    client = client_for(handler)
    check(client, pages(f"p{i}?next=x" for i in range(300)))
    assert len(tested) >= 30
    assert len(tested) + client.untested == 300


def test_one_input_with_many_values_is_tested_once():
    def handler(request):
        return httpx.Response(200, html=f"<p>{request.url.params['id']}</p>")
    client = client_for(handler)
    found = reflected_xss_check(client, pages(f"item?id={i}" for i in range(30)))
    assert len(found) == 1 and client.untested == 0
    # another page chosen by a second parameter is a different input
    assert len(reflected_xss_check(client, pages(["i?page=a&id=1", "i?page=b&id=1"]))) >= 2


def test_an_input_that_gets_no_answer_is_counted():
    def handler(request):
        if request.url.params["q"] != "x":
            raise httpx.ReadTimeout("slow")
        return httpx.Response(200, html="<p>page</p>")
    for check in (reflected_xss_check, sqli_check, ssti_check, path_traversal_check):
        client = client_for(handler)
        assert check(client, pages(["p?q=x"])) == [] and client.untested == 1


SAFE = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}


def big_site(links):
    def handler(request):
        body = "".join(f'<a href="/p{i}">p</a>' for i in range(links)) if request.url.path == "/" else "x"
        known = request.url.path == "/" or request.url.path.startswith("/p")
        return httpx.Response(200 if known else 404, html=body, headers=SAFE)
    return handler


def test_a_clean_result_with_skipped_pages_never_looks_complete():
    e = scan(big_site(120))
    assert e.assessments == []
    assert "had to skip" in incomplete_note(e)
    assert step_statuses(e)["Map the site"] == "partial: 21 not tested"
    report = html_report(e)
    assert "Not everything was tested" in report and '">?</div>' in report


def test_a_full_clean_scan_still_gets_the_top_grade():
    e = scan(big_site(5))
    assert incomplete_note(e) == "" and set(step_statuses(e).values()) == {"ok"}
    assert '">A</div>' in html_report(e)


def test_real_findings_are_confirmed_without_an_ai_model():
    import re

    def handler(request):
        q = request.url.params
        headers = {"set-cookie": "sessionid=abc; Path=/"}
        if origin := request.headers.get("origin"):
            headers["access-control-allow-origin"] = origin
        if request.url.path == "/":
            return httpx.Response(200, headers=headers, html='<a href="/t?name=a">t</a><a href="/i?id=1">i</a>')
        if request.url.path == "/t":
            return httpx.Response(200, html=re.sub(
                r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), q["name"].replace("<", "")))
        if request.url.path == "/i":
            return httpx.Response(200, html="Red lamp" if q["id"] in ("1", "1' AND '1'='1") else "None")
        return httpx.Response(404)
    verdicts = {a.finding.title: a.verdict for a in scan(handler).assessments}
    for title in ("Server-side template injection", "SQL injection (boolean-based)",
                  "Permissive CORS policy (any origin reflected)", "Session cookie readable by scripts"):
        assert verdicts[title].startswith("CONFIRMED"), (title, json.dumps(verdicts, indent=1))
