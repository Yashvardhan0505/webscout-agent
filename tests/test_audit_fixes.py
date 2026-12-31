"""One test per bug found in the December 2026 audit."""
import gzip
import json

import httpx
import pytest

from webscout import client as client_module
from webscout.agentloop import Done, MockLLM
from webscout.cli import _json_report, main
from webscout.client import SafeClient
from webscout.cookies import cookies_check
from webscout.engagement import Engagement, map_site
from webscout.errors import ScopeError
from webscout.findings import Finding
from webscout.nuclei import run_nuclei
from webscout.report import html_report
from webscout.roe import load_roe
from webscout.runner import run_scan
from webscout.webrun import scan_site, step_statuses

URL = "http://127.0.0.1:3000/"
SAFE_HEADERS = {
    "content-type": "text/html", "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
}


def _client(handler, url=URL):
    return SafeClient(url, verified=True, rate_per_second=1000,
                      transport=httpx.MockTransport(handler))


def _https_only(request):
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": "https://example.com/"})
    return httpx.Response(200, headers=SAFE_HEADERS, text="hi")


def test_scan_judges_the_https_page_not_the_redirect():
    found = run_scan("example.com", verified=True, transport=httpx.MockTransport(_https_only))
    assert [(f.title, f.url) for f in found] == [
        ("Missing Strict-Transport-Security (HSTS)", "https://example.com/")]


def test_engage_keeps_the_target_path_when_the_scheme_changes():
    e = Engagement("http://example.com/app", _client(_https_only, "http://example.com"), None)
    assert e._start() == "https://example.com/app"


def test_a_redirect_to_another_host_names_the_address_to_scan(tmp_path):
    def handler(request):
        return httpx.Response(301, headers={"location": "https://www.example.com/"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(ScopeError, match=r"https://www\.example\.com/.*make it the target"):
        run_scan("https://example.com", verified=True, transport=transport)
    e = scan_site("https://example.com", verified=True, checks=[], transport=transport,
                  audit_path=str(tmp_path / "a.jsonl"))
    assert not e.findings and {o.status for o in e.objectives} == {"failed"}


def test_a_redirect_loop_is_an_error():
    with pytest.raises(ScopeError, match="too many times"):
        _client(lambda r: httpx.Response(302, headers={"location": "/"})).settle(URL)


def test_a_redirect_without_an_address_is_judged_as_the_page():
    with _client(lambda r: httpx.Response(302)) as client:
        assert client.settle(URL).status_code == 302


def test_scan_prints_a_scope_refusal_instead_of_crashing(tmp_path, capsys):
    assert main(["scan", URL + "account/delete", "--audit", str(tmp_path / "a.jsonl")]) == 2
    assert "refusing" in capsys.readouterr().err


def test_a_logged_out_scan_never_opens_a_delete_link():
    sent = []

    def handler(request):
        sent.append(request.url.path)
        return httpx.Response(200, html='<a href="/users/delete?id=7">x</a>')

    client = _client(handler)
    map_site(client, URL)
    with pytest.raises(ScopeError):
        client.get(URL + "users/delete?id=7")
    assert sent == ["/", "/sitemap.xml"]


@pytest.mark.parametrize("line", [
    'allow_state_changing: "false"', "avoids: [/admin]", "checks: [xxs]", "checks: xss"])
def test_roe_rejects_settings_it_would_misread(tmp_path, line):
    path = tmp_path / "roe.yaml"
    path.write_text(f"target: {URL}\n{line}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_roe(str(path))


def test_roe_accepts_the_opt_in_checks(tmp_path):
    path = tmp_path / "roe.yaml"
    path.write_text(f"target: {URL}\nchecks: [auth-post, post-write]\n"
                    "allow_state_changing: true\n", encoding="utf-8")
    assert load_roe(str(path)).allow_state_changing is True


def test_a_site_that_is_down_is_not_ok_in_the_json_statuses(tmp_path):
    def handler(request):
        raise httpx.ConnectError("down")

    e = scan_site(URL, verified=True, checks=[], transport=httpx.MockTransport(handler),
                  audit_path=str(tmp_path / "a.jsonl"))
    assert set(step_statuses(e).values()) == {"error: down"}


def test_a_failed_nuclei_run_is_an_error(monkeypatch):
    class Failed:
        returncode, stdout, stderr = 1, "", "no templates"

    monkeypatch.setattr("webscout.nuclei.shutil.which", lambda b: b)
    monkeypatch.setattr("webscout.nuclei.subprocess.run", lambda *a, **k: Failed)
    with pytest.raises(RuntimeError, match="no templates"):
        run_nuclei(URL)


def test_a_large_body_is_cut_and_a_compressed_one_still_reads(monkeypatch):
    monkeypatch.setattr(client_module, "MAX_BODY", 10)
    client = _client(lambda r: httpx.Response(
        200, content=gzip.compress(b"a" * 1000), headers={"content-encoding": "gzip"}))
    assert client.get(URL).text == "a" * 10 and client.cut_short == 1


def test_csrf_cookies_are_not_session_cookies_and_names_are_not_flags():
    lines = ["csrftoken=a; SameSite=Lax; Secure", "XSRF-TOKEN=a; SameSite=Lax; Secure",
             "secure_session=a; SameSite=Lax; HttpOnly"]
    url = "https://example.test/"
    client = _client(lambda r: httpx.Response(200, headers=[("set-cookie", x) for x in lines]), url)
    assert [(f.title, f.evidence) for f in cookies_check(client, url)] == [
        ("Session cookie allowed over plain HTTP", "Set-Cookie: secure_session=…")]


def test_a_body_of_exactly_the_limit_is_not_called_cut_short(monkeypatch):
    monkeypatch.setattr(client_module, "MAX_BODY", 10)
    client = _client(lambda r: httpx.Response(200, content=b"a" * 10))
    assert client.get(URL).text == "a" * 10 and client.cut_short == 0


def test_two_bad_cookies_on_one_page_are_two_issues(tmp_path):
    headers = [("set-cookie", "authtoken=1; SameSite=Lax"), ("set-cookie", "sid=1; SameSite=Lax")]
    e = scan_site(URL, verified=True, checks=["cookies"], audit_path=str(tmp_path / "a.jsonl"),
                  transport=httpx.MockTransport(lambda r: httpx.Response(200, headers=headers)))
    assert len([a for a in e.assessments if a.finding.severity == "high"]) == 2


def test_an_empty_checks_list_does_not_turn_every_check_on(tmp_path):
    path = tmp_path / "roe.yaml"
    path.write_text(f"target: {URL}\nchecks: []\n", encoding="utf-8")
    assert load_roe(str(path)).checks == ()


@pytest.mark.parametrize("rate", ["0", "-1", "nan"])
def test_a_useless_rate_is_refused_without_a_crash(rate, capsys):
    assert main(["scan", URL, "--rate", rate]) == 2
    assert "more than 0" in capsys.readouterr().err


def test_one_verdict_never_settles_another_serious_bug():
    e = Engagement(URL, _client(lambda r: httpx.Response(200, text="x")),
                   MockLLM([Done("FALSE ALARM: fine"), Done("CONFIRMED: real")]))
    e.objectives = []
    e.findings = [Finding("zap", "high", "SQL Injection", URL + p) for p in "ab"]
    while (objective := e.next_objective()) is not None:
        e.run(objective)
    assert [f.detail.startswith("[Judged") for f in e.reviewed_findings()] == [True, False]
    assert "Also reported" not in html_report(e)  # each has a verdict of its own


def test_json_keeps_the_verdicts_of_two_serious_bugs_on_one_page_apart():
    bugs = [Finding("cookies", "high", "Bad cookie", URL, evidence=name) for name in "ab"]
    report = json.loads(_json_report(URL, "h", bugs, {}, {bugs[0]: "CONFIRMED", bugs[1]: "FALSE ALARM"}))
    assert [(f["evidence"], f["verdict"]) for f in report["findings"]] == [
        ("a", "CONFIRMED"), ("b", "FALSE ALARM")]
