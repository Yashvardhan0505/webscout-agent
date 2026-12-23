import json
from urllib.parse import parse_qs

import httpx
import pytest

from webscout import SafeClient, ScopeError
from webscout.agentloop import Done, StubBrain, ToolCall, fetch_tool
from webscout.app import run_app
from webscout.audit import AuditLog
from webscout.cli import main
from webscout.engagement import Engagement
from webscout.findings import Finding
from webscout.login import Login, LoginError, log_in
from webscout.roe import RoE, load_roe

URL = "http://127.0.0.1:3000/"
LOGIN = Login(URL + "login", "tester", "Logout")
FORM = """<form method="get"><input name="q"></form>
<form method="POST" action="login"><input name="user"><input type="password" name="pass">
<input type="hidden" name="token" value="t1"><input type="submit" name="go" value="Login"></form>"""
INNER = '<a href="/logout">Logout</a><a href="/setup.php">s</a><a href="/item?do=Delete">d</a>'


class Site:
    """A small site with a login form, a session cookie and some risky links."""

    def __init__(self, form=FORM):
        self.form, self.sent, self.valid, self.logins = form, [], True, 0

    def __call__(self, request):
        path = request.url.path
        self.sent.append((request.method, path))
        if path == "/login" and request.method == "POST":
            fields = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if fields != {"user": "tester", "pass": "pw-1", "token": "t1", "go": "Login"}:
                return httpx.Response(200, html=self.form)
            self.logins, self.valid = self.logins + 1, True
            return httpx.Response(
                302, headers={"location": "/", "set-cookie": "sid=s3cret; Path=/; HttpOnly"}
            )
        if path == "/login":
            return httpx.Response(200, html=self.form)
        if not (self.valid and "sid=s3cret" in request.headers.get("cookie", "")):
            return httpx.Response(302, headers={"location": "/login"})
        return httpx.Response(200, html=INNER + '<a href="/inner">i</a>')

    def client(self, **kwargs):
        return SafeClient(URL, rate_per_second=1000,
                          transport=httpx.MockTransport(self), **kwargs)


def _run(engagement):
    out, commands = [], iter(["/run", "/report"])

    def read(_prompt):
        try:
            return next(commands)
        except StopIteration:
            raise EOFError from None

    run_app(engagement, RoE(target=URL, login=LOGIN), read=read, write=out.append)
    return "\n".join(out)


def _engagement(site, brain=None, password="pw-1", **kwargs):
    return Engagement(
        URL, site.client(**kwargs), brain or StubBrain(), login=LOGIN, password=password
    )


def test_logged_in_run_reaches_inner_pages_and_opens_nothing_risky(tmp_path):
    site, log = Site(), tmp_path / "audit.jsonl"
    out = _run(_engagement(site, audit=AuditLog(str(log))))
    paths = {path for _, path in site.sent}
    assert "/inner" in paths
    assert not paths & {"/logout", "/setup.php", "/item"}
    report = out[out.index("# WebScout report"):]
    assert "3 risky link(s) skipped" in report and "Login: tester" in report
    assert "Incomplete" not in out
    assert "pw-1" not in out + log.read_text(encoding="utf-8")


def test_wrong_password_never_looks_like_a_clean_scan():
    site = Site()
    out = _run(_engagement(site, password="nope"))
    assert "login failed" in out and "not a clean result" in out
    assert "not logged in" in out and "outside the allowed scope" not in out
    assert "/inner" not in {path for _, path in site.sent}


def test_session_that_ends_while_mapping_fails_the_map():
    site = Site()
    engagement = _engagement(site)
    engagement.run(engagement.next_objective())
    site.valid = False
    objective = engagement.next_objective()
    engagement.run(objective)
    assert objective.status == "failed"


def test_session_that_ends_before_a_verdict_is_renewed():
    site = Site()
    engagement = _engagement(site)
    for _ in range(4):  # log in, map, check headers, check CORS
        engagement.run(engagement.next_objective())
    site.valid = False
    engagement.run(engagement.next_objective())
    assert site.logins == 2 and len(engagement.assessments) == 1


@pytest.mark.parametrize(("form", "message"), [
    (FORM.replace("POST", "get"), "in the URL"),
    (FORM.replace('"login"', '"http://127.0.0.1:9999/steal"'), "different site"),
    ("<p>loading</p>", "no login form"),
])
def test_unsafe_or_missing_login_form_is_refused(form, message):
    site = Site(form)
    with pytest.raises(LoginError, match=message):
        log_in(site.client(), LOGIN, "pw-1")
    assert site.sent == [("GET", "/login")]


def test_password_is_not_sent_over_plain_http_to_a_remote_site():
    site = Site()
    client = SafeClient("http://example.com", verified=True, transport=httpx.MockTransport(site))
    with pytest.raises(LoginError, match="plain http"):
        log_in(client, Login("http://example.com/login", "tester", "Logout"), "pw-1")
    assert site.sent == []


@pytest.mark.parametrize("path", ["logout", "Log%6Fut", "a?action=delete", "sign-out", "keep/out"])
def test_client_itself_refuses_risky_urls(path):
    site = Site()
    with pytest.raises(ScopeError):
        site.client(avoid=["/keep"]).get(URL + path)
    assert site.sent == []


def test_tricked_brain_cannot_act_on_the_site_or_see_the_session():
    seen = []

    class Tricked:
        cost_usd = 0.0

        def decide(self, goal, transcript):
            seen.append(json.dumps(transcript))
            if transcript:
                return Done("CONFIRMED")
            return ToolCall("fetch", {"url": URL + "transfer?to=mallory"})

    site = Site()
    engagement = Engagement(  # header findings never reach the brain, so give it another
        URL, site.client(), Tricked(), login=LOGIN, password="pw-1",
        scanners={"ZAP": lambda: [Finding("zap", "high", "XSS", URL)]},
    )
    _run(engagement)
    assert "/transfer" not in {path for _, path in site.sent}
    assert "already found" in "".join(seen)


def test_cookie_values_are_hidden_from_the_brain_but_flags_are_not():
    client = SafeClient(URL, transport=httpx.MockTransport(lambda r: httpx.Response(
        200, headers=[("set-cookie", "sid=s3cret; HttpOnly"), ("set-cookie", "b=x2y")])))
    text = fetch_tool(client)(URL)
    assert "sid=(hidden); HttpOnly" in text and "b=(hidden)" in text
    assert "s3cret" not in text and "x2y" not in text


def _roe(tmp_path, extra):
    path = tmp_path / "roe.yaml"
    path.write_text("target: http://127.0.0.1:3000\n" + extra, encoding="utf-8")
    return str(path)


GOOD = "login: {url: 'http://127.0.0.1:3000/login', username: tester, logged_in_text: Logout}\n"


def test_roe_reads_login_and_rejects_a_partial_one(tmp_path):
    assert load_roe(_roe(tmp_path, GOOD)).login == LOGIN
    with pytest.raises(ValueError, match="logged_in_text"):
        load_roe(_roe(tmp_path, "login: {url: x, username: y}\n"))
    with pytest.raises(ValueError, match="avoid"):
        load_roe(_roe(tmp_path, "avoid: /admin\n"))


def test_cli_refuses_a_login_it_cannot_do_safely(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # no .env here
    monkeypatch.delenv("WEBSCOUT_PASSWORD", raising=False)
    assert main(["engage", "--roe", _roe(tmp_path, GOOD)]) == 2
    assert "WEBSCOUT_PASSWORD" in capsys.readouterr().err
    assert main(["scan", "--roe", _roe(tmp_path, GOOD)]) == 2
    assert "use `engage`" in capsys.readouterr().err
    elsewhere = GOOD.replace("127.0.0.1:3000/login", "evil.com/login")
    assert main(["engage", "--roe", _roe(tmp_path, elsewhere)]) == 2
    assert "outside the target" in capsys.readouterr().err
