import httpx

from webscout.login import Login
from webscout.webrun import scan_site

URL = "http://127.0.0.1:3000"


def test_scan_site_finds_header_issues(tmp_path):
    # a page with no security headers -> missing-header findings, each with a fix
    transport = httpx.MockTransport(lambda r: httpx.Response(200, html="<h1>hi</h1>"))
    eng = scan_site(URL, verified=True, checks=[], transport=transport,
                    audit_path=str(tmp_path / "a.jsonl"))
    titles = [f.title for f in eng.findings]
    assert titles and any("clickjacking" in t.lower() or "Content-Security-Policy" in t
                          for t in titles)
    assert eng.assessments  # the confirm stage ran


def test_scan_site_active_check_runs(tmp_path):
    def handler(request):
        if "q" in str(request.url) and "<" in str(request.url):  # reflect the XSS probe
            return httpx.Response(200, html=f"<p>{request.url.params.get('q', '')}</p>",
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, html='<a href="/?q=1">x</a>',
                              headers={"content-type": "text/html"})

    eng = scan_site(URL, verified=True, checks=["xss"], transport=httpx.MockTransport(handler),
                    audit_path=str(tmp_path / "a.jsonl"))
    assert any(o.title.lower().find("xss") >= 0 or "cross-site" in o.title.lower()
               for o in eng.objectives)


def test_scan_site_login_runs_access_control(tmp_path):
    # a site that serves a login form and shows "Logout" once in -> scan_site should
    # sign in and add the access-control step
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  html="<p>Logout</p><a href='/acct'>acct</a>")
        if str(request.url).endswith("/login"):
            return httpx.Response(200, headers={"content-type": "text/html"}, html=(
                '<form method="post" action="/login">'
                '<input name="user" type="text"><input name="pw" type="password">'
                '<button type="submit" name="go" value="1">Login</button></form>'))
        return httpx.Response(200, headers={"content-type": "text/html"},
                              html="<p>Logout</p><a href='/acct'>acct</a>")

    login = Login(URL + "/login", "alice", "Logout")
    eng = scan_site(URL, verified=True, checks=[], login=login, password="x",
                    transport=httpx.MockTransport(handler), audit_path=str(tmp_path / "a.jsonl"))
    login_step = next(o for o in eng.objectives if o.title.startswith("Log in"))
    assert login_step.status == "done", login_step.result
    assert any("access control" in o.title.lower() for o in eng.objectives)


def test_scan_site_reports_progress(tmp_path):
    seen = []
    scan_site(URL, verified=True, checks=[], audit_path=str(tmp_path / "a.jsonl"),
              transport=httpx.MockTransport(lambda r: httpx.Response(200, html="<h1>hi</h1>")),
              on_update=lambda e: seen.append([o.status for o in e.objectives]))
    assert seen[0][0] == "running" and set(seen[-1]) == {"done"}
