import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import Done, MockLLM, StubBrain, ToolCall
from webscout.app import run_app
from webscout.claude import BrainError
from webscout.cli import main
from webscout.engagement import Engagement, map_site
from webscout.findings import Finding
from webscout.ollama import OllamaBrain
from webscout.roe import RoE

URL = "http://127.0.0.1:3000/"
SITE = {
    "/": '<a href="/about#team">a</a><a href="http://evil.com/">x</a><a href="http://[bad">b</a>',
    "/about": '<a href="/">home</a><a href="/gone">g</a>',
}


def _client(sent=None, site=SITE):
    def handler(request):
        if sent is not None:
            sent.append(str(request.url))
        body = site.get(request.url.path)
        if body is None:
            return httpx.Response(404, html="missing")
        return httpx.Response(200, html=body)

    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _drive(engagement, *commands):
    out, script = [], iter(commands)

    def read(_prompt):
        try:
            return next(script)
        except StopIteration:
            raise EOFError from None

    run_app(engagement, RoE(target=URL), read=read, write=out.append)
    return "\n".join(out)


def test_map_follows_links_but_stays_in_scope():
    sent = []
    pages, note = map_site(_client(sent), URL)
    assert note == ""
    assert [url for url, _ in pages] == [URL, URL + "about"]
    assert sent == [URL, URL + "sitemap.xml", URL + "about", URL + "gone"]


def test_crawl_skips_assets_and_defers_low_value_pages():
    site = {
        "/": '<a href="/feat1">1</a><a href="/feat2">2</a><a href="/app.css">c</a>'
             '<a href="/README.md">r</a><a href="/about.php">a</a>',
        "/feat1": "", "/feat2": "", "/about.php": "",
    }
    sent = []
    pages, note = map_site(_client(sent, site), URL, max_pages=3)
    assert [u for u, _ in pages] == [URL, URL + "feat1", URL + "feat2"]  # features win
    assert URL + "app.css" not in sent and URL + "README.md" not in sent  # assets skipped
    assert URL + "about.php" not in sent  # low-value deferred past the budget
    assert "1 link(s) left" in note  # the deferred low-value page, not the assets


def test_map_follows_in_scope_redirect_and_respects_the_page_limit():
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/p0"})
        if request.url.path == "/sitemap.xml":
            return httpx.Response(404)
        n = int(request.url.path[2:])
        return httpx.Response(200, html=f'<a href="/p{n + 1}">next</a>')

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages, note = map_site(client, URL, max_pages=4)
    assert [u for u, _ in pages] == [URL + f"p{n}" for n in range(3)]
    assert "stopped at the 4-link limit" in note


def test_many_alike_pages_do_not_crowd_out_the_others():
    def handler(request):
        products = "".join(f'<a href="/product/{i}">p</a><a href="/list?page={i}">l</a>' for i in range(200))
        return httpx.Response(200, html=products + '<a href="/contact">c</a><a href="/search?q=a">s</a>')

    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))
    pages, _ = map_site(client, URL, max_pages=8)
    opened = [u.removeprefix(URL) for u, _ in pages]
    assert {"contact", "search?q=a", "product/0", "list?page=0"} <= set(opened) and len(opened) == 8
    assert client.untested == 403 - 8  # what was left is still counted


def test_answers_that_are_not_pages_cost_half_but_never_run_on():
    sent = []

    def handler(request):
        sent.append(request.url.path)
        if request.url.path == "/":
            return httpx.Response(200, html="".join(f'<a href="/api{i}x">a</a>' for i in range(100)))
        return httpx.Response(200, json=[])

    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))
    map_site(client, URL, max_pages=11)
    assert len([p for p in sent if p.startswith("/api")]) == 20


def test_nothing_is_sent_before_the_plan_is_approved():
    sent = []
    out = _drive(Engagement(URL, _client(sent), StubBrain()), "/plan", "/help", "/report")
    assert sent == []
    assert "Incomplete" in out


def test_full_run_confirms_each_issue_once_and_reports_every_page(tmp_path):
    engagement = Engagement(URL, _client(), StubBrain())
    report = tmp_path / "report.md"
    out = _drive(engagement, "/run", f"/report {report}", f"/report {report}")
    assert all(o.status == "done" for o in engagement.objectives)
    titles = [a.finding.title for a in engagement.assessments]
    assert len(titles) == len(set(titles)) == 4  # four header issues, each on two pages
    text = report.read_text(encoding="utf-8")
    assert f"- {URL}about" in text and "Incomplete" not in text
    assert "Could not save" in out  # the second save must not overwrite the first


def test_failed_scanner_is_reported_and_the_rest_still_runs():
    def broken():
        raise RuntimeError("docker is not running")

    engagement = Engagement(URL, _client(), StubBrain(), scanners={"ZAP": broken})
    out = _drive(engagement, "/run", "/report")
    assert "Run ZAP: failed (docker is not running)" in out
    assert engagement.assessments


def test_dead_target_is_never_a_clean_result():
    out = _drive(Engagement(URL, _client(site={}), StubBrain()), "/run", "/report")
    assert "not a clean result" in out and "returned no HTML page" in out


@pytest.mark.parametrize("problem", [KeyboardInterrupt, BrainError("model is down")])
def test_pause_or_brain_failure_resumes_at_the_same_objective(problem):
    class Flaky(StubBrain):
        failed = False

        def decide(self, goal, transcript):
            if not self.failed:
                self.failed = True
                raise problem
            return super().decide(goal, transcript)

    needs_brain = Finding("zap", "high", "XSS", URL)  # header findings never reach the brain
    engagement = Engagement(URL, _client(), Flaky(), scanners={"ZAP": lambda: [needs_brain]})
    _drive(engagement, "/run")
    assert engagement.assessments == []
    _drive(engagement, "/run")
    assert len(engagement.assessments) == 5


def test_terminal_control_codes_from_a_site_are_removed():
    finding = Finding("zap", "low", "evil\x1b[2Jtitle", URL)
    engagement = Engagement(
        URL, _client(), MockLLM([Done("ok\x1b]0;x\x07")] * 9), scanners={"ZAP": lambda: [finding]}
    )
    out = _drive(engagement, "/run", "/report")
    assert "\x1b" not in out and "\x07" not in out


def test_engage_uses_the_same_ownership_gate_as_scan(capsys):
    assert main(["engage", "http://example.com"]) == 2
    assert "prove ownership" in capsys.readouterr().err


def _ollama(*replies):
    calls, left = [], list(replies)

    def handler(request):
        import json

        calls.append(json.loads(request.content))
        reply = left.pop(0)
        return reply if isinstance(reply, httpx.Response) else httpx.Response(
            200, json={"message": {"role": "assistant", **reply}}
        )

    return OllamaBrain("m", transport=httpx.MockTransport(handler)), calls


def test_ollama_brain_calls_a_tool_then_finishes():
    call = {"function": {"name": "fetch", "arguments": {"url": URL}}}
    brain, calls = _ollama({"content": "", "tool_calls": [call, call]}, {"content": "CONFIRMED"})
    assert brain.decide("goal", []) == ToolCall("fetch", {"url": URL})
    assert brain.decide("goal", [{"tool": "fetch", "result": "HTTP 200"}]) == Done("CONFIRMED")
    sent = calls[1]["messages"]
    assert len(sent[2]["tool_calls"]) == 1  # the second call was never run, so never sent back
    assert sent[3] == {"role": "tool", "tool_name": "fetch", "content": "HTTP 200"}


@pytest.mark.parametrize("response", [
    httpx.Response(400, json={"error": "the prompt is longer than the context length"}),
    httpx.Response(200, json={"message": {"content": "FALSE ALARM"}, "done_reason": "length"}),
])
def test_ollama_never_judges_text_that_did_not_fit(response):
    brain, _ = _ollama(response)
    assert brain.decide("goal", []).result.startswith("INCONCLUSIVE")


def test_ollama_missing_model_is_a_clear_error():
    brain, _ = _ollama(httpx.Response(404, json={"error": 'model "m" not found'}))
    with pytest.raises(BrainError, match="not found"):
        brain.decide("goal", [])


def test_discover_api_reads_endpoints_from_scripts_and_sqli_reaches_them():
    from webscout.engagement import discover_api
    from webscout.sqli import sqli_check

    site = {
        "/": ('<html><head><script src="/main.js"></script></head>'
              '<body>no links here</body></html>'),
        "/main.js": 'fetch("/rest/products/search?q="+term); const n="/api/Feedbacks";',
    }
    ctype = {"/": "text/html", "/main.js": "application/javascript"}

    def handler(request):
        path = request.url.path
        if path == "/rest/products/search":
            q = dict(request.url.params).get("q", "")
            body = "SQLITE_ERROR: syntax error" if "'" in q else "[]"
            return httpx.Response(200, text=body, headers={"content-type": "application/json"})
        if path not in site:
            return httpx.Response(404, text="missing")
        return httpx.Response(200, text=site[path], headers={"content-type": ctype[path]})

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages, _ = map_site(client, URL)
    assert len(pages) == 1  # the JS app offers no <a> link to follow

    api = discover_api(client, pages)
    # /api/Feedbacks has no query parameter, so only the search endpoint is testable
    assert [u for u, _ in api] == ["http://127.0.0.1:3000/rest/products/search?q="]

    found = sqli_check(client, pages + api)
    assert [f.title for f in found] == ["SQL injection (error-based)"]


def test_discover_api_finds_query_endpoints_outside_rest_and_api():
    from webscout.engagement import discover_api

    site = {
        "/": '<html><head><script src="/app.js"></script></head><body>x</body></html>',
        "/app.js": 'fetch(`/search?term=${q}`); const u = "/products/list?page=1"; get(`${this.host}/items?id=${i}`);',
    }
    ctype = {"/": "text/html", "/app.js": "application/javascript"}

    def handler(request):
        path = request.url.path
        if path in ("/search", "/products/list", "/items"):
            return httpx.Response(200, text="ok", headers={"content-type": "text/html"})
        if path not in site:
            return httpx.Response(404, text="missing")
        return httpx.Response(200, text=site[path], headers={"content-type": ctype[path]})

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages, _ = map_site(client, URL)
    urls = [u for u, _ in discover_api(client, pages)]
    assert URL + "search?term=" in urls          # a backtick template literal's prefix
    assert URL + "products/list?page=" in urls   # a plain path, outside /rest and /api
    assert URL + "items?id=" in urls             # written after a ${host}


def test_discover_api_returns_nothing_when_scripts_have_no_api_calls():
    from webscout.engagement import discover_api

    site = {"/": '<script src="/app.js"></script>', "/app.js": 'console.log("hello world")'}

    def handler(request):
        ct = "text/html" if request.url.path == "/" else "application/javascript"
        return httpx.Response(200, text=site.get(request.url.path, ""),
                              headers={"content-type": ct})

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages, _ = map_site(client, URL)
    assert discover_api(client, pages) == []


def test_discover_api_never_requests_a_risky_address_even_logged_out():
    from webscout.engagement import discover_api

    sent = []
    client = _client(sent, {
        "/": '<script src="/app.js"></script>',
        "/app.js": 'get("/rest/user/change-password?current="); get("/api/items?id=")',
        "/rest/user/change-password": "changed",
        "/api/items": "[]",
    })
    pages, _ = map_site(client, URL)
    assert [u for u, _ in discover_api(client, pages)] == [URL + "api/items?id="]
    assert not any("change-password" in u for u in sent)


def test_headers_are_checked_on_a_json_root_with_no_html_pages():
    # regression: a REST API returns JSON (no HTML), so the crawler maps nothing;
    # `engage` must still report missing security headers, like `scan` does.
    def handler(request):
        return httpx.Response(404, json={"message": "Route not found"})

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    out = _drive(Engagement(URL, client, StubBrain()), "/run", "/report")
    assert "the root response" in out
    assert "Content-Security-Policy" in out


def test_map_finds_pages_only_the_sitemap_lists():
    sent = []
    client = _client(sent, {
        "/": '<a href="/team">a</a>', "/team": "", "/hidden": "", "/sale": "",
        "/sitemap.xml": f"<urlset><url><loc> {URL}hidden?a=1&amp;b=2 </loc></url>"
                        f"<url><loc><![CDATA[{URL}sale]]></loc></url>"
                        f"<url><loc>{URL}team</loc></url>"
                        f"<url><loc>{URL}users/delete</loc></url>"
                        "<url><loc>https://other.example/x</loc></url></urlset>",
    })
    pages, note = map_site(client, URL)
    assert [u for u, _ in pages] == [URL, URL + "team", URL + "hidden?a=1&b=2", URL + "sale"]
    assert "1 risky link(s) skipped" in note
    assert not any("delete" in u or "other.example" in u for u in sent)


def test_sitemap_pages_count_towards_the_limit_and_an_index_is_reported_as_untested():
    listed = "".join(f"<loc>{URL}p{n}</loc>" for n in range(5)) + f"<loc>{URL}more.xml</loc>"
    client = _client(None, {"/": "", "/sitemap.xml": listed, **{f"/p{n}": "" for n in range(5)}})
    pages, note = map_site(client, URL, max_pages=3)
    assert len(pages) == 3 and "3 link(s) left" in note
    assert client.untested == 4  # three pages and the second sitemap


@pytest.mark.parametrize("sitemap", ["<loc>", "<html>Home page</html>", "<loc>http://[bad</loc>", None])
def test_a_missing_or_broken_sitemap_does_not_stop_the_scan(sitemap):
    def handler(request):
        if request.url.path == "/sitemap.xml":
            if sitemap is None:
                raise httpx.ReadTimeout("slow")
            return httpx.Response(200, text=sitemap)
        return httpx.Response(200, html="ok")

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages, note = map_site(client, URL)
    assert [u for u, _ in pages] == [URL] and note == ""
