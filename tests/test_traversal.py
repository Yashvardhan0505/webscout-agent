import httpx

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.traversal import path_traversal_check

URL = "http://127.0.0.1:3000/"
FORM = '<form><input name="page" value="home.php"></form>'
PASSWD = "Linux version 6.1.0 (gcc) #1 SMP"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _page(client, path="fi?page=home.php"):
    return (URL + path, client.get(URL + path))


def test_file_inclusion_is_reported_with_proof():
    def handler(request):
        page = request.url.params.get("page", "")
        if "proc/version" in page or "os-release" in page:  # traversal reads the file
            return httpx.Response(200, html=FORM + f"<pre>{PASSWD}</pre>")
        return httpx.Response(200, html=FORM + "<p>Welcome home</p>")

    client = _client(handler)
    findings = path_traversal_check(client, [_page(client)])
    assert len(findings) == 1
    assert findings[0].severity == "high" and "traversal" in findings[0].title.lower()
    assert "Linux version 6" in findings[0].evidence


def test_passwd_is_never_requested():
    asked = []

    def handler(request):
        asked.append(request.url.params.get("page", ""))
        return httpx.Response(200, html=FORM + "<p>Welcome home</p>")

    client = _client(handler)
    path_traversal_check(client, [_page(client)])
    assert asked and not any("passwd" in p for p in asked)


def test_page_that_already_shows_the_marker_is_not_a_false_alarm():
    def handler(request):  # the page always prints the banner; traversal changes nothing
        return httpx.Response(200, html=FORM + f"<pre>{PASSWD}</pre>")

    assert path_traversal_check(_client(handler), [_page(_client(handler))]) == []


def test_engagement_runs_traversal_only_when_asked():
    def handler(request):
        page = request.url.params.get("page", "")
        body = PASSWD if "proc/version" in page else "home"
        return httpx.Response(200, html=FORM + f"<pre>{body}</pre>")

    def found(test_traversal):
        client = _client(handler)
        e = Engagement(URL, client, StubBrain(), test_traversal=test_traversal)
        while (o := e.next_objective()) is not None:
            e.run(o)
        return any(f.check == "traversal" for f in e.findings)

    assert found(True) and not found(False)
