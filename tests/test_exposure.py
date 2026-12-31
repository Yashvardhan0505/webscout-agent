import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.exposure import error_page_check, exposure_check
from webscout.login import Login

URL = "http://127.0.0.1:3000/"


def _client(files, sent=None, missing=None):
    def handler(request):
        if sent is not None:
            sent.append(request.url.path)
        body = files.get(request.url.path)
        if body is not None:
            return httpx.Response(200, text=body)
        return missing or httpx.Response(404)

    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def test_real_files_are_found_and_secrets_stay_out_of_the_report():
    found = exposure_check(_client({
        "/.env": "# settings\nDB_PASSWORD=hunter2\n",
        "/.git/HEAD": "ref: refs/heads/main\n",
        "/robots.txt": "User-agent: *\nDisallow: /private # keep out\n",
        "/private": "<title>listing directory /private</title>",
    }), URL)
    assert {(f.title, f.url) for f in found} == {
        ("Exposed config or password file", URL + ".env"),
        ("Exposed Git folder", URL + ".git/HEAD"),
        ("Open folder listing", URL + "private"),
    }
    assert "hunter2" not in repr(found)


@pytest.mark.parametrize("body", ["<html>Home page</html>", ""])
def test_a_site_that_answers_200_to_everything_has_no_findings(body):
    assert exposure_check(_client({}, missing=httpx.Response(200, html=body)), URL) == []


def test_a_risky_address_in_robots_txt_is_never_requested():
    sent = []
    exposure_check(_client({"/robots.txt": "Disallow: /admin/delete-all\n"}, sent), URL)
    assert "/admin/delete-all" not in sent


def test_a_site_that_is_down_is_an_error_not_a_clean_result():
    def handler(request):
        raise httpx.ConnectError("down")

    client = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    with pytest.raises(httpx.ConnectError):
        exposure_check(client, URL)


def test_it_runs_before_the_login_and_code_confirms_the_hit():
    e = Engagement(URL, _client({"/.git/HEAD": "ref: refs/heads/main\n"}), StubBrain(),
                   test_exposure=True, login=Login(URL + "login", "u", "Logout"))
    assert [o.title for o in e.objectives[:2]] == ["Look for exposed files and folders",
                                                  "Log in as u"]
    e.run(e.objectives[0])
    e._confirm(e.findings[0])
    assert e.assessments[0].verdict.startswith("CONFIRMED (checked in code)")


@pytest.mark.parametrize("line", [
    "//registry.npmjs.org/:_authToken=npm_s3cr3t", "_authToken = npm_s3cr3t",
])
def test_an_npm_token_is_found_and_never_shown(line):
    [found] = exposure_check(_client({"/.npmrc": f"save-exact=true\n{line}\n"}), URL)
    assert found.url == URL + ".npmrc" and found.severity == "high"
    assert "s3cr3t" not in repr(found)


@pytest.mark.parametrize("body", [
    "registry=https://registry.npmjs.org/\n",
    "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
    "//registry.npmjs.org/:_authToken=\nsave-exact=true\n",
    "<html>Home page</html>",
])
def test_an_npmrc_without_a_token_is_not_reported(body):
    assert exposure_check(_client({"/.npmrc": body}), URL) == []


DJANGO = "<p>You\u2019re seeing this error because you have <code>DEBUG = True</code> in your settings.</p>"


@pytest.mark.parametrize("page", [DJANGO, "<p><code>Rails.root: /srv/shop</code></p>"])
def test_development_error_pages_are_found_and_confirmed(page):
    e = Engagement(URL, _client({}, missing=httpx.Response(404, html=page)), StubBrain(),
                   test_exposure=True)
    e.run(e.objectives[0])
    [found] = e.findings
    assert found.title == "Detailed error pages shown to everyone"
    assert "/srv/shop" not in repr(found)  # the server's own paths stay out of the report
    e._confirm(found)
    assert e.assessments[0].verdict.startswith("CONFIRMED (checked in code)")


@pytest.mark.parametrize("answer", [
    httpx.Response(404, html="<h1>Not Found</h1>"),
    httpx.Response(200, html=DJANGO),  # a page that writes about the setting
])
def test_a_plain_error_page_or_an_article_is_not_reported(answer):
    assert error_page_check(_client({}, missing=answer), URL) == []


def test_an_unanswered_error_page_counts_as_not_tested():
    client = _client({}, missing=httpx.Response(503))
    assert error_page_check(client, URL) == [] and client.untested == 1
