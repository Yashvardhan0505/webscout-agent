"""Pages the owner calls private, and form values the owner supplies."""
import re
from urllib.parse import parse_qs

import httpx
import pytest

from webscout import SafeClient, cli
from webscout.agentloop import StubBrain
from webscout.authz import missing_auth_check, private_pages_check
from webscout.checks import proof_verdict
from webscout.engagement import Engagement
from webscout.postforms import post_form_check
from webscout.sqli import sqli_check

URL = "http://127.0.0.1:3000/"


def client_for(handler, **kwargs):
    return SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler), **kwargs)


def site(answers, default=(404, "no such page")):
    """A site for a visitor who is not logged in: path -> (status, body or redirect address)."""
    def handler(request):
        status, body = answers.get(request.url.path, default)
        if status in (301, 302):
            return httpx.Response(status, headers={"location": body})
        return httpx.Response(status, html=body)
    return handler


def check(answers, pages=(), private=("/orders",), **kwargs):
    client = client_for(site(answers, **kwargs))
    return client, private_pages_check(client, URL, private, [(URL + p, None) for p in pages])


def test_an_open_private_page_is_found_and_confirmed():
    client, found = check({"/orders": (200, "All orders"), "/orders/5": (200, "Order 5"),
                           "/orders-help": (200, "Help")}, ["orders/5", "orders-help"])
    assert [f.url for f in found] == [URL + "orders", URL + "orders/5"] and client.untested == 0
    assert proof_verdict(client, found[0]).startswith("CONFIRMED")
    fixed = client_for(site({"/orders": (302, "/login"), "/login": (200, "Log in")}))
    assert proof_verdict(fixed, found[0]) is None


def test_a_redirect_to_the_same_page_is_followed():
    _, found = check({"/orders": (301, "/orders/"), "/orders/": (200, "All orders")})
    assert len(found) == 1


@pytest.mark.parametrize("answers", [
    {"/orders": (302, "/login"), "/login": (200, "Log in")},
    {"/orders": (302, "/"), "/": (200, "Home")},
    {"/orders": (401, "no")}, {"/orders": (403, "no")},
    {"/orders": (200, '<form><input type="password"></form>')},
    {"/orders": (200, '<form action="/sign-in"><input name="email"></form>')},
])
def test_a_page_that_asks_for_a_login_is_fine(answers):
    client, found = check(answers)
    assert found == [] and client.untested == 0


def test_what_could_not_be_judged_is_counted():
    for answers, kwargs in [
        ({}, {}),  # nothing at that address
        ({"/orders": (500, "error")}, {}),
        ({"/orders": (302, "https://login.example/")}, {}),
        ({}, {"default": (200, "<div id=app></div>")}),  # the same page for every address
    ]:
        client, found = check(answers, **kwargs)
        assert found == [] and client.untested == 1


def test_the_request_limit_is_kept_and_reported():
    client, found = check({}, [f"orders/{n}" for n in range(60)], default=(403, "no"))
    assert found == [] and client.untested == 21  # /orders and 60 below it, 40 tried


def test_the_session_is_never_sent():
    def handler(request):
        assert "cookie" not in request.headers
        return httpx.Response(403)
    client = client_for(handler)
    client._client.cookies.set("session", "secret")
    private_pages_check(client, URL, ["/orders"], [])


def test_an_engagement_checks_private_pages_without_a_login():
    handler = site({"/": (200, '<a href="/orders/5">x</a>'), "/orders": (403, "no"),
                    "/orders/5": (200, "Order 5")})
    e = Engagement(URL, client_for(handler), StubBrain(), private=("/orders",))
    while (o := e.next_objective()) is not None:
        e.run(o)
    [private] = [a for a in e.assessments if a.finding.check == "private"]
    assert private.finding.url == URL + "orders/5" and private.verdict.startswith("CONFIRMED")


def test_pages_with_an_id_that_anyone_can_open_are_noted_once_per_kind():
    handler = site({f"/product/{n}": (200, "Mug") for n in (1, 2)} | {"/orders/5": (302, "/login")})
    pages = [(URL + p, httpx.Response(200, html="x Logout"))
             for p in ("product/1", "product/2", "orders/5")]
    client = client_for(handler)
    [note] = missing_auth_check(client, pages, "Logout")
    assert (note.severity, note.url) == ("info", URL + "product/1")
    assert proof_verdict(client, note) is None  # a question for the owner, never "confirmed"


def test_scan_refuses_a_private_list_it_would_ignore(tmp_path, capsys):
    roe = tmp_path / "roe.yaml"
    roe.write_text(f"target: {URL}\nprivate: [/orders]\n", encoding="utf-8")
    assert cli.main(["scan", "--roe", str(roe)]) == 2
    assert "private" in capsys.readouterr().err


def test_the_owners_value_gets_a_form_past_an_unusual_format():
    form = ('<form method="post" action="/b"><input name="gst"><textarea name="note"></textarea></form>')
    saved = []

    def handler(request):
        if request.method == "POST":
            sent = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if not re.fullmatch(r"\d\d[A-Z]{5}\d{4}[A-Z]\dZ\d", sent.get("gst", "")):
                return httpx.Response(422, html="bad number")
            saved.append(sent["note"])
        return httpx.Response(200, html=form + "".join(saved) * (request.method == "GET"))

    page = [(URL + "b", httpx.Response(200, html=form))]
    assert post_form_check(client_for(handler), page) == []  # cannot guess this format
    found = post_form_check(client_for(handler, form_values={"gst": "22AAAAA0000A1Z5"}), page)
    assert [f.title for f in found] == ["Stored cross-site scripting (XSS)"]


def test_the_owners_value_is_used_in_get_forms_and_without_a_session():
    sent = []

    def handler(request):
        sent.append(request.url.params["code"])
        return httpx.Response(200, html="x")
    client = client_for(handler, form_values={"code": "K-77"})
    sqli_check(client, [(URL, httpx.Response(200, html='<form><input name="code"></form>'))])
    assert sent and all(value.startswith("K-77") for value in sent)
    assert client.without_session().form_values == {"code": "K-77"}
