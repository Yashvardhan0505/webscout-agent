import httpx
import pytest

from webscout import SafeClient
from webscout.csrf import csrf_check

URL = "http://127.0.0.1:3000/"


def found(html, cookie="", body=""):
    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(
        lambda request: httpx.Response(200, headers={"set-cookie": cookie} if cookie else {})))
    client.get(URL)
    return csrf_check(client, [(URL + "a", httpx.Response(200, html=html))])


def test_a_post_form_without_a_token_is_reported_once():
    form = '<form method="POST" action="/pay"><input name="amount"></form>'
    assert [f.evidence for f in found(form + form)] == ["form fields: amount"]
    assert found(form, "PHPSESSID=1; SameSite=None")


@pytest.mark.parametrize("html", [
    '<form action="/find"><input name="q"></form>',
    '<form method="post"><input type="hidden" name="user_token" value="x"><input name="a"></form>',
    '<form method="post"><input type="hidden" name="k" value="9f8a7b6c5d4e3f2a1b0c9d8e"></form>',
    '<meta name="csrf-token" content="x"><form method="post"><input name="a"></form>',
    '<form method="post" action="https://pay.example/"><input name="a"></form>',
])
def test_forms_that_are_fine_are_left_alone(html):
    assert found(html) == []


def test_a_same_site_session_cookie_already_stops_it():
    form = '<form method="post"><input name="amount"></form>'
    assert found(form, "PHPSESSID=1; SameSite=Lax") == [] and len(found(form, "theme=1; SameSite=Lax")) == 1
