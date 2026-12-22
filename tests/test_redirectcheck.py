import httpx

from webscout import SafeClient
from webscout.redirectcheck import _CANARY, open_redirect_check

URL = "http://127.0.0.1:3000/"


def _client(handler):
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def test_a_parameter_echoed_into_the_location_header_is_an_open_redirect():
    def handler(request):
        to = request.url.params.get("redirect", "")
        if to:
            return httpx.Response(302, headers={"location": to})
        return httpx.Response(200, html='<a href="/go.php?redirect=home.php">x</a>')

    found = open_redirect_check(_client(handler), [(URL, _client(handler).get(URL))])
    assert [f.title for f in found] == ["Open redirect"]
    assert _CANARY in found[0].evidence


def test_a_filter_that_blocks_https_but_not_protocol_relative_is_still_caught():
    def handler(request):
        to = request.url.params.get("next", "")
        if to.startswith("http"):
            return httpx.Response(500)  # naive filter blocks absolute URLs
        return httpx.Response(302, headers={"location": to}) if to else httpx.Response(200)

    found = open_redirect_check(_client(handler), [(URL + "?next=x", _client(handler).get(URL))])
    assert [f.evidence for f in found] == [f"redirects to //{_CANARY}/"]


def test_a_redirect_that_stays_on_the_site_is_not_reported():
    def handler(request):
        return httpx.Response(302, headers={"location": "/dashboard"})  # ignores the input

    assert open_redirect_check(_client(handler), [(URL + "?url=x", _client(handler).get(URL))]) == []


def test_a_parameter_that_is_not_redirect_shaped_is_left_alone():
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, text="ok")

    open_redirect_check(_client(handler), [(URL + "?q=hello", _client(handler).get(URL))])
    assert not any(_CANARY in u for u in sent)
