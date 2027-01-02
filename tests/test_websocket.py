import base64
import hashlib

import httpx
import pytest

from webscout import SafeClient
from webscout.checks import proof_verdict
from webscout.websocket import HIJACK, OPEN, find_sockets, websocket_check

URL = "http://127.0.0.1:3000/"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _client(handler):
    return SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))


def _accept(request):
    answer = hashlib.sha1((request.headers["sec-websocket-key"] + GUID).encode()).digest()
    return httpx.Response(101, headers={"sec-websocket-accept": base64.b64encode(answer).decode()})


@pytest.mark.parametrize("script, path", [
    ('new WebSocket("ws://127.0.0.1:3000/live")', "live"),
    ("new WebSocket(`${proto}//${location.host}/live`)", "live"),
    ('new WebSocket((s?"wss://":"ws://")+location.host+"/api/live")', "api/live"),
    ('load("/socket.io/socket.io.js")', "socket.io/?EIO=4&transport=websocket"),
])
def test_finds_the_usual_ways_to_write_an_address(script, path):
    assert find_sockets(_client(None), URL, script) == [URL + path]


def test_never_opens_another_host_or_a_risky_address():
    text = 'new WebSocket("wss://chat.example.com/x"); new WebSocket("ws://127.0.0.1:3000/delete")'
    assert find_sockets(_client(None), URL, text) == []


def test_a_public_socket_is_low_and_confirmed():
    client = _client(_accept)
    (found,), tested = websocket_check(client, URL, 'new WebSocket("/live")')
    assert (found.title, found.severity, tested) == (OPEN, "low", 1)
    assert proof_verdict(client, found).startswith("CONFIRMED")


def test_a_socket_that_trusts_the_session_cookie_is_medium():
    client = _client(lambda r: _accept(r) if "sid=1" in r.headers.get("cookie", "") else httpx.Response(401))
    client._client.cookies.set("sid", "1")
    (found,), _ = websocket_check(client, URL, 'new WebSocket("/live")')
    assert (found.title, found.severity) == (HIJACK, "medium")


@pytest.mark.parametrize("answer", [
    lambda r: httpx.Response(403),  # checks the Origin
    lambda r: httpx.Response(200, text="hello"),  # not a WebSocket
    lambda r: httpx.Response(101),  # says yes to anything, without the computed answer
])
def test_a_refusal_or_a_fake_acceptance_is_not_a_finding(answer):
    assert websocket_check(_client(answer), URL, 'new WebSocket("/live")') == ([], 1)


def test_a_socket_that_fails_is_counted_as_untested():
    def broken(request):
        raise httpx.ReadTimeout("slow")
    client = _client(broken)
    assert websocket_check(client, URL, 'new WebSocket("/live")')[0] == [] and client.untested == 1
