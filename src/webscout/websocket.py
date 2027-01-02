"""Check whether another website can open this site's WebSockets. Browsers let any page
open a WebSocket to any host and may send the visitor's cookies along, so the server
must check the Origin itself.

Each address gets an opening handshake that carries a made-up Origin, and nothing is
sent after it. The proof is the server's own acceptance: HTTP 101 with the answer that
only a WebSocket server computes from our random key.

shortcut: finds addresses written out in the page or its scripts, and Socket.IO's usual
one; an address put together while the page runs is missed.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from urllib.parse import urljoin

import httpx

from .errors import ScopeError
from .findings import Finding

OPEN = "WebSocket accepts connections from any website"
HIJACK = "WebSocket hijacking (session accepted from any website)"
MAX_SOCKETS = 10
_PROBE = "https://webscout-origin-probe.example"
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # fixed by RFC 6455
_FULL = re.compile(r"""["'`]ws(s?://[\w.-]+(?::\d+)?(?:/[\w/.-]*)?)""")
_CALL = re.compile(r"new WebSocket\(([^;\n]{1,200})")
_PATH = re.compile(r"""(?:["'`]|\})(/\w[\w/.-]*)""")
_SOCKET_IO = re.compile(r"/socket\.io\b")


def find_sockets(client, base_url: str, text: str) -> list[str]:
    """In-scope WebSocket addresses in `text`, as the http(s) URLs their handshake uses."""
    urls = ["http" + rest for rest in _FULL.findall(text)]
    for call in _CALL.findall(text):
        urls += [urljoin(base_url, path) for path in _PATH.findall(call)]
    if _SOCKET_IO.search(text):
        urls.append(urljoin(base_url, "/socket.io/?EIO=4&transport=websocket"))
    return [u for u in dict.fromkeys(urls) if client.scope.in_scope(u) and not client.is_risky(u)]


def _opens(client, url: str) -> bool:
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    response = client.get(url, headers={
        "Origin": _PROBE, "Connection": "Upgrade", "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key})
    answer = base64.b64encode(hashlib.sha1((key + _GUID).encode()).digest()).decode()
    return response.status_code == 101 and response.headers.get("sec-websocket-accept") == answer


def socket_finding(client, url: str) -> Finding | None:
    if not _opens(client, url):
        return None
    evidence = f"sent Origin: {_PROBE}; the server opened the WebSocket (HTTP 101)"
    if not _opens(client.without_session(), url):  # so the cookies are what let us in
        return Finding(
            "websocket", "medium", HIJACK, url,
            "The server opens this WebSocket for any website and decides who is asking by the "
            "visitor's cookies, so another site could use it as that visitor. Browsers block this "
            "when the cookie is SameSite=Lax or Strict.",
            evidence=evidence + "; refused without the session cookie")
    return Finding(
        "websocket", "low", OPEN, url,
        "The server does not check which website opens this WebSocket. That is fine for public "
        "data, and a problem if it relies on the visitor's cookies or trusts a local network.",
        evidence=evidence)


def websocket_check(client, base_url: str, text: str) -> tuple[list[Finding], int]:
    """Returns the findings and how many addresses were tested."""
    urls = find_sockets(client, base_url, text)
    client.untested += len(urls[MAX_SOCKETS:])
    found = []
    for url in urls[:MAX_SOCKETS]:
        try:
            found.append(socket_finding(client, url))
        except (httpx.HTTPError, ScopeError):
            client.untested += 1
    return [f for f in found if f], len(urls[:MAX_SOCKETS])
