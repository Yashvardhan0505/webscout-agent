"""Open pages in a real browser, so the pages and addresses a JavaScript app builds while it
runs are found too. Uses the Edge or Chrome already installed, through Playwright
(`pip install webscout-agent[browser]`).

The browser never reaches the network itself. Every request is answered through SafeClient,
so the scope lock, rate limit and audit log hold here as well, and the browser's proxy points
at a closed port, so a request that escapes that goes nowhere. Only GET requests are sent: a
click that would submit or change something is dropped.

shortcut: clicks buttons and fills text boxes with "1", nothing smarter, so a page behind a
wizard or a canvas is missed. Scripts from other sites are not loaded, and an app that needs
them may not start.
"""
from __future__ import annotations

import re
import time
from collections import Counter
from urllib.parse import urldefrag, urlsplit

import httpx
from playwright.sync_api import Error, TimeoutError, sync_playwright

from .engagement import _ASSET, _kind
from .errors import Blocked, ScopeError

MAX_PAGES = 25
MAX_CLICKS = 200
MAX_SECONDS = 90
MAX_IDLE = 8  # clicks in a row that led nowhere new
_SKIP = {"image", "media", "font", "eventsource"}  # nothing to test, and they use up the rate limit
_LIVE = re.compile(r"[?&]transport=polling|/signalr/", re.I)  # held open by the server, and we answer one at a time
_FORWARD = ("accept", "authorization", "x-requested-with")
_DEAD_END = {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}  # loopback is not exempt either
# a click that may end the session, spend money or change something
_LEAVE = re.compile(r"log\s?(out|off)|sign\s?(out|off)|delete|remove|reset|pay|buy|order|checkout|"
                    r"send|save|upload|unsubscribe|cancel", re.I)
# runs before the site's own scripts, and marks what listens for a click
_LISTEN = """const add = EventTarget.prototype.addEventListener;
EventTarget.prototype.addEventListener = function (type, ...rest) {
    if (type === 'click' && this instanceof Element) this.toggleAttribute('data-webscout-hears', true);
    return add.call(this, type, ...rest);
};"""
# what a person could click: real buttons, whatever listens for a click, and anything that shows
# the hand cursor (links are collected, not clicked). `round` is when a button was first seen: the
# newest are clicked first, and a button is done once, even when another has the same label
_BUTTONS = """(round) => [...document.querySelectorAll('body *')].filter(e => {
    if (e.closest('a[href]') || e.disabled || !e.getClientRects().length) return false;
    if (e.matches('button, [onclick], [role=button], [role=tab], [role=menuitem], input[type=button], [data-webscout-hears]'))
        return !e.querySelector('button, [data-webscout-hears]');  // the innermost one
    return getComputedStyle(e).cursor === 'pointer' && getComputedStyle(e.parentElement).cursor !== 'pointer';
  }).map((e, i) => {
    if (i === 0) window.webscoutButtons = [];
    window.webscoutButtons.push(e);
    e.webscoutRound ??= round;
    return [i, e.webscoutDone ? -1 : e.webscoutRound,
            [e.tagName, e.id, e.className, (e.innerText || e.value || '').trim().slice(0, 80)].join('|')];
  }).filter(b => b[1] >= 0)"""

_BOXES = "input[type=text]:visible, input[type=search]:visible, input:not([type]):visible"


def _launch(playwright):
    for channel in ("msedge", "chrome", None):  # None: Playwright's own Chromium
        try:
            return playwright.chromium.launch(channel=channel, proxy=_DEAD_END)
        except Exception as exc:  # that browser is not installed
            problem = exc
    raise RuntimeError("no Edge, Chrome or Chromium found") from problem


class _Session:
    def __init__(self, client) -> None:
        self.client = client
        self.seen: dict[str, httpx.Response] = {}  # address -> answer, in the order asked for
        self.blocked: Blocked | None = None
        self.dropped = 0  # requests that would have changed something

    def answer(self, route) -> None:
        """Stand in for the network."""
        request = route.request
        url = urldefrag(request.url).url
        if request.resource_type in _SKIP or _LIVE.search(url) or self.blocked or not self.client.scope.in_scope(url):
            return route.abort()
        if request.method != "GET":
            self.dropped += 1
            return route.abort()
        try:
            response = self.seen.get(url) or self._get(url, request.headers)
        except Blocked as exc:
            self.blocked = exc
            return route.abort()
        except (httpx.HTTPError, ScopeError):
            return route.abort()
        self.seen[url] = response
        # the body is already unpacked, so these no longer describe it
        headers = {k: v for k, v in response.headers.items()
                   if k not in ("content-encoding", "content-length", "transfer-encoding")}
        route.fulfill(status=response.status_code, body=response.content, headers=headers)

    def _get(self, url: str, headers) -> httpx.Response:
        # redirects are followed here: the browser would follow one without asking us again
        for _ in range(5):
            response = self.client.get(url, headers={k: headers[k] for k in _FORWARD if k in headers})
            if not response.has_redirect_location:
                return response
            url = str(response.url.join(response.headers["location"]))
        raise ScopeError(f"{url} redirects too many times")


def _next_button(page, round_: int, skip) -> tuple[int, str] | None:
    """The newest button not clicked yet, or None."""
    buttons = [b for b in page.evaluate(_BUTTONS, round_) if b[2] not in skip and not _LEAVE.search(b[2])]
    number, _, name = max(buttons, key=lambda b: (b[1], -b[0]), default=(0, 0, None))
    return None if name is None else (number, name)


def _route(client, link: str) -> str | None:
    """The address of a page to open, or None. `#/cart` is a page of its own in many apps;
    `#top` is not."""
    try:
        url, fragment = urldefrag(link)
        if not client.scope.in_scope(url) or client.is_risky(link) or _ASSET.search(urlsplit(url).path):
            return None
    except ValueError:  # a malformed link on the page
        return None
    return f"{url}#{fragment}" if fragment.startswith(("/", "!")) else url


def _route_kind(url: str) -> tuple:
    page, fragment = urldefrag(url)
    return (*_kind(page), *_kind(fragment))


def _open(page, url: str) -> str:
    """Load a page and give its scripts a moment. Returns where it ended up."""
    page.goto(url, wait_until="load", timeout=15000)
    try:
        page.wait_for_load_state("networkidle", timeout=1500)
    except TimeoutError:
        pass  # some apps never stop asking
    return page.url


def _search(page) -> None:
    """Fill each text box and press Enter, as a visitor searching would."""
    for box in page.locator(_BOXES).all()[:5]:
        box.fill("1", timeout=500)
        box.press("Enter", timeout=500)
        page.wait_for_timeout(150)


def _click_through(page, session, url: str, done: set, budget) -> int:
    """Click what can be clicked on one page, going back whenever a click leaves it."""
    here, idle, clicks = page.url, 0, 0
    while idle < MAX_IDLE and not session.blocked and budget(clicks):
        before = len(session.seen)
        try:
            if page.url != here:
                _open(page, url)
            button = _next_button(page, clicks, done)
            if button is None:
                break
            clicks += 1
            done.add(button[1])
            page.evaluate("i => { const e = webscoutButtons[i]; e.webscoutDone = true; e.click(); }", button[0])
            page.wait_for_timeout(100)
        except Error:  # the page closed or changed under us
            pass
        idle = 0 if len(session.seen) > before else idle + 1
    return clicks


def explore(client, start: str, *, max_pages: int = MAX_PAGES, max_clicks: int = MAX_CLICKS,
            max_seconds: float = MAX_SECONDS):
    """Open `start` and the pages it leads to, and click through them. Returns what is worth
    testing (finished pages, and addresses with a parameter), the links found, and a note."""
    session, budget_end = _Session(client), time.monotonic() + max_seconds
    queue, known, links, rendered = [start], {start}, {}, {}
    opened: Counter[tuple] = Counter()
    done: set[str] = set()  # a menu is on every page: click each button once
    clicks = failed = 0

    def budget(used: int = 0) -> bool:
        return time.monotonic() < budget_end and clicks + used < max_clicks

    with sync_playwright() as playwright:
        browser = _launch(playwright)
        context = browser.new_context(service_workers="block", accept_downloads=False)
        context.add_init_script(_LISTEN)
        context.route("**/*", session.answer)
        context.route_web_socket("**/*", lambda socket: socket.close())
        page = context.new_page()
        page.set_default_timeout(3000)
        page.on("dialog", lambda dialog: dialog.dismiss())
        context.on("page", lambda extra: extra.close() if extra != page else None)
        while queue and sum(opened.values()) < max_pages and budget():
            url = min(queue, key=lambda u: opened[_route_kind(u)])
            queue.remove(url)
            opened[_route_kind(url)] += 1
            try:
                _open(page, url)
                rendered[url] = page.content()
                found = page.eval_on_selector_all("a[href]", "all => all.map(a => a.href)")
                clicks += _click_through(page, session, url, done, budget)
                found += page.eval_on_selector_all("a[href]", "all => all.map(a => a.href)")
                _open(page, url)
                _search(page)
            except Error:
                failed += url not in rendered
                found = []
            if session.blocked:
                raise session.blocked
            for link in dict.fromkeys(found):
                route = _route(client, link)
                if route and route not in known:
                    known.add(route)
                    links[route] = None
                    queue.append(route)
        browser.close()
    if not rendered:
        raise RuntimeError("the browser could not open the site")
    client.untested += len(queue) + failed
    note = f"{len(rendered)} page(s) opened in a browser, {clicks} button(s) clicked"
    if session.dropped:
        note += f", {session.dropped} request(s) that could change something were not sent"
    if queue:
        note += f", stopped at the browser's limit with {len(queue)} link(s) left"
    pages = [(url, httpx.Response(200, html=html)) for url, html in rendered.items()]
    return pages + with_inputs(session.seen.items()), list(links), note


def with_inputs(seen) -> list:
    """An address that carries a parameter, and is not a script or a style."""
    return [(url, r) for url, r in seen if urlsplit(url).query and r.status_code == 200
            and not re.search(r"javascript|text/css", r.headers.get("content-type", ""))]
