"""An engagement: a plan of objectives the owner approves, then works through.

map the site -> run the checks -> confirm each issue. The confirm objectives are
added once the checks have found something. Every request goes through the
SafeClient it is given, so no objective can leave the approved scope.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit, urlunsplit

import httpx

from .agent import rank
from .agentloop import BudgetExceeded
from .authsqli import auth_sqli_check
from .authz import missing_auth_check, private_pages_check
from .cachepoison import cache_check
from .checks import evaluate_headers
from .claude import BrainError
from .cookies import cookies_check
from .cors import cors_check
from .csrf import csrf_check
from .errors import ScopeError
from .exposure import error_page_check, exposure_check
from .findings import DOUBT, Finding
from .idor import idor_check
from .leaks import leaks_check
from .login import Login, LoginError, log_in, session_fixation_check, shows_login
from .pipeline import Assessment, investigate
from .postforms import post_form_check
from .redirectcheck import open_redirect_check
from .roe import MAX_LINKS
from .scope import page_url
from .sqli import sqli_check
from .ssti import ssti_check
from .traversal import path_traversal_check
from .websocket import websocket_check
from .xss import ID, prioritise, reflected_xss_check


@dataclass
class Objective:
    title: str
    run: Callable[[], str]  # does the work and returns a one-line result
    status: str = "pending"  # pending, running, done or failed
    result: str = ""
    untested: int = 0  # inputs, pages or scripts it skipped


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        href = dict(attrs).get("href")
        if tag == "a" and href:
            self.found.append(href)


# files that are never an HTML page to test (stylesheets, images, docs, archives),
# by the link's path extension - so the request budget is not spent fetching them
_ASSET = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|zip|gz|tgz|"
    r"tar|rar|7z|mp4|webm|mp3|wav|md|markdown|rst|yml|yaml|toml|ini|dist|lock)$",
    re.I,
)
# pages with little to test (source viewers, help, docs, meta) - visited only
# after the real feature pages, so a small budget reaches the latter first
_LOW_VALUE = re.compile(
    r"view_source|view_help|/about|/instructions|/phpinfo|/security\.|/setup|"
    r"/docs?/|readme|/changelog|/copying|/licen[cs]e|/help\b|log_viewer",
    re.I,
)


def _sitemap(client, start: str) -> list[str]:
    """Page addresses in the site's /sitemap.xml, or none if it has no readable one.
    Matched as text, not parsed as XML, so nothing in the file can be expanded.

    shortcut: an index that points to more sitemaps is not followed, only counted as
    untested; read those too when a large site needs it.
    """
    try:
        response = client.get(urljoin(start, "/sitemap.xml"))
    except (httpx.HTTPError, ScopeError):
        return []
    if response.status_code != 200:
        return []
    found = [unescape(u) for u in re.findall(
        r"<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)", response.text[:500_000])]
    pages = [u for u in found if not u.lower().endswith((".xml", ".xml.gz"))]
    client.untested += len(found) - len(pages)
    return pages


def _kind(url: str) -> tuple:
    """Addresses that look like the same page with other content: /product/1 and /product/2,
    or /search?q=a and /search?q=b. A page at the top, such as /about, is a kind of its own."""
    parts = urlsplit(url)
    path = [ID.sub("N", part) for part in parts.path.strip("/").split("/")]
    if len(path) > 1:
        path[-1] = "*"
    return (*path, *sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}))


def map_site(
    client, start: str, *, max_pages: int = MAX_LINKS, more=()
) -> tuple[list[tuple[str, httpx.Response]], str]:
    """Follow links from `start` and its sitemap. Returns the HTML pages that answered 200, and a
    note about any links that were not opened. The budget goes to the kinds of page
    opened least so far, so two hundred products do not crowd out the search page.
    Non-HTML files are never fetched, and low-value pages (source viewers, help,
    docs) are left until the feature pages are done. An answer that is not a page,
    such as a data API, costs half.

    shortcut: reads plain <a> links only, so pages a JavaScript app builds are
    missed; `more` takes the links that browser.py found in them.
    """
    queue, defer, seen, pages = [(start, _kind(start))], [], {start}, []
    opened: Counter[tuple] = Counter()
    spent, risky = 0.0, 0
    while (queue or defer) and spent < max_pages:
        waiting = queue or defer
        # the first of the least opened kind, so link order holds
        url, kind = waiting.pop(min(range(len(waiting)), key=lambda i: opened[waiting[i][1]]))
        opened[kind] += 1
        spent += 1
        try:
            response = client.get(url)
        except httpx.HTTPError:
            if url == start:  # the target itself is down: that is not an empty site
                raise
            continue
        links = []
        if response.is_redirect:
            links = [response.headers.get("location", "")]
        elif response.status_code == 200 and "html" in response.headers.get("content-type", ""):
            pages.append((url, response))
            parser = _Links()
            parser.feed(response.text)
            links = parser.found
        elif response.status_code == 200:
            spent -= 0.5
        if url == start:
            links = [*links, *more, *_sitemap(client, start)]  # linked pages first
        for link in links:
            try:
                absolute = urldefrag(urljoin(url, link)).url
                wanted = client.scope.in_scope(absolute)
            except ValueError:  # a malformed link on the page
                continue
            if not wanted or absolute in seen:
                continue
            seen.add(absolute)
            if client.is_risky(absolute):
                risky += 1
            elif _ASSET.search(urlsplit(absolute).path):
                pass  # a stylesheet, image, document or archive: not a page to test
            elif _LOW_VALUE.search(absolute):
                defer.append((absolute, _kind(absolute)))
            else:
                queue.append((absolute, _kind(absolute)))
    note = f", {risky} risky link(s) skipped" if risky else ""
    left = len(queue) + len(defer)
    if left:
        client.untested += left
        note += f", stopped at the {max_pages}-link limit with {left} link(s) left"
    return pages, note


# API addresses a JavaScript app calls, as written in its script files: any site-
# relative path carrying a query parameter, inside a "..." / '...' / `...` string
# literal (a template literal's fixed prefix counts). Group 1 is the path+parameter;
# the leading quote keeps it to literals, and the query marks it testable. Broader
# than /rest and /api so a path like /products/search?q= is reached too.
# A leading ${host} is dropped: the path is then only ever tried on the site being scanned.
_API_CALL = re.compile(r"""["'`](?:\$\{[\w.$]+\})?(/[\w/.-]*\?[\w.-]+=)""")
_SCRIPT_SRC = re.compile(r"""(?:src|href)=["']([^"']+\.js)["']""")


def _read_scripts(client, pages, max_scripts: int = 40) -> dict[str, str]:
    """URL -> text of the site's own in-scope script files."""
    scripts, seen_s, texts = [], set(), {}
    for url, response in pages:
        if "html" not in response.headers.get("content-type", ""):
            continue
        scripts += [urljoin(url, m) for m in _SCRIPT_SRC.findall(response.text)]
    for src in scripts:
        absu = urldefrag(src).url
        if absu in seen_s or not client.scope.in_scope(absu) or client.is_risky(absu):
            continue
        seen_s.add(absu)
        if len(seen_s) > max_scripts:
            client.untested += 1
            continue
        try:
            texts[absu] = client.get(absu).text
        except httpx.HTTPError:
            client.untested += 1
    return texts


def discover_api(client, pages, *, max_scripts: int = 40, max_endpoints: int = 20,
                 script_text: str | None = None):
    """Read the site's own script files to find the API addresses a JavaScript
    app calls, so the XSS and SQL-injection checks can reach pages that have no
    plain <a> link. Returns (url, response) pairs for endpoints that take a
    query parameter, skipping anything out of scope or risky.

    shortcut: a regex over scripts, so it finds GET endpoints with a literal
    query parameter only and misses URLs built at runtime; drive a real browser
    (Playwright) when that matters.
    """
    base = pages[0][0] if pages else ""
    text = ("".join(_read_scripts(client, pages, max_scripts).values()) if script_text is None
            else script_text)
    found, seen_u = [], set()
    for path in sorted(set(_API_CALL.findall(text))):
        absu = urldefrag(urljoin(base, path)).url
        if (absu in seen_u or not client.scope.in_scope(absu)
                or client.is_risky(absu)):
            continue
        seen_u.add(absu)
        if len(found) >= max_endpoints:
            client.untested += 1
            continue
        try:
            response = client.get(absu)
        except httpx.HTTPError:
            continue
        if response.status_code == 200:
            found.append((absu, response))
    return found


def _issue(finding: Finding) -> tuple[str, ...]:
    """What counts as one issue: a site-wide setting is one across all its pages,
    but each serious bug is its own, so one verdict never settles another."""
    serious = finding.severity in ("high", "critical")
    title = finding.title.casefold()
    # the evidence too: one page can hold two bad cookies or two unsafe fields
    return (title, finding.url, finding.evidence) if serious else (title,)


class Engagement:
    def __init__(
        self, target: str, client, brain, *, scanners=None, max_cost_usd: float = 0.50,
        login: Login | None = None, password: str = "",
        login2: Login | None = None, password2: str = "", test_idor: bool = False,
        test_xss: bool = False,
        test_sqli: bool = False, test_ssti: bool = False,
        test_exposure: bool = False, test_redirect: bool = False,
        test_cookies: bool = False, test_traversal: bool = False, test_auth_post: bool = False,
        test_websocket: bool = False, test_cache: bool = False,
        test_post_write: bool = False, test_authz: bool = False, test_leaks: bool = False,
        test_browser: bool = False,
        allow_state_changing: bool = False, private=(), max_links: int = MAX_LINKS,
    ):
        """`scanners` maps a name to a function that returns findings (ZAP, Nuclei)."""
        self.target = target
        self.brain = brain
        self.findings: list[Finding] = []
        self.assessments: list[Assessment] = []
        self._client = client
        self._max_cost_usd = max_cost_usd
        self._pages: list[tuple[str, httpx.Response]] = []
        self._api: list[tuple[str, httpx.Response]] = []
        self._browsed: list[tuple[str, httpx.Response]] = []  # what only a browser shows
        self._links: list[str] = []
        self._confirms_planned = False
        self.login = login
        self._password = password
        self.login2 = login2
        self._password2 = password2
        self._test_idor = test_idor
        self._test_xss, self._test_sqli = test_xss, test_sqli
        self._test_ssti = test_ssti
        self._test_traversal = test_traversal
        self._test_redirect = test_redirect
        self._test_websocket, self._test_cache = test_websocket, test_cache
        self._test_auth_post = test_auth_post
        self._test_post_write = test_post_write
        self._test_authz = test_authz
        self._test_leaks = test_leaks
        self._allow_state_changing = allow_state_changing
        self._private = private
        self._max_links = max_links
        self._scripts: dict[str, str] = {}
        self._script_text = ""
        self.coverage = "no pages mapped"
        self._start_url = ""
        self._home = ""  # the first logged-in page; empty until logged in
        self.objectives = [
            # before the login, so that whatever it finds is open to anyone
            *([Objective("Look for exposed files and folders", self._exposure)]
              if test_exposure else []),
            *([Objective(f"Log in as {login.username}", self._log_in)] if login else []),
            *([Objective("Open the site in a browser (runs JavaScript)", self._browse)]
              if test_browser else []),
            Objective("Map the site", self._map),
            Objective("Check security headers on every page", self._check_headers),
            Objective("Check the CORS policy", self._cors),
            *([Objective("Look for leaked keys, open AI endpoints and targeted frameworks",
                         self._leaks)]
              if test_leaks else []),
            *([Objective("Look for reflected XSS (active, safe GET probes)", self._xss)]
              if test_xss else []),
            *([Objective("Look for SQL injection (active, safe GET probes)", self._sqli)]
              if test_sqli else []),
            *([Objective("Look for template injection (active, safe GET probes)", self._ssti)]
              if test_ssti else []),
            *([Objective("Look for path traversal / file inclusion (safe GET probes)",
                         self._traversal)]
              if test_traversal else []),
            *([Objective("Look for login SQL injection (active POST, opt-in)", self._auth_sqli)]
              if test_auth_post else []),
            *([Objective("Submit POST forms for stored XSS, SQL errors and command injection "
                         "(writes data, opt-in)", self._post_write)]
              if test_post_write else []),
            *([Objective("Check that logged-in pages require a session (access control)",
                         self._authz)]
              if test_authz and login else []),
            *([Objective("Check that the pages you call private need a login", self._private_pages)]
              if private else []),
            *([Objective("Look for IDOR across two accounts (opt-in, reads objects)",
                         self._idor)]
              if test_idor and login and login2 else []),
            *([Objective("Look for open redirects (safe GET probes)", self._redirect)]
              if test_redirect else []),
            *([Objective("Look for WebSockets that other websites can open", self._websocket)]
              if test_websocket else []),
            *([Objective("Look for cache poisoning (on made-up addresses only)", self._cache)]
              if test_cache else []),
            *([Objective("Check how cookies are set", self._cookies)]
              if test_cookies else []),
            *([Objective("Look for forms without a CSRF token", self._csrf)]
              if test_cookies and login else []),
        ]
        for name, scan in (scanners or {}).items():
            title = f"Run {name}" + (" (not logged in)" if login else "")
            self.objectives.append(Objective(title, lambda scan=scan: self._scan(scan)))

    def next_objective(self) -> Objective | None:
        pending = next((o for o in self.objectives if o.status == "pending"), None)
        if pending is None and not self._confirms_planned:
            self._confirms_planned = True
            self._plan_confirms()
            return self.next_objective()
        return pending

    def run(self, objective: Objective) -> None:
        """Work one objective. A failure is recorded, so a check that did not run
        never looks clean; an interrupt or a brain problem leaves it pending."""
        objective.status = "running"
        before = self._client.untested
        try:
            objective.result = objective.run()
            objective.status = "done"
        except (KeyboardInterrupt, BrainError, BudgetExceeded):
            objective.status = "pending"
            raise
        except Exception as exc:  # scanners and networks fail in many ways
            objective.status, objective.result = "failed", str(exc)
        objective.untested = self._client.untested - before
        if objective.untested:
            objective.result += f", {objective.untested} not tested"

    @property
    def attack_checks_off(self) -> bool:
        return not (self._test_xss and self._test_sqli and self._test_ssti
                    and self._test_traversal and self._test_redirect)

    def untested(self) -> list[str]:
        """The finished steps that skipped something, for every report to show."""
        return [f"{o.title}: {o.untested} not tested" for o in self.objectives
                if o.status == "done" and o.untested]

    def _start(self) -> str:
        """The target on the scheme and port it really answers on. The path is kept:
        a redirect to a login page says nothing about where the site starts."""
        if not self._start_url:
            page = page_url(self.target)
            site = urlsplit(str(self._client.settle(page).url))
            self._start_url = urlunsplit((site.scheme, site.netloc, *urlsplit(page)[2:]))
        return self._start_url

    def _exposure(self) -> str:
        found = exposure_check(self._client, self._start())
        errors = error_page_check(self._client, self._start())
        self.findings += found + errors
        return (f"{len(found)} exposed file(s) or folder(s)"
                + (", detailed error pages are on" if errors else ""))

    def _log_in(self) -> str:
        trace: dict = {}
        self._home = log_in(self._client, self.login, self._password, trace=trace)
        self.findings += session_fixation_check(self.login.url, trace)
        return f"logged in, landed on {self._home}"

    def _still_logged_in(self) -> bool:
        if not self._home:
            raise LoginError("not logged in")
        return shows_login(self._client.get(self._home), self.login)

    def _browse(self) -> str:
        if self.login and not self._home:
            raise LoginError("not logged in")
        try:
            from .browser import explore
        except ImportError:
            raise RuntimeError('this needs an extra: pip install "webscout-agent[browser]"') from None
        self._browsed, self._links, note = explore(self._client, self._home or self._start())
        return note

    def _map(self) -> str:
        if self.login and not self._home:
            raise LoginError("not logged in")
        self._pages, note = map_site(self._client, self._start(), max_pages=self._max_links,
                                     more=self._links)
        if self.login and not self._still_logged_in():
            self._pages = []
            raise LoginError("the session ended while mapping, so the pages can't be trusted")
        if not self._pages:
            raise RuntimeError("the target returned no HTML page")
        if (self._test_xss or self._test_sqli or self._test_ssti or self._test_auth_post
                or self._test_leaks or self._test_websocket):
            self._scripts = _read_scripts(self._client, self._pages)
            self._script_text = "".join(self._scripts.values())
        if self._test_xss or self._test_sqli or self._test_ssti:
            self._api = discover_api(self._client, self._pages, script_text=self._script_text)
            if self._api:
                note += f", {len(self._api)} API endpoint(s) from scripts"
            self._api += self._browsed
            # with a live model, let it spend the probe budget on the most promising
            # pages first; it can only reorder what was discovered, never widen scope
            self._pages = prioritise(self.brain, self.target, self._pages)
            self._api = prioritise(self.brain, self.target, self._api)
        if self._client.cut_short:
            note += f", {self._client.cut_short} large response(s) read only in part"
        self.coverage = f"{len(self._pages)} page(s) found{note}"
        return self.coverage

    def _check_headers(self) -> str:
        # even with no HTML pages (e.g. a JSON API), the root response still carries
        # headers worth checking - the same ones `scan` reports on the same target.
        pages = self._pages
        if not pages:
            root = self._client.settle(page_url(self.target))
            pages = [(str(root.url), root)]
        found = [f for url, response in pages for f in evaluate_headers(response, url)]
        self.findings += found
        where = f"{len(self._pages)} page(s)" if self._pages else "the root response"
        return f"{len(found)} finding(s) on {where}"

    def _cors(self) -> str:
        found = cors_check(self._client, self._start())
        self.findings += found
        return f"{len(found)} CORS finding(s)"

    def _leaks(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = leaks_check(self._client, self._start(), self._pages, self._scripts)
        self.findings += found
        return f"{len(found)} finding(s) in {len(self._pages)} page(s) and {len(self._scripts)} script(s)"

    def _xss(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = reflected_xss_check(self._client, self._pages + self._api)
        self.findings += found
        return f"{len(found)} reflected-XSS finding(s)"

    def _sqli(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = sqli_check(self._client, self._pages + self._api)
        self.findings += found
        return f"{len(found)} SQL-injection finding(s)"

    def _ssti(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = ssti_check(self._client, self._pages + self._api)
        self.findings += found
        return f"{len(found)} template-injection finding(s)"

    def _auth_sqli(self) -> str:
        found = auth_sqli_check(
            self._client, self._pages, self._start(), script_text=self._script_text
        )
        self.findings += found
        return f"{len(found)} login SQL-injection finding(s)"

    def _post_write(self) -> str:
        if not self._allow_state_changing:
            return ("skipped: this submits forms and may create data; set "
                    "allow_state_changing: true in the RoE to run it (test copies only)")
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = post_form_check(self._client, self._pages)
        self.findings += found
        return f"{len(found)} stored/reflected-XSS or form-SQLi finding(s)"

    def _traversal(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = path_traversal_check(self._client, self._pages + self._api)
        self.findings += found
        return f"{len(found)} path-traversal finding(s)"

    def _authz(self) -> str:
        if not self._home:
            raise LoginError("not logged in")
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = missing_auth_check(self._client, self._pages, self.login.logged_in_text)
        self.findings += found
        opened = sum(f.severity != "info" for f in found)
        return f"{opened} page(s) open without a session"

    def _private_pages(self) -> str:
        found = private_pages_check(self._client, self._start(), self._private, self._pages)
        self.findings += found
        return f"{len(found)} private page(s) open to everyone"

    def _idor(self) -> str:
        if not self._home:
            raise LoginError("not logged in")
        if not self._pages:
            raise RuntimeError("no pages to test")
        account_b = self._client.without_session()
        log_in(account_b, self.login2, self._password2)  # a second account we own
        found = idor_check(self._client, account_b, self._pages)
        self.findings += found
        return f"{len(found)} IDOR finding(s)"

    def _redirect(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = open_redirect_check(self._client, self._pages + self._api)
        self.findings += found
        return f"{len(found)} open-redirect finding(s)"

    def _websocket(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        text = "\n".join([*(r.text for _, r in self._pages), self._script_text])
        found, tested = websocket_check(self._client, self._start(), text)
        self.findings += found
        return f"{len(found)} finding(s), {tested} WebSocket address(es) tested"

    def _cache(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to test")
        found, tested, left_alone = cache_check(self._client, self._pages)
        self.findings += found
        return (f"{len(found)} finding(s), {tested} page(s) tested"
                + (f", {left_alone} left alone because their cache could pass a test on to visitors"
                   if left_alone else ""))

    def _cookies(self) -> str:
        found = cookies_check(self._client, self._start(), extra=self._pages)
        self.findings += found
        return f"{len(found)} cookie finding(s)"

    def _csrf(self) -> str:
        if not self._home:
            raise LoginError("not logged in")
        if not self._pages:
            raise RuntimeError("no pages to test")
        found = csrf_check(self._client, self._pages + self._browsed)
        self.findings += found
        return f"{len(found)} form(s) without a token"

    def _scan(self, scan: Callable[[], list[Finding]]) -> str:
        found = scan()
        self.findings += found
        return f"{len(found)} finding(s)"

    def _plan_confirms(self) -> None:
        """One objective per issue (see _issue), to keep AI calls down."""
        issues: dict[tuple[str, ...], list[Finding]] = {}
        for f in rank(self.findings):
            issues.setdefault(_issue(f), []).append(f)
        for group in issues.values():
            urls = {f.url for f in group}
            more = f" (and {len(urls) - 1} more page(s))" if len(urls) > 1 else ""
            self.objectives.append(Objective(
                f"Confirm [{group[0].severity}] {group[0].title} at {group[0].url}{more}",
                lambda finding=group[0]: self._confirm(finding),
            ))

    def reviewed_findings(self) -> list[Finding]:
        """Every finding, with a doubt noted on the issues judged a false alarm.
        None are dropped: the brain sometimes dismisses a real issue."""
        doubts = {_issue(a.finding): a.verdict for a in self.assessments
                  if a.verdict.lstrip("*# ").upper().startswith("FALSE ALARM")}
        return [
            replace(f, detail=f"{DOUBT} {doubts[_issue(f)]} {f.detail}")
            if _issue(f) in doubts else f
            for f in self.findings
        ]

    def also_reported(self, finding: Finding) -> list[str]:
        """Other pages with the same issue, which were not checked one by one."""
        return sorted({f.url for f in self.findings if _issue(f) == _issue(finding)}
                      - {finding.url})

    def _confirm(self, finding: Finding) -> str:
        # these are open to anyone, so a failed login must not block their re-check
        if self.login and finding.check not in ("exposure", "leaks") and not self._still_logged_in():
            self._log_in()
        assessment = investigate(
            [finding], self._client, self.brain, max_cost_usd=self._max_cost_usd,
            allowed={url for url, _ in self._pages} | {f.url for f in self.findings},
        )[0]
        self.assessments.append(assessment)
        return assessment.verdict
