"""An engagement: a plan of objectives the owner approves, then works through.

map the site -> run the checks -> confirm each issue. The confirm objectives are
added once the checks have found something. Every request goes through the
SafeClient it is given, so no objective can leave the approved scope.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin

import httpx

from .agent import rank
from .agentloop import BudgetExceeded
from .checks import evaluate_headers
from .claude import BrainError
from .findings import Finding
from .pipeline import Assessment, investigate
from .scope import page_url


@dataclass
class Objective:
    title: str
    run: Callable[[], str]  # does the work and returns a one-line result
    status: str = "pending"  # pending, running, done or failed
    result: str = ""


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        href = dict(attrs).get("href")
        if tag == "a" and href:
            self.found.append(href)


def map_site(client, start: str, *, max_pages: int = 10) -> list[tuple[str, httpx.Response]]:
    """Follow links from `start` and return the HTML pages that answered 200.

    shortcut: reads plain <a> links only, so pages a JavaScript app builds are
    missed; use a real browser (Playwright) when that matters.
    """
    queue, seen, pages = [start], {start}, []
    requests = 0
    while queue and requests < max_pages:
        url = queue.pop(0)
        requests += 1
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
        for link in links:
            try:
                absolute = urldefrag(urljoin(url, link)).url
                wanted = client.scope.in_scope(absolute)
            except ValueError:  # a malformed link on the page
                continue
            if wanted and absolute not in seen:
                seen.add(absolute)
                queue.append(absolute)
    return pages


class Engagement:
    def __init__(self, target: str, client, brain, *, scanners=None, max_cost_usd: float = 0.50):
        """`scanners` maps a name to a function that returns findings (ZAP, Nuclei)."""
        self.target = target
        self.brain = brain
        self.findings: list[Finding] = []
        self.assessments: list[Assessment] = []
        self._client = client
        self._max_cost_usd = max_cost_usd
        self._pages: list[tuple[str, httpx.Response]] = []
        self._confirms_planned = False
        self.objectives = [
            Objective("Map the site", self._map),
            Objective("Check security headers on every page", self._check_headers),
        ]
        for name, scan in (scanners or {}).items():
            self.objectives.append(Objective(f"Run {name}", lambda scan=scan: self._scan(scan)))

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
        try:
            objective.result = objective.run()
            objective.status = "done"
        except (KeyboardInterrupt, BrainError, BudgetExceeded):
            objective.status = "pending"
            raise
        except Exception as exc:  # scanners and networks fail in many ways
            objective.status, objective.result = "failed", str(exc)

    def _map(self) -> str:
        self._pages = map_site(self._client, page_url(self.target))
        if not self._pages:
            raise RuntimeError("the target returned no HTML page")
        return f"{len(self._pages)} page(s) found"

    def _check_headers(self) -> str:
        if not self._pages:
            raise RuntimeError("no pages to check")
        found = [f for url, response in self._pages for f in evaluate_headers(response, url)]
        self.findings += found
        return f"{len(found)} finding(s) on {len(self._pages)} page(s)"

    def _scan(self, scan: Callable[[], list[Finding]]) -> str:
        found = scan()
        self.findings += found
        return f"{len(found)} finding(s)"

    def _plan_confirms(self) -> None:
        """One objective per issue, not per page, to keep AI calls down."""
        issues: dict[str, list[Finding]] = {}
        for f in rank(self.findings):
            issues.setdefault(f.title.casefold(), []).append(f)
        for group in issues.values():
            urls = {f.url for f in group}
            more = f" (and {len(urls) - 1} more page(s))" if len(urls) > 1 else ""
            self.objectives.append(Objective(
                f"Confirm [{group[0].severity}] {group[0].title} at {group[0].url}{more}",
                lambda finding=group[0]: self._confirm(finding),
            ))

    def _confirm(self, finding: Finding) -> str:
        assessment = investigate(
            [finding], self._client, self.brain, max_cost_usd=self._max_cost_usd
        )[0]
        self.assessments.append(assessment)
        return assessment.verdict
