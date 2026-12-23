"""Check the places an AI bot trap saw being attacked, with WebScout's own safe checks.

An attacker wrote the paths and field names in the trap's file, so it is read as hostile:
it can only point at plain addresses on the target already approved, and nothing it says
was sent is ever sent again (`example` is not even read).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlencode, urljoin

import httpx

from .checks import proof_verdict
from .errors import ScopeError
from .exposure import _FILES, _FOLDERS, exposure_check
from .scope import page_url, root_url
from .shopcheck import plain
from .sqli import sqli_check
from .xss import reflected_xss_check

MAX_FILE = 1_000_000  # bytes
MAX_TEXT, MAX_PARAMS, MAX_TRIED = 200, 10, 100  # the trap's own limits
MAX_PLACES = 20  # about 5 minutes at the default rate if every place has a few inputs

_ROBOTS = "Read robots.txt for private addresses"
# what the trap saw -> the check that fits
CHECK_FOR = {
    "Tried to reach the database": "sqli",
    "Tried to plant code in a page": "xss",
    "Looked for secret files": "exposure",
    _ROBOTS: "exposure",
    "Guessed at addresses": None,
}
LEVELS = {"caught": "likely an AI bot", "attacker": "likely attack bot"}

CONFIRMED, POSSIBLE = "WEAKNESS CONFIRMED", "POSSIBLE WEAKNESS"
NONE_FOUND, NOT_TESTED = "NONE FOUND", "NOT TESTED"

_PATH = re.compile(r"/(?!/)[\w./~-]*")
_NAME = re.compile(r"[\w.\[\]-]+", re.ASCII)


@dataclass
class Place:
    what: str
    method: str
    path: str
    params: tuple[str, ...]
    levels: list[str] = field(default_factory=list)  # one per visitor that tried it


def _text(value, where: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        raise ValueError(f"{where} must be text of at most {MAX_TEXT} characters")
    return value


def _list(value, where: str, limit: int | None = None) -> list:
    if not isinstance(value, list) or (limit is not None and len(value) > limit):
        raise ValueError(f"{where} must be a list" + (f" of at most {limit}" if limit else ""))
    return value


def _one_of(value, known, where: str) -> str:
    if not isinstance(value, str) or value not in known:
        raise ValueError(f"{where} is not a value WebScout knows")
    return value


def load_caught(path: str) -> list[Place]:
    """The attacked places in a trap's export, most visitors first. ValueError if it is not a
    valid one; the message names the spot and never repeats the file's text."""
    with open(path, "rb") as f:
        raw = f.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError(f"the file is larger than {MAX_FILE:,} bytes")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise ValueError("the file is not valid JSON") from None
    if (not isinstance(data, dict) or data.get("source") != "ai-bot-trap"
            or type(data.get("format")) is not int or data["format"] != 1):
        raise ValueError("not an AI bot trap export in format 1")
    places: dict[tuple, Place] = {}
    for n, visitor in enumerate(_list(data.get("visitors"), "visitors"), 1):
        at = f"visitor {n}"
        if not isinstance(visitor, dict):
            raise ValueError(f"{at} must be an object")
        level = _one_of(visitor.get("level"), LEVELS, f"{at}: level")
        seen = set()
        for m, item in enumerate(_list(visitor.get("tried"), f"{at}: tried", MAX_TRIED), 1):
            at = f"visitor {n}, attempt {m}"
            if not isinstance(item, dict):
                raise ValueError(f"{at} must be an object")
            what = _one_of(item.get("what"), CHECK_FOR, f"{at}: what")
            method = _one_of(item.get("method"), ("GET", "POST"), f"{at}: method")
            params = tuple(_text(p, f"{at}: every name in params")
                           for p in _list(item.get("params"), f"{at}: params", MAX_PARAMS))
            key = (what, method, _text(item.get("path"), f"{at}: path"), params)
            if key not in seen:
                seen.add(key)
                places.setdefault(key, Place(*key)).levels.append(level)
    return sorted(places.values(), key=lambda p: -len(p.levels))


def safe_path(path: str) -> str | None:
    """`path` in one plain spelling, or None when it could leave the site, climb out of a
    folder or carry an attack of its own."""
    path = unquote(path)
    if not _PATH.fullmatch(path) or ".." in path.split("/"):
        return None
    return quote(path)


def _file_for(path: str) -> str | None:
    """The address on the exposure check's own list that answers for `path`, if any."""
    name = unquote(path).strip("/")
    if name == ".git" or name.startswith(".git/"):
        return ".git/HEAD"  # one file proves the whole folder is open
    if name in _FILES:
        return name
    return f"{name}/" if f"{name}/" in _FOLDERS else None


class _Checker:
    def __init__(self, client, root: str, checks) -> None:
        self.client, self.root, self.checks = client, root, checks
        self._exposed = None  # (findings, skipped something): one run answers for every file

    def check(self, place: Place) -> tuple[str, str]:
        """(outcome, why) for one place."""
        check, path = CHECK_FOR[place.what], safe_path(place.path)
        if place.method != "GET":
            return NOT_TESTED, "it was sent with a form (POST), and WebScout sends no forms here"
        if path is None:
            return NOT_TESTED, "WebScout only accepts plain addresses on your site from this file"
        if check not in self.checks:
            return NOT_TESTED, f"the rules of engagement leave out the {check} check"
        try:
            if check == "exposure":
                return self._exposure(place, path)
            return self._inputs(check, place, path)
        except (httpx.HTTPError, ScopeError) as exc:
            return NOT_TESTED, f"the check could not finish ({type(exc).__name__})"

    def _inputs(self, check: str, place: Place, path: str) -> tuple[str, str]:
        if not place.params:
            return NOT_TESTED, "the file names no input to test"
        if not all(_NAME.fullmatch(p) for p in place.params):
            return NOT_TESTED, "an input name in the file is not a plain name"
        client = self.client
        # shortcut: every input starts from "1", so a page that needs a real value is reported as
        # not tested; take real values from the site map when that happens on a real shop
        url = f"{urljoin(self.root, path)}?{urlencode(dict.fromkeys(place.params, '1'))}"
        if client.is_risky(url):
            return NOT_TESTED, "it is on the list of addresses WebScout never opens"
        before = client.untested + client.cut_short
        page = client.get(url)
        # an empty page: only this address is tested, not the forms around it
        run = sqli_check if check == "sqli" else reflected_xss_check
        findings = run(client, [(url, httpx.Response(200))])
        if findings:
            return self._judge(findings)
        if page.status_code != 200:
            return NOT_TESTED, f"the page did not open normally (HTTP {page.status_code})"
        if client.untested + client.cut_short > before:
            return NOT_TESTED, "some of the tests got no answer or could not be judged"
        return NONE_FOUND, "this check found no weakness here. That does not prove it is safe"

    def _exposure(self, place: Place, path: str) -> tuple[str, str]:
        client, robots = self.client, place.what == _ROBOTS
        name = "robots.txt" if robots else _file_for(path)
        if name is None:
            return NOT_TESTED, "WebScout has no check for this file"
        url = urljoin(self.root, name)
        if client.is_risky(url):
            return NOT_TESTED, "it is on the list of addresses WebScout never opens"
        if self._exposed is None:
            before = client.untested + client.cut_short
            found = exposure_check(client, self.root)
            self._exposed = found, client.untested + client.cut_short > before
        found, skipped = self._exposed
        known = {urljoin(self.root, n) for n in (*_FILES, *_FOLDERS)}
        findings = [f for f in found if (f.url not in known if robots else f.url == url)]
        if findings:
            return self._judge(findings)
        if skipped:
            return NOT_TESTED, "the site did not answer some of the tests"
        if robots:
            return NONE_FOUND, ("no open folder listing among the first 10 addresses robots.txt "
                                "names, leaving out any WebScout never opens")
        return NONE_FOUND, "WebScout did not find this file open to the public"

    def _judge(self, findings) -> tuple[str, str]:
        """Repeat the proof, as a normal scan does, before calling it confirmed."""
        for f in findings:
            if (proof_verdict(self.client, f) or "").startswith("CONFIRMED"):
                return CONFIRMED, f"{f.title}. {plain(f.title)[0]}\n  Proof: {f.url}"
        f = findings[0]
        return POSSIBLE, f"{f.title}, seen once but not when repeated\n  Look at: {f.url}"


def _who(levels: list[str]) -> str:
    return ", ".join(f"{levels.count(k)} {words}" for k, words in LEVELS.items() if k in levels)


def check_caught(client, target: str, places: list[Place], checks):
    """Yield (place, outcome, why) for each attacked place; guessed addresses need no check."""
    root = root_url(str(client.settle(page_url(target)).url))
    checker = _Checker(client, root, checks)
    attacked = [p for p in places if CHECK_FOR[p.what]]
    for i, place in enumerate(attacked):
        yield place, *(checker.check(place) if i < MAX_PLACES else
                       (NOT_TESTED, f"only the first {MAX_PLACES} places are checked"))


def describe(place: Place, outcome: str, why: str) -> str:
    # ascii(): an attacker's text must not reach the terminal as control codes
    where = safe_path(place.path) or ascii(place.path)
    names = f" (input: {', '.join(p if _NAME.fullmatch(p) else ascii(p) for p in place.params)})"
    return (f"{place.method} {where}{names if place.params else ''}\n"
            f"  Bots: {place.what.lower()} ({_who(place.levels)})\n"
            f"  WebScout: {outcome}: {why}")
