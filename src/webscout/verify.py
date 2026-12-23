"""Ownership verification: prove you control a target before scanning it.

Three ways to prove ownership, same as other scanners use:
  - DNS: add a TXT record containing the token.
  - File: serve the token at /.well-known/webscout-verify.txt.
  - Tag: put the token in a <meta> tag in the <head> of the site's home page.
A page below the root never counts: on a shared host it may belong to someone else.
Local-dev targets (loopback, *.localhost, *.test) skip this; see scope.is_local_target.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

WELL_KNOWN_PATH = "/.well-known/webscout-verify.txt"
_PREFIX = "webscout-verify="
# exactly what make_token() produces: token_urlsafe(24) is 32 url-safe chars
_TOKEN_RE = re.compile(re.escape(_PREFIX) + r"[A-Za-z0-9_-]{32}")


def make_token() -> str:
    """A fresh verification token to place in DNS or the well-known file."""
    return _PREFIX + secrets.token_urlsafe(24)


def saved_token(host: str) -> str:
    """This user's token for a host, made once and kept, so the DNS record or file
    already in place keeps working. It proves nothing by itself: the site is still
    checked for it every time."""
    path = Path.home() / ".webscout" / "tokens.json"
    try:
        tokens = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        tokens = {}
    if not isinstance(tokens, dict):
        tokens = {}
    if is_valid_token(str(tokens.get(host, ""))):
        return tokens[host]
    tokens[host] = make_token()
    try:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(tokens, indent=2), encoding="utf-8")
    except OSError:  # nowhere to keep it: it still works until the app closes
        pass
    return tokens[host]


def is_valid_token(token: str) -> bool:
    """Only tokens shaped like make_token() count; a short guessable token
    (e.g. "html") would otherwise match pages the scanner does not own."""
    return bool(_TOKEN_RE.fullmatch(token or ""))


def text_contains_token(text: str, token: str) -> bool:
    """True if a line of the file is exactly the token. Substring matching
    let any catch-all page (an SPA serving index.html with 200) verify."""
    if not is_valid_token(token):
        return False
    text = (text or "").removeprefix("\ufeff")  # Notepad can start a file with this invisible mark
    return any(line.strip() == token for line in text.splitlines())


def dns_contains_token(records: list[str], token: str) -> bool:
    """True if a TXT record is exactly the token."""
    return is_valid_token(token) and any(r.strip() == token for r in records)


def verify_via_dns(host: str, token: str, resolver) -> bool:
    """True if any TXT record of `host` contains the token.

    `resolver` is injected (e.g. dns.resolver) so this stays testable offline.
    Any lookup failure (no record, NXDOMAIN, timeout) means 'not verified'.
    """
    try:
        records = [str(r).strip('"') for r in resolver.resolve(host, "TXT")]
    except Exception:
        return False
    return dns_contains_token(records, token)


def meta_tag(token: str) -> str:
    return f'<meta name="webscout-verify" content="{token}">'


class _HeadTags(HTMLParser):
    """The webscout-verify tags in a page's <head>. Reading stops where the head ends,
    because the body is where a site shows text that its visitors wrote."""

    _HEAD = frozenset(("html", "head", "meta", "link", "base"))
    _OPAQUE = frozenset(("title", "script", "style", "noscript", "template"))  # skipped whole

    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []
        self._ended = False
        self._inside = ""  # the opaque element being skipped

    def handle_starttag(self, tag, attrs) -> None:
        if self._ended or self._inside:
            return
        if tag in self._OPAQUE:
            self._inside = tag
        elif tag not in self._HEAD:
            self._ended = True
        elif tag == "meta" and dict(attrs).get("name") == "webscout-verify":
            self.found.append((dict(attrs).get("content") or "").strip())

    def handle_startendtag(self, tag, attrs) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag) -> None:
        if self._inside:
            self._inside = "" if tag == self._inside else self._inside
        elif tag == "head":
            self._ended = True

    def handle_data(self, data) -> None:
        if data.strip() and not self._inside:
            self._ended = True  # visible text: a browser starts the body here


@dataclass(frozen=True)
class Ownership:
    """Whether it was proven and, if not, why. Falsy unless proven, so a gate stays shut."""
    proven: bool
    problem: str = ""

    def __bool__(self) -> bool:
        return self.proven


_READ_LIMIT = 500_000  # bytes: a proof is near the top, and the site is not trusted yet


def _read(client, guard, url: str) -> tuple[int, str, str]:
    """(status, text, problem) of a page. Follows redirects on the same host only, such
    as http to https: content from another host proves nothing about this one."""
    import httpx
    for _ in range(4):
        try:
            with client.stream("GET", url) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers.get("location", ""))
                    if not guard.in_scope(url):
                        other = urlsplit(url).hostname or ""
                        other = other if re.fullmatch(r"[\w.-]+", other) else "another address"
                        return 0, "", (f"{guard.host} forwards to {other}. If that is your site, "
                                       "enter that address instead.")
                    continue
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) >= _READ_LIMIT:
                        break
                return response.status_code, body[:_READ_LIMIT].decode("utf-8", "replace"), ""
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return 0, "", f"{guard.host} could not be reached. Check the address, and that the site is up."
    return 0, "", f"{guard.host} keeps redirecting, so the check could not finish."


def _check_file(client, guard, root: str, token: str) -> Ownership:
    url = root.rstrip("/") + WELL_KNOWN_PATH
    status, text, problem = _read(client, guard, url)
    if status == 200 and text_contains_token(text, token):
        return Ownership(True)
    if status == 200 and _TOKEN_RE.search(text):
        problem = f"The file at {url} has a different line. Replace it with the one shown here."
    elif status == 200:
        problem = (f"{url} opens a page that is not the file. The file is probably not published yet, "
                   "or your site shows its home page for every address.")
    elif status in (401, 403, 429):
        problem = f"{guard.host} blocked the check (error {status}). A firewall or login may be in the way."
    elif status:
        problem = (f"Nothing found yet: no file at {url} (error {status}), no tag on the home page, and "
                   "no DNS record. Publishing can take a few minutes, and DNS longer.")
    return Ownership(False, problem)


def _check_tag(client, guard, root: str, token: str) -> Ownership:
    status, text, _ = _read(client, guard, root)
    if status != 200 or not is_valid_token(token):
        return Ownership(False)
    tags = _HeadTags()
    tags.feed(text)
    if token in tags.found:
        return Ownership(True)
    if tags.found:
        return Ownership(False, "The home page has a webscout-verify tag with a different value. "
                                "Replace it with the one shown here.")
    if token in text:
        return Ownership(False, "The home page has the line, but not in a tag inside its <head>. "
                                "Move it there.")
    return Ownership(False)


def _check_site(check, target, token, transport, timeout) -> Ownership:
    """One check with its own client, separate from SafeClient (which is only ever used
    after ownership is proven)."""
    import httpx

    from .scope import ScopeGuard, root_url
    with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as client:
        return check(client, ScopeGuard(target), root_url(target), token)


def verify_via_file(target, token, *, transport=None, timeout=10.0) -> bool:
    """True if the target serves the token at the well-known path, in scope."""
    return bool(_check_site(_check_file, target, token, transport, timeout))


def verify_via_tag(target, token, *, transport=None, timeout=10.0) -> bool:
    """True if the home page's <head> has the token in a webscout-verify meta tag."""
    return bool(_check_site(_check_tag, target, token, transport, timeout))


def check_ownership(target, token, *, resolver=None, transport=None, timeout=10.0) -> Ownership:
    """Local targets pass automatically; otherwise try DNS, the file, then the tag."""
    from .scope import ScopeGuard, is_local_target

    host = ScopeGuard(target).host
    if is_local_target(host):
        return Ownership(True)
    if resolver is not None and verify_via_dns(host, token, resolver):
        return Ownership(True)
    file = _check_site(_check_file, target, token, transport, timeout)
    if file:
        return file
    tag = _check_site(_check_tag, target, token, transport, timeout)
    return tag if tag or tag.problem else file


def verify_ownership(target, token, *, resolver=None, transport=None) -> bool:
    """check_ownership as a plain yes or no."""
    return bool(check_ownership(target, token, resolver=resolver, transport=transport))
