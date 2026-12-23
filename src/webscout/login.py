"""Log in to the target with a test account, through the site's own login form.

The account comes from the RoE file and the password from the environment, so
neither the repo nor the AI ever holds the password. The session lives in the
SafeClient's cookies.
"""
from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from .cookies import _CSRF, _SESSION
from .findings import Finding

PASSWORD_VARIABLE = "WEBSCOUT_PASSWORD"
PASSWORD2_VARIABLE = "WEBSCOUT_PASSWORD2"  # the second account, for the IDOR check


@dataclass(frozen=True)
class Login:
    url: str
    username: str
    logged_in_text: str  # text only a logged-in page shows, e.g. "Logout"


class LoginError(Exception):
    """Could not log in, or the session ended."""


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[tuple[dict, list[dict]]] = []
        self._select: dict | None = None  # the open dropdown
        self._option: dict | None = None  # its open choice

    def handle_starttag(self, tag, attrs) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "form":
            self.forms.append((values, []))
        elif tag in ("input", "button", "textarea") and self.forms:
            values.setdefault("type", "submit" if tag == "button" else "text")
            self.forms[-1][1].append(values)
        elif tag == "select" and self.forms:
            self._select = {**values, "type": "select", "value": ""}
            self.forms[-1][1].append(self._select)
        elif tag == "option" and self._select is not None:
            self._choose()  # the closing tag of the choice before is optional
            self._option = {"text": "", **values}

    def handle_data(self, data) -> None:
        if self._option is not None:
            self._option["text"] += data

    def handle_endtag(self, tag) -> None:
        if tag in ("option", "select"):
            self._choose()
        if tag == "select":
            self._select = None

    def _choose(self) -> None:
        """Give the dropdown this choice if it is the preselected one, or the first real one."""
        option, self._option = self._option, None
        if option is None or "disabled" in option:
            return
        value = option.get("value", " ".join(option["text"].split()))
        if value and ("selected" in option or not self._select["value"]):
            self._select["value"] = value


def _fill(page: httpx.Response, login: Login, password: str) -> tuple[str, dict[str, str]]:
    """Where to post the login form on this page, and its filled-in fields."""
    parser = _Forms()
    parser.feed(page.text)
    for form, inputs in parser.forms:
        kinds = [i["type"].lower() for i in inputs]
        if "password" not in kinds:
            continue
        if form.get("method", "").lower() != "post":
            raise LoginError("the login form would put the password in the URL; refusing")
        at = kinds.index("password")
        names = [i for i, kind in zip(inputs[:at], kinds, strict=False) if kind in ("text", "email")]
        if not names:
            raise LoginError("the login form has no username field")
        fields = {i["name"]: i.get("value", "") for i, kind in zip(inputs, kinds, strict=True)
                  if kind == "hidden" and i.get("name")}
        button = next((i for i, kind in zip(inputs, kinds, strict=True)
                       if kind == "submit" and i.get("name")), None)
        if button:
            fields[button["name"]] = button.get("value", "")
        fields[names[-1].get("name", "")] = login.username
        fields[inputs[at].get("name", "")] = password
        action = urljoin(login.url, form.get("action", ""))
        if urlsplit(action)[:2] != urlsplit(login.url)[:2]:
            raise LoginError("the login form posts to a different site; refusing")
        return action, fields
    raise LoginError(
        "no login form in the page (forms built by JavaScript are not supported yet)"
    )


def _session_values(client) -> dict[str, str]:
    """Session-looking cookies the client currently holds, by name -> value, so the
    session-fixation check can compare them across the login boundary."""
    return {c.name: c.value for c in client._client.cookies.jar
            if _SESSION.search(c.name) and not _CSRF.search(c.name)}


def log_in(client, login: Login, password: str, *, trace: dict | None = None) -> str:
    """Log in and return the URL of the first logged-in page. If `trace` is given, record
    the session cookies before and after authenticating (for the session-fixation check)."""
    if not (login.url.startswith("https://") or client.scope.is_local):
        raise LoginError("refusing to send a password over plain http")
    page = client.get(login.url)  # sets the pre-auth session cookie, if any
    if trace is not None:
        trace["pre"] = _session_values(client)
    action, fields = _fill(page, login, password)
    response = client.request("POST", action, data=fields)
    for _ in range(5):
        if not response.has_redirect_location:
            break
        response = client.get(urljoin(str(response.url), response.headers["location"]))
    if not shows_login(response, login):
        raise LoginError(f"login failed: {login.logged_in_text!r} is not on the page after it")
    if trace is not None:
        trace["post"] = _session_values(client)
    return str(response.url)


def session_fixation_check(url: str, trace: dict) -> list[Finding]:
    """Flag a session cookie whose value is unchanged across login: an attacker who plants
    a known id in a victim's browser is then logged in as them. Proof, not a guess -- the
    same id was seen before and after a real authentication."""
    pre, post = trace.get("pre", {}), trace.get("post", {})
    fixated = [name for name, value in pre.items() if value and post.get(name) == value]
    if not fixated:
        return []
    return [Finding(
        "session", "high", "Session fixation (session id not changed at login)", url,
        "The session cookie keeps the same value before and after login, so an attacker who "
        "plants a known session id in a victim's browser is logged in as them once they sign "
        "in. Issue a fresh session id on login.",
        evidence=f"cookie {', '.join(fixated)} unchanged across login")]


def shows_login(response: httpx.Response, login: Login) -> bool:
    return response.status_code == 200 and login.logged_in_text in response.text
