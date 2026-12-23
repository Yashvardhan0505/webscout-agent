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

    def handle_starttag(self, tag, attrs) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "form":
            self.forms.append((values, []))
        elif tag in ("input", "button", "textarea") and self.forms:
            values.setdefault("type", "submit" if tag == "button" else "text")
            self.forms[-1][1].append(values)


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


def log_in(client, login: Login, password: str) -> str:
    """Log in and return the URL of the first logged-in page."""
    if not (login.url.startswith("https://") or client.scope.is_local):
        raise LoginError("refusing to send a password over plain http")
    action, fields = _fill(client.get(login.url), login, password)
    response = client.request("POST", action, data=fields)
    for _ in range(5):
        if not response.has_redirect_location:
            break
        response = client.get(urljoin(str(response.url), response.headers["location"]))
    if not shows_login(response, login):
        raise LoginError(f"login failed: {login.logged_in_text!r} is not on the page after it")
    return str(response.url)


def shows_login(response: httpx.Response, login: Login) -> bool:
    return response.status_code == 200 and login.logged_in_text in response.text
