"""What automated attackers, AI agents included, look for first: secret keys in a site's
own pages and scripts, AI endpoints open to anyone, and frameworks with known-exploited bugs.

A key is never copied into a finding, the log or an AI prompt: only its kind and first
characters are. Everything is looked at without a session, as a stranger would see it.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urljoin

import httpx

from .errors import ScopeError
from .findings import Finding
from .kev import product_info

KEY_TITLE = "Secret key in public page or script"
AI_TITLE = "AI model endpoint open to anyone"
MCP_TITLE = "MCP server answers without a login"
DEV_TITLE = "Development server open to the public"
FRAMEWORK_TITLE = "Framework that attackers target"

# Only keys that must stay on a server. Left out on purpose: keys made to be public, such as
# Supabase anon and Stripe pk_ keys, and Google AIza keys, which may be either.
_KEYS = {
    "Anthropic (Claude)": r"sk-ant-[a-z]+\d*-[\w-]{40,}",
    "OpenAI": r"sk-(?:proj|svcacct|admin)-[\w-]{40,}",
    "Groq": r"gsk_[A-Za-z0-9]{40,}",
    "Hugging Face": r"hf_[A-Za-z0-9]{34}",
    "Stripe": r"[sr]k_live_[A-Za-z0-9]{20,}",
    "GitHub": r"ghp_[A-Za-z0-9]{36}|github_pat_\w{60,}",
    "Slack": r"xox[bp]-\d+-[\w-]{20,}",
    "SendGrid": r"SG\.[\w-]{20,}\.[\w-]{40,}",
    "Supabase admin": r"sb_secret_[\w-]{20,}",
}
_KEY = re.compile(r"(?<![\w-])(?:" + "|".join(f"({p})" for p in _KEYS.values()) + ")")
_JWT = re.compile(r"(?<![\w-])eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]{20,}")

# path -> text only a real answer has; both are plain lists of models
_AI = {
    "/v1/models": re.compile(r'"object"\s*:\s*"model"'),
    "/api/tags": re.compile(r'"models"\s*:\s*\[\s*\{[^}]*"digest"\s*:'),
}
_MCP_PATHS = ("/mcp", "/api/mcp")
_MCP_HELLO = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {},
    "clientInfo": {"name": "webscout", "version": "1"}}}
_MCP_REPLY = re.compile(r'"serverInfo"\s*:\s*\{')

# name -> (product in the KEV catalog, the site's own file that gives it away)
_FRAMEWORKS = {
    "Next.js": ("next.js", r"_next/static/"),
    "WordPress": ("wordpress core", r"wp-(?:content|includes)/"),
    "Drupal": ("drupal core", r"core/misc/drupal"),
    "Laravel Livewire": ("livewire", r"livewire(?:\.min)?\.js"),
}


def _is_admin_token(payload: str) -> bool:
    """A Supabase service_role token, which skips every access rule."""
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        return False
    return isinstance(claims, dict) and claims.get("role") == "service_role"


def find_keys(text: str) -> dict[str, str]:
    """Kind of key -> a safe description of it. Placeholders such as sk-ant-xxxx are skipped."""
    found = {}
    for match in _KEY.finditer(text):
        key = match.group(0)
        if len(set(key[8:])) >= 12:  # a real key is random; an example repeats itself
            kind = list(_KEYS)[match.lastindex - 1]
            found.setdefault(kind, f"{key[:8]}... ({len(key)} characters, hidden here)")
    for match in _JWT.finditer(text):
        if _is_admin_token(match.group(1)):
            found.setdefault("Supabase admin", f"service_role token ({len(match.group(0))} "
                                               "characters, hidden here)")
    return found


def _key_findings(url: str, text: str) -> list[Finding]:
    return [Finding("leaks", "critical", KEY_TITLE, url,
                    f"This file contains a {kind} secret key. Anyone who opens the site can copy "
                    "it and use it as you, and bots search for these all day.", f"{kind}: {shown}")
            for kind, shown in find_keys(text).items()]


def _ask(anon, url: str) -> tuple[str, str] | None:
    """(title, proof) if an AI service at this address answers a stranger. The one POST is
    MCP's opening message: it asks the server for its name and runs nothing."""
    try:
        path = httpx.URL(url).path
        if path in _AI:
            response, proof, title = anon.get(url), _AI[path], AI_TITLE
        else:
            response = anon.request("POST", url, json=_MCP_HELLO, headers={
                "accept": "application/json, text/event-stream"})
            proof, title = _MCP_REPLY, MCP_TITLE
    except (httpx.HTTPError, ScopeError):
        anon.untested += 1
        return None
    match = proof.search(response.text) if response.status_code == 200 else None
    return (title, re.sub(r"\s+", " ", match.group(0))[:120]) if match else None


def _framework_findings(host: str, url: str, text: str) -> list[Finding]:
    own = rf"""(?:src|href)=["'](?:https?://{re.escape(host)}(?::\d+)?)?/(?!/)[^"']{{0,100}}?"""
    found = []
    if match := re.search(own + r"@vite/client", text):
        found.append(Finding("framework", "medium", DEV_TITLE, url,
                             "The site runs Vite's development server, which is not built to face "
                             "the internet. Attackers have used it to read files.", match.group(0)))
    for name, (product, marker) in _FRAMEWORKS.items():
        if (info := product_info(product)) and (match := re.search(own + marker, text)):
            found.append(Finding(
                "framework", "info", f"{FRAMEWORK_TITLE}: {name}", url,
                f"The site uses {name}. {info['count']} of its bugs are on CISA's list of "
                f"vulnerabilities used in real attacks (latest added {info['latest']}). The page "
                "does not show whether yours is patched, so check that it is up to date.",
                match.group(0)))
    return found


def leaks_check(client, base_url: str, pages, scripts: dict[str, str]) -> list[Finding]:
    """`pages` are (url, response) pairs; `scripts` maps each script's URL to its text."""
    findings = []
    texts = {url: response.text for url, response in pages} | scripts
    for url, text in texts.items():
        findings += _key_findings(url, text)
    anon = client.without_session()
    for path in (*_AI, *_MCP_PATHS):
        url = urljoin(base_url, path)
        if answer := _ask(anon, url):
            title, proof = answer
            findings.append(Finding("leaks", "high" if title == AI_TITLE else "medium", title, url, {
                AI_TITLE: "Anyone can list the models here, and probably run them on your "
                          "computer or your bill. Bots scan for this address.",
                MCP_TITLE: "An MCP server gives AI agents tools and data. This one starts a "
                           "conversation with any stranger. Fine if it is meant to be public.",
            }[title], proof))
    client.untested += anon.untested
    seen = set()
    for url, response in pages:
        for f in _framework_findings(client.scope.host, url, response.text):
            if f.title not in seen:  # one per site, not one per page
                seen.add(f.title)
                findings.append(f)
    return findings


def leak_verdict(client, finding: Finding, fix: str) -> str:
    """Look again as a stranger. Always settles it: a page with a live key in it must
    never be handed to an AI model to judge."""
    anon = client.without_session()
    if finding.title == KEY_TITLE:
        try:
            text = anon.get(finding.url).text
        except (httpx.HTTPError, ScopeError) as exc:
            return f"INCONCLUSIVE: could not fetch the file again ({exc})"
        if finding.evidence not in [f.evidence for f in _key_findings(finding.url, text)]:
            return ("INCONCLUSIVE: the key was not there for a visitor who is not logged in. Check "
                    "who can open this page.")
        return f"CONFIRMED (checked in code): the key is there for any visitor. Fix: {fix}."
    answer = _ask(anon, finding.url)
    if not answer or answer[0] != finding.title:
        return "INCONCLUSIVE: it did not answer a stranger the second time."
    return f"CONFIRMED (checked in code): it answered a stranger again. Fix: {fix}."
