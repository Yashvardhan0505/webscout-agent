"""Look for files and folders the site should not be giving to everyone.

Meant to run before any login, so a hit is open to anyone. The status code is not
trusted: many sites answer 200 with their home page for a file that does not
exist, so each file must also contain text only the real one would have. That
text is the evidence, and it never includes a password or key from the file.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from .errors import ScopeError
from .findings import Finding

_CONFIG = ("high", "Exposed config or password file", "Anyone can read the site's settings, "
           "which often hold passwords.")
_KEY = ("high", "Exposed private key", "Anyone can download this key and act as its owner.")
_GIT = ("high", "Exposed Git folder", "Anyone can rebuild the site's source code and its "
        "history from this folder.")
_DEBUG = ("low", "Exposed debug or status page", "This page tells an attacker how the server "
          "is set up or used.")
_AI_CONFIG = ("high", "Exposed AI tool config", "Anyone can read this AI coding tool's settings, "
              "which often hold keys and list the systems it can reach.")
_ACTUATOR = ("high", "Exposed Spring Boot admin pages", "Anyone can reach pages that can reveal the "
             "server's settings or a copy of its memory, passwords included.")
_LISTING = ("medium", "Open folder listing", "Anyone can see and open the files in this folder.")

_ENV = re.compile(r"^(?:export )?[A-Z][A-Z0-9_]*(?:KEY|SECRET|PASSWORD|TOKEN|DATABASE_URL)=", re.M)
_MCP = re.compile(r'"(?:mcpServers|servers)"\s*:\s*\{')
_PHP = re.compile(r"\A\s*<\?php")  # source code: a server that ran the file would not show this

# commonly exposed files: path -> (kind, text that proves it is the real file)
# shortcut: small text files only; database dumps and archives need a size cap first
_FILES = {
    ".env": (_CONFIG, _ENV),
    ".env.bak": (_CONFIG, _ENV),
    "config.php.bak": (_CONFIG, _PHP),
    "config.inc.php.bak": (_CONFIG, _PHP),
    "config/config.inc.php.bak": (_CONFIG, _PHP),
    "wp-config.php.bak": (_CONFIG, _PHP),
    "wp-config.php~": (_CONFIG, _PHP),
    ".aws/credentials": (_CONFIG, re.compile(r"^aws_access_key_id", re.M)),
    # an npm token; a ${VARIABLE} in its place gives nothing away
    ".npmrc": (_CONFIG, re.compile(r"^[ \t]*(?://[^\s=@]+:)?_authToken[ \t]*=(?=[ \t]*[^\s$])", re.M)),
    ".git/HEAD": (_GIT, re.compile(r"\Aref: refs/heads/")),
    "id_rsa": (_KEY, re.compile(r"\A-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    "phpinfo.php": (_DEBUG, re.compile(r"phpinfo\(\)</title>")),
    "server-status": (_DEBUG, re.compile(r"<title>Apache Status</title>")),
    ".env.local": (_CONFIG, _ENV),
    ".env.production": (_CONFIG, _ENV),
    # AI coding tools keep keys in these; bots ask for them by name (isc.sans.edu/diary/33150)
    ".mcp.json": (_AI_CONFIG, _MCP),
    ".cursor/mcp.json": (_AI_CONFIG, _MCP),
    ".claude/mcp.json": (_AI_CONFIG, _MCP),
    ".vscode/mcp.json": (_AI_CONFIG, _MCP),
    ".claude/settings.local.json": (_AI_CONFIG, re.compile(r'\A\s*\{\s*"(?:permissions|env|hooks)"\s*:')),
    ".claude/.credentials.json": (_AI_CONFIG, re.compile(r'"claudeAiOauth"\s*:')),
    # Spring Boot. heapdump is a copy of the memory: seen in the index, never downloaded
    "actuator": (_ACTUATOR, re.compile(r'"(?:heapdump|env)"\s*:\s*\{\s*"href"')),
    "metrics": (_DEBUG, re.compile(r"^# HELP \w+", re.M)),
}
# shortcut: Django and Rails only, they say so on any missing page; others need a real crash
_ERROR_PAGE = re.compile(r"because you have\s+<code>DEBUG = True</code>|<code>Rails\.root: ")
_FOLDERS = ("backup/", "backups/", "logs/", "uploads/")
_LISTING_TITLE = re.compile(
    r"<title>\s*(?:index of|listing directory|directory listing for) /[^<]*", re.IGNORECASE
)


def exposure_check(client, base_url: str, *, max_hidden: int = 10) -> list[Finding]:
    robots = client.get(urljoin(base_url, "/robots.txt"))  # an error here means the site is down
    # robots.txt asks search engines to stay away, which also points at private folders
    hidden = [] if robots.status_code != 200 else [
        p for p in re.findall(r"^\s*disallow:\s*(/[^\s#*$]+)\s*(?:#.*)?$", robots.text,
                              re.IGNORECASE | re.MULTILINE)
    ][:max_hidden]
    wanted = {urljoin(base_url, path): rule for path, rule in _FILES.items()}
    for folder in (*hidden, *_FOLDERS):
        wanted.setdefault(urljoin(base_url, folder), (_LISTING, _LISTING_TITLE))

    findings = []
    for url, ((severity, title, detail), proof) in wanted.items():
        if not client.scope.in_scope(url) or client.is_risky(url):
            continue
        try:
            response = client.get(url)
        except (httpx.HTTPError, ScopeError):
            client.untested += 1
            continue
        match = proof.search(response.text) if response.status_code == 200 else None
        if match:
            evidence = re.sub(r"\s+", " ", match.group(0)).strip()
            findings.append(Finding("exposure", severity, title, url, detail, evidence))
    return findings


def error_page_check(client, base_url: str) -> list[Finding]:
    """Ask for a page that does not exist: a site left in development mode answers with
    details of its own code."""
    url = urljoin(base_url, "/webscout-no-such-page")
    try:
        response = client.get(url)
    except (httpx.HTTPError, ScopeError):
        client.untested += 1
        return []
    # an error status, so a normal page that only writes about this setting is not a hit
    match = _ERROR_PAGE.search(response.text) if response.status_code >= 400 else None
    return [Finding("exposure", "medium", "Detailed error pages shown to everyone", url,
                    "The site runs in development mode, so its error pages describe its code and "
                    "settings to anyone.",
                    re.sub(r"\s+", " ", match.group(0)).strip())] if match else []
