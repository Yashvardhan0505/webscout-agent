"""Turn confirmed findings into a fix a developer can review and open as a PR.

WebScout only writes fixes with a safe, generic remedy: the missing security
headers. For everything else (XSS, SQL injection, ...) the right fix depends on
the app's own code, so it refuses to guess and says what the developer must do.
It never edits a live server and never merges; `fix` writes files and prints the
git/PR commands, leaving the push to you.
"""
from __future__ import annotations

from .agent import rank
from .findings import DOUBT

# header finding title -> (header, conservative default value)
_HEADERS = {
    "Missing Content-Security-Policy": ("Content-Security-Policy", "default-src 'self'"),
    "Missing X-Content-Type-Options: nosniff": ("X-Content-Type-Options", "nosniff"),
    "Missing Referrer-Policy": ("Referrer-Policy", "no-referrer"),
    "No clickjacking protection": ("X-Frame-Options", "DENY"),
    "Missing Strict-Transport-Security (HSTS)": (
        "Strict-Transport-Security", "max-age=86400"),
}
# only these can be set from a <meta> tag on a static host
_META = {"Content-Security-Policy", "Referrer-Policy"}

_GUIDANCE = {
    "Server version disclosed":
        "a setting in the main server config, not the site's repo (Apache: `ServerTokens Prod`, "
        "nginx: `server_tokens off`)",
    "Reflected cross-site scripting (XSS)":
        "escape this input where it is output (use your framework's auto-escaping)",
    "SQL injection (error-based)":
        "use a parameterised query / prepared statement for this input",
    "SQL injection (boolean-based)":
        "use a parameterised query / prepared statement for this input",
}

FILENAME = {"apache": ".htaccess", "nginx": "webscout-headers.conf", "static": "webscout-headers.html"}

APPLY = {
    "apache": "Takes effect when deployed, if mod_headers is on and AllowOverride permits it.",
    "nginx": "Does nothing by itself: `include` this file in the site's server block.",
    "static": "Does nothing by itself: copy the tags into the <head> of every page.",
}


def _render(server: str, headers: list[tuple[str, str]]) -> str:
    if server == "apache":
        body = "\n".join(f'    Header always set {h} "{v}"' for h, v in headers)
        # without the IfModule, a server that lacks mod_headers answers 500 to every page
        return ("# Added by WebScout. Review and tune before deploying.\n"
                f"<IfModule mod_headers.c>\n{body}\n</IfModule>")
    if server == "nginx":
        body = "\n".join(f'add_header {h} "{v}" always;' for h, v in headers)
        return f"# Added by WebScout. Review and tune before deploying.\n{body}"
    tags = []
    for h, v in headers:
        if h == "Referrer-Policy":
            tags.append(f'<meta name="referrer" content="{v}">')
        else:
            tags.append(f'<meta http-equiv="{h}" content="{v}">')
    return "<!-- Added by WebScout, inside <head>. Review and tune before deploying. -->\n" + \
        "\n".join(tags)


def propose_fixes(findings, server: str) -> tuple[dict[str, str], list[str]]:
    """Return ({filename: content}, [reason for each finding not fixed])."""
    headers: list[tuple[str, str]] = []
    notes: list[str] = []
    seen: set[str] = set()
    for f in rank(findings):
        if f.title in seen:
            continue
        seen.add(f.title)
        if f.detail.startswith(DOUBT):
            notes.append(f"{f.title}: judged a false alarm. Check by hand before fixing it.")
            continue
        if f.title in _HEADERS:
            header, value = _HEADERS[f.title]
            if server == "static" and header not in _META:
                notes.append(f"{f.title}: needs a real HTTP header, which a static host "
                             "cannot set from the page.")
            else:
                headers.append((header, value))
        else:
            why = _GUIDANCE.get(f.title, "needs a person to look at it")
            notes.append(f"{f.title}: {why}.")
    files = {FILENAME[server]: _render(server, headers)} if headers else {}
    return files, notes
