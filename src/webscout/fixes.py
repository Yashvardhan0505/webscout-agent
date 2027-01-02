"""Turn confirmed findings into a fix a developer can review and open as a PR.

WebScout only writes fixes with a safe, generic remedy: the missing security
headers. For everything else (XSS, SQL injection, ...) the right fix depends on
the app's own code, so it refuses to guess and says what the developer must do.
It never edits a live server and never merges; `fix` writes files and prints the
git/PR commands, leaving the push to you.
"""
from __future__ import annotations

import json
from pathlib import Path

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

GUIDANCE = {
    "Exposed config or password file":
        "delete it from the web folder, then change every password and key in it",
    "Exposed private key":
        "delete it from the web folder and replace the key: treat it as stolen",
    "Exposed AI tool config":
        "delete it from the web folder, keep it out of your deploys, and replace every key in it",
    "Exposed Spring Boot admin pages":
        "expose only `health` (management.endpoints.web.exposure.include=health) and require a login",
    "Secret key in public page or script":
        "cancel this key now and make a new one; then call that service from your server, never "
        "from code the browser downloads",
    "AI model endpoint open to anyone":
        "require a key or login, or let only your own server reach it",
    "MCP server answers without a login":
        "require authorization on the MCP server, unless every tool on it is meant to be public",
    "Development server open to the public":
        "deploy the built site (`vite build`) instead of the development server",
    **{f"Framework that attackers target: {name}": "update it and its plugins to the latest release"
       for name in ("Next.js", "WordPress", "Drupal", "Laravel Livewire")},
    "Exposed Git folder":
        "stop the server from serving `.git`, then change any password in the history",
    "Exposed debug or status page":
        "delete it or require a login",
    "Detailed error pages shown to everyone":
        "turn development mode off on the live site (Django: `DEBUG = False`; Rails: "
        "`RAILS_ENV=production`) and show a plain error page",
    "Session cookie readable by scripts":
        "add the HttpOnly flag when you set this cookie",
    "Session cookie allowed over plain HTTP":
        "add the Secure flag, and serve the site over HTTPS only",
    "Cookie has no SameSite setting":
        "set SameSite=Lax (or Strict) when you set this cookie",
    "Form without a CSRF token":
        "put a secret, per-session token in every form that changes something and check it on the server, "
        "and set the session cookie SameSite=Lax or Strict",
    "Open redirect":
        "only redirect to a fixed list of your own paths, never to a whole URL from the request",
    "Permissive CORS policy (any origin reflected)":
        "reflect only an allow-list of trusted origins into Access-Control-Allow-Origin, never "
        "the request's Origin, and don't send Access-Control-Allow-Credentials to an untrusted one",
    "CORS allows any origin with credentials":
        "never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials; "
        "name the specific trusted origins instead",
    "WebSocket hijacking (session accepted from any website)":
        "compare the Origin header with a fixed list of your own sites before accepting the connection, "
        "and set the session cookie SameSite=Lax or Strict",
    "WebSocket accepts connections from any website":
        "compare the Origin header with a fixed list of your own sites before accepting the connection, "
        "unless the data is meant to be public",
    "Web cache poisoning (X-Forwarded-Host)":
        "build links from a fixed site address, never from X-Forwarded-Host, and have the proxy drop or "
        "overwrite that header; then clear the cache",
    "Server-side template injection":
        "never render user input as a template; pass it as data to a fixed template and keep "
        "the template engine in a sandbox",
    "Session fixation (session id not changed at login)":
        "issue a fresh session id on login (and on any privilege change); never keep the "
        "pre-login session id after the user authenticates",
    "Session cookie sent on cross-site requests (SameSite=None)":
        "set the session cookie SameSite=Lax or Strict so the browser does not send it on "
        "cross-site requests; keep SameSite=None only with a CSRF token on every "
        "state-changing request",
    "Open folder listing":
        "turn listings off (Apache: `Options -Indexes`) and move private files out of the web folder",
    "Server version disclosed":
        "a setting in the main server config, not the site's repo (Apache: `ServerTokens Prod`, "
        "nginx: `server_tokens off`)",
    "Weak Content-Security-Policy":
        "limit script-src to your own files, and replace 'unsafe-inline' with a nonce or hash",
    "Stored cross-site scripting (XSS)":
        "escape saved text where it is output (use your framework's auto-escaping)",
    "SQL injection (error-based, form)":
        "use a parameterised query / prepared statement for this input",
    "Reflected cross-site scripting (XSS)":
        "escape this input where it is output (use your framework's auto-escaping)",
    "SQL injection (error-based)":
        "use a parameterised query / prepared statement for this input",
    "Path traversal / file inclusion":
        "never build a file path from user input; map it to a fixed allow-list of names",
    "OS command injection":
        "never pass user input to a shell; call the program directly with an argument list "
        "and validate the input against an allow-list",
    "Remote file inclusion (code execution)":
        "never pass user input to include/require or a file API; map it to a fixed allow-list "
        "of names and turn off remote URL inclusion (allow_url_include=Off)",
    "Reflected XSS (inside JavaScript)":
        "keep user input out of inline script: put it in a data attribute, or write it with a JSON "
        "encoder that also escapes < and quotes",
    "Reflected XSS (HTML attribute)":
        "escape the value for the HTML-attribute context (quotes included), or keep user "
        "input out of attributes; a template engine's auto-escaping does this",
    "Broken access control (missing authentication)":
        "require a valid session on this route (check it in middleware, not per-handler) "
        "and return 401/redirect to login when it is missing",
    "Private page open to everyone":
        "require a login on this address and everything below it, and check that the page belongs "
        "to the person asking",
    "Page with an id opens without a login":
        "nothing, if it is meant to be public; otherwise require a login",
    "Broken access control (IDOR)":
        "check every object against the logged-in user before returning it; derive the "
        "owner from the session, never from an id the client supplies",
    "Software with known-exploited vulnerabilities":
        "update the component to a current, patched release, and stop the Server / "
        "X-Powered-By header from revealing its version",
    "SQL injection (boolean-based)":
        "use a parameterised query / prepared statement for this input",
    "SQL injection (login authentication bypass)":
        "use a parameterised query / prepared statement for the login lookup",
    "SQL injection (error-based, login)":
        "use a parameterised query / prepared statement for the login lookup",
}


def fix_hint(title: str) -> str:
    """One-line remediation for a finding title - for the report and JSON output.
    Headers get their concrete value; everything else falls back to GUIDANCE."""
    if title in _HEADERS:
        header, value = _HEADERS[title]
        return f"set the {header} header (e.g. {value})"
    return GUIDANCE.get(title, "needs a person to look at it")


def fix_config(title: str) -> str | None:
    """Paste-ready server config for a missing-header finding (nginx + Apache),
    or None when the fix is code rather than configuration."""
    if title not in _HEADERS:
        return None
    header, value = _HEADERS[title]
    return (f'nginx:   add_header {header} "{value}" always;\n'
            f'Apache:  Header always set {header} "{value}"')

FILENAME = {
    "apache": ".htaccess",
    "nginx": "webscout-headers.conf",
    "static": "webscout-headers.html",
    "netlify": "_headers",
    "cloudflare": "_headers",
    "vercel": "vercel.json",
}

APPLY = {
    "apache": "Takes effect when deployed, if mod_headers is on and AllowOverride permits it.",
    "nginx": "Does nothing by itself: `include` this file in the site's server block.",
    "static": "Does nothing by itself: copy the tags into the <head> of every page.",
    "netlify": "Put this `_headers` file in your publish directory; Netlify applies it on deploy.",
    "cloudflare": "Put this `_headers` file in your build output; Cloudflare Pages applies it on deploy.",
    "vercel": "Vercel applies the `headers` from vercel.json on the next deploy.",
}

# platform marker files, most specific first, for detecting the stack from a repo
_MARKERS = [
    ("vercel.json", "vercel"),
    ("netlify.toml", "netlify"),
    ("wrangler.toml", "cloudflare"),
    ("nginx.conf", "nginx"),
    (".htaccess", "apache"),
]


def detect_stack(repo: str) -> str | None:
    """Guess the hosting platform from marker files in the repo, so `fix` can pick
    the right format without being told. Returns a server name or None."""
    root = Path(repo)
    for name, server in _MARKERS:
        if (root / name).exists():
            return server
    return None


def _render(server: str, headers: list[tuple[str, str]]) -> str:
    if server == "apache":
        body = "\n".join(f'    Header always set {h} "{v}"' for h, v in headers)
        # without the IfModule, a server that lacks mod_headers answers 500 to every page
        return ("# Added by WebScout. Review and tune before deploying.\n"
                f"<IfModule mod_headers.c>\n{body}\n</IfModule>")
    if server == "nginx":
        body = "\n".join(f'add_header {h} "{v}" always;' for h, v in headers)
        return f"# Added by WebScout. Review and tune before deploying.\n{body}"
    if server in ("netlify", "cloudflare"):  # both read the same _headers format
        body = "\n".join(f"  {h}: {v}" for h, v in headers)
        return f"# Added by WebScout. Review and tune before deploying.\n/*\n{body}"
    if server == "vercel":
        rules = [{"key": h, "value": v} for h, v in headers]
        return json.dumps({"headers": [{"source": "/(.*)", "headers": rules}]}, indent=2)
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
            why = GUIDANCE.get(f.title, "needs a person to look at it")
            notes.append(f"{f.title}: {why}.")
    files = {FILENAME[server]: _render(server, headers)} if headers else {}
    return files, notes
