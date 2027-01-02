"""The result in plain words, for an owner who is not technical: one verdict and the few
fixes that matter most. Fixed text of ours, so it costs nothing and needs no AI.

It never says a site is safe: a scan can only say what it found and what it could not check.
"""
from __future__ import annotations

from .findings import SEVERITIES
from .fixes import fix_hint

FIX_FIRST = "Fix these first"
NOT_ALL_CHECKED = "Couldn't check everything"
NOTHING_SERIOUS = "No serious problems found"

_DEV, _HOST = "your web developer", "your web developer or hosting company"
_SQL = ("Someone could read or change your database, including customer details and orders.",
        "Fix the page so that what visitors type can never become a database command.", _DEV)
_SCRIPT = ("Someone could run their own code in a visitor's browser, for example to steal a login or "
           "show a fake payment form.",
           "Make the page show what visitors type as plain text.", _DEV)
_RUN = ("Someone could run their own commands on your server and take over the site.",
        "Fix this page before anything else, and take it offline until then if you can.", _DEV)
_PRIVATE = ("Pages meant for logged-in people can be opened by someone who should not see them.",
            "Check who is asking before showing any private page or order.", _DEV)
_COOKIE = ("Someone could take over a customer's login.",
           "Tighten the settings of the login cookie.", _DEV)
_CORS = ("Another website could read information from yours.",
         "Allow only the websites you trust to read from yours.", _DEV)

CHECKLIST_TITLE = "Check these yourself"
CHECKLIST_INTRO = ("WebScout cannot judge your site's own rules. Ask your web developer each question "
                   "that fits your site. Every answer should be yes.")
# (question, what to do if the answer is no)
CHECKLIST = (
    ("Does your server work out the final price itself?",
     "Look up prices on the server and ignore any price the browser sends."),
    ("Does your server confirm each payment with the payment company before accepting an order?",
     "Ask the payment company directly. Do not rely on a message from the browser."),
    ("Does your server check quantities and how often a coupon is used?",
     "Set limits on the server, and refuse anything outside them."),
    ("Is every new account an ordinary one, whatever the sign-up form sends?",
     "Set the role on the server, and let only an admin change it."),
    ("Is there a limit on wrong passwords and login codes for each account?",
     "Slow down or pause logins after a few wrong tries."),
    ("Do login codes and password reset links expire soon and work only once?",
     "Make them random, short-lived and useless after the first use."),
    ("Are uploaded files limited to the types you need, and stored where they cannot run?",
     "Check the type on the server and keep uploads away from the site's code."),
    ("If your site uses Supabase or Firebase, does every table and view have access rules?",
     "Turn the rules on for every table, make views follow them too, and test them with two ordinary accounts."),
    ("If your site has an AI assistant, can it reach only what the current user may see?",
     "Check permissions in code. Instructions to the AI are not enough."),
    ("Can each customer open only their own orders, files and messages?",
     "Check on the server who owns each item before showing or changing it."),
    ("If people sign in with Google or a similar service, does your server verify the reply?",
     "Use the service's official library, and never trust a name or email the browser sends."),
    ("If your site opens web addresses that people give it, are private addresses blocked?",
     "Allow only the sites you need, and refuse addresses inside your own network."),
    ("Are the packages your site is built with checked for known security problems?",
     "Turn on automatic alerts, such as GitHub's Dependabot, and install the updates."),
    ("Does your server fully check every login token, including company sign-in (SAML)?",
     "Use a well-known library, fix the signing method it accepts, and refuse anything unsigned."),
    ("Are very long and look-alike usernames refused at sign-up?",
     "Set a length limit, and turn names into one standard form before saving or comparing them."),
    ("Are reset links and login tokens made with a secure random generator?",
     "Use the one meant for security, such as crypto.randomUUID(), and never Math.random()."),
    ("Do your limits still hold when someone fakes their IP address?",
     "Believe the X-Forwarded-For header only when your own proxy set it."),
)

PREVENT_TITLE = "Attacks to prevent"
PREVENT_INTRO = ("WebScout does not test for these. Testing some of them could slow your site down or "
                 "disturb visitors, and others are only visible in the code. This is how to prevent them. "
                 "A code scanner such as GitHub's CodeQL can find some of them in your source code.")
# (attack, how to prevent it)
PREVENT = (
    ("Traffic floods, such as HTTP/2 Rapid Reset",
     "Use a host or CDN with flood protection, and keep the web server updated."),
    ("Text that makes a search pattern run for minutes (ReDoS)",
     "Limit how long input can be, and avoid patterns with a repeat inside a repeat."),
    ("Request smuggling",
     "Keep the proxy and the web server updated, and refuse requests that state their length in two ways."),
    ("Timing attacks",
     "Compare keys and tokens with your language's constant-time function, not ==."),
    ("Padding oracle attacks on encryption",
     "Use a well-known library with AES-GCM, and give the same error for every failure."),
    ("Prototype pollution in JavaScript",
     "Refuse the keys __proto__, constructor and prototype in input, and keep packages updated."),
    ("Many tries hidden in one GraphQL request (aliases)",
     "Limit aliases and query depth, and count every login try inside a request."),
    ("Files read through uploaded XML (XXE)",
     "Turn off external entities and DTDs in your XML reader."),
)

# finding title -> (what could happen, what to do, who can do it)
_PLAIN = {
    "SQL injection (error-based)": _SQL,
    "SQL injection (error-based, form)": _SQL,
    "SQL injection (boolean-based)": _SQL,
    "SQL injection (error-based, login)": _SQL,
    "SQL injection (login authentication bypass)": (
        "Someone could log in without a password, possibly as you.",
        "Fix the login so that what people type can never become a database command.", _DEV),
    "Reflected cross-site scripting (XSS)": _SCRIPT,
    "Reflected XSS (HTML attribute)": _SCRIPT,
    "Reflected XSS (inside JavaScript)": _SCRIPT,
    "Stored cross-site scripting (XSS)": _SCRIPT,
    "Server-side template injection": _RUN,
    "OS command injection": _RUN,
    "Remote file inclusion (code execution)": _RUN,
    "Path traversal / file inclusion": (
        "Someone could read private files on your server, such as passwords.",
        "Let this page open only files from a fixed list.", _DEV),
    "Broken access control (missing authentication)": _PRIVATE,
    "Private page open to everyone": (
        "A page you said is private can be opened by anyone.",
        "Ask for a login before showing it, and check whose page it is.", _DEV),
    "Page with an id opens without a login": (
        "Anyone can open this kind of page.",
        "Check that it is meant to be public.", _DEV),
    "Broken access control (IDOR)": (
        "One customer could open another customer's information.",
        "Check that each order or account belongs to the person asking for it.", _DEV),
    "Session fixation (session id not changed at login)": _COOKIE,
    "Session cookie readable by scripts": _COOKIE,
    "Session cookie allowed over plain HTTP": _COOKIE,
    "Session cookie sent on cross-site requests (SameSite=None)": (
        "Another website could act on yours as a logged-in customer.",
        "Tighten the settings of the login cookie.", _DEV),
    "Cookie has no SameSite setting": (
        "Another website could make a visitor's browser use your site without them noticing.",
        "Add the missing cookie setting.", _DEV),
    "Form without a CSRF token": (
        "Another website may be able to send this form as a logged-in customer.",
        "Add a secret token to each form that changes something.", _DEV),
    "Permissive CORS policy (any origin reflected)": _CORS,
    "CORS allows any origin with credentials": _CORS,
    "WebSocket hijacking (session accepted from any website)": (
        "Another website could use your site's live connection as one of your customers.",
        "Accept live connections only from your own site.", _DEV),
    "WebSocket accepts connections from any website": (
        "Any website can connect to your site's live updates.",
        "Accept live connections only from your own site, unless the data is public.", _DEV),
    "Web cache poisoning (X-Forwarded-Host)": (
        "One person could change the links or code that all your visitors get.",
        "Use a fixed address for your site's own links, then clear the cache.", _HOST),
    "Open redirect": (
        "Someone could send your customers a link that starts with your address but opens a fake site.",
        "Let this link lead only to pages on your own site.", _DEV),
    "Secret key in public page or script": (
        "A secret key is visible to anyone, who could use that service in your name or on your bill.",
        "Cancel the key today and make a new one, then keep it out of the website's code.", _DEV),
    "Exposed config or password file": (
        "Anyone can open a file that may hold your passwords.",
        "Delete the file from the website, then change every password in it.", _HOST),
    "Exposed private key": (
        "Anyone can download a private key that may open your server.",
        "Delete the file and replace the key. Treat it as stolen.", _HOST),
    "Exposed Git folder": (
        "Anyone may be able to download your site's code, and any passwords in it.",
        "Block this folder, then change any password that was ever in the code.", _HOST),
    "Exposed AI tool config": (
        "Anyone can open the settings of an AI coding tool, which often hold keys.",
        "Delete the file from the website and replace every key in it.", _DEV),
    "Exposed Spring Boot admin pages": (
        "Anyone can open admin pages that may reveal your passwords.",
        "Turn these pages off for the public.", _DEV),
    "Exposed debug or status page": (
        "Anyone can open a page meant only for whoever runs the server.",
        "Remove the page, or put it behind a login.", _HOST),
    "Detailed error pages shown to everyone": (
        "When something goes wrong, the site shows strangers how it is built.",
        "Turn off development mode on the live site.", _DEV),
    "Open folder listing": (
        "Anyone can browse a list of your files, and may find private ones.",
        "Turn off folder listing.", _HOST),
    "AI model endpoint open to anyone": (
        "Strangers could use your AI model, possibly on your bill.",
        "Put it behind a key or a login.", _DEV),
    "MCP server answers without a login": (
        "Strangers' AI tools can connect to yours.",
        "Require a login, unless it is meant to be public.", _DEV),
    "Development server open to the public": (
        "The site is running in a mode meant only for building it, which attackers look for.",
        "Publish the finished version of the site instead.", _DEV),
    "Software with known-exploited vulnerabilities": (
        "The site says it uses software that attackers have broken into before.",
        "Check the version and update it if it is old.", _HOST),
    "Server version disclosed": (
        "The site tells attackers exactly which server software it runs.",
        "Hide the version number.", _HOST),
    "Missing Content-Security-Policy": (
        "If someone sneaks code into a page, the browser will not stop it.",
        "Add a list of the places your site may load code from, and test it first.", _DEV),
    "Weak Content-Security-Policy": (
        "The rule meant to stop sneaked-in code is too loose to help.",
        "Tighten the list of places your site may load code from.", _DEV),
    "Missing X-Content-Type-Options: nosniff": (
        "A browser could mistake an uploaded file for code and run it.",
        "Add one missing safety setting.", _HOST),
    "Missing Referrer-Policy": (
        "Other websites can see which of your pages a visitor came from.",
        "Add one missing privacy setting.", _HOST),
    "Missing Strict-Transport-Security (HSTS)": (
        "On public Wi-Fi, someone could push a visitor to an unprotected copy of your site.",
        "Tell browsers to always use the secure (https) address.", _HOST),
    "No clickjacking protection": (
        "Another website could hide yours under a fake button and trick people into clicking.",
        "Stop other websites from showing yours inside theirs.", _HOST),
}


def plain(title: str) -> tuple[str, str, str]:
    if title.startswith("Framework that attackers target: "):
        name = title.split(": ", 1)[1]
        return (f"The site uses {name}, which attackers look for.",
                f"Make sure {name} and its plugins are up to date.", _DEV)
    return _PLAIN.get(title) or (title, fix_hint(title), _DEV)  # another scanner's finding


def _open(engagement) -> list:
    """Everything but what a fresh look in code cleared. An AI's "false alarm" stays: it
    sometimes dismisses a real problem."""
    return [a for a in engagement.assessments
            if not a.verdict.startswith("FALSE ALARM (checked in code)")]


def verdict(engagement) -> tuple[str, str]:
    """(headline, what it means)."""
    serious = any(a.finding.severity in ("critical", "high") for a in _open(engagement))
    gaps = bool(engagement.untested()) or any(o.status != "done" for o in engagement.objectives)
    if serious:
        headline = FIX_FIRST
        text = "We found at least one serious problem."
        if gaps:
            text += " Some parts could not be checked, so there may be more."
    elif gaps:
        headline = NOT_ALL_CHECKED
        text = ("We found nothing serious in what we could check, but some parts were skipped or did "
                "not answer. This is not a clean result.")
    else:
        headline = NOTHING_SERIOUS
        text = "Everything we were asked to check ran. This does not prove the site is safe."
    if engagement.attack_checks_off:
        text += " Some attack-style checks were off, so problems like SQL injection could be missed."
    return headline, text


def top_fixes(engagement, limit: int = 3) -> list[tuple[str, str, str]]:
    """The most serious problems first, each said once however many pages have it."""
    ranked = sorted((a for a in _open(engagement) if a.finding.severity in SEVERITIES[1:]),
                    key=lambda a: (-SEVERITIES.index(a.finding.severity),
                                   not a.verdict.startswith("CONFIRMED")))
    return list(dict.fromkeys(plain(a.finding.title) for a in ranked))[:limit]


def fixes_heading(headline: str) -> str:
    return "Your top fixes" if headline == FIX_FIRST else "Worth improving"
