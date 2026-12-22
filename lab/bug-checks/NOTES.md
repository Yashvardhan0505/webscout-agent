# Measuring the new checks

Each check gets an answer key, written before the check is built, from looking
at the sites directly (and at DVWA's files on disk). Found = WebScout reported
it. False alarm = WebScout reported something that is not a real exposure.

## 1. Exposed files

Counted only if anyone can open it without logging in.

| # | Site | What is exposed | Why it matters |
|---|---|---|---|
| 1 | DVWA | `config/config.inc.php.bak` | database settings and password |
| 2 | DVWA | `config/config.inc.php.dist` | the same settings, as a template |
| 3 | DVWA | `database/*.sql`, `sqli.db.dist` | database layout and sample data |
| 4 | DVWA | `php.ini` | server settings |
| 5 | Juice Shop | `/ftp` folder listing | private documents and backups |
| 6 | Juice Shop | `/encryptionkeys` folder listing | keys |
| 7 | Juice Shop | `/support/logs` folder listing | access logs |
| 8 | Juice Shop | `/metrics` | internal usage numbers |

Not counted: Juice Shop's `/.well-known` listing (meant to be public), and
DVWA's `phpinfo.php` (asks for a login).

Traps: Juice Shop answers 200 with its home page for files that do not exist.
DVWA answers 200 with an empty page for the real `config.inc.php`.

Limit of this test: the key was known when the list of files to try was chosen.
The list uses commonly exposed names, but a site nobody has looked at first
would be a fairer test.

**Result: 3 of 8 found (1, 5, 8), 0 false alarms.** All three were confirmed again in code.

Missed, and why:
- 2, 3, 4: `.dist`, `.sql` and `php.ini` files are not on the list of files to try.
- 6, 7: `/encryptionkeys` and `/support/logs` are names nothing on the site
  points to in a place WebScout reads.

The list was not extended after seeing the misses. Adding these exact names would
raise the score here without making WebScout better on any other site.

## 2. Open redirects

A canary host is put in a redirect-looking parameter; a hit is reported only when
the server answers with a redirect whose destination is that canary. Two payloads:
`https://canary` and the protocol-relative `//canary`.

| # | Site / level | Real open redirect? | WebScout |
|---|---|---|---|
| 1 | DVWA low (no filter) | yes | found |
| 2 | DVWA medium (blocks `http://`) | yes, via `//canary` | found |
| 3 | DVWA high (must contain `info.php`) | no | correctly silent |
| 4 | DVWA impossible (numeric allow-list) | no | correctly silent |
| 5 | Juice Shop `/redirect?to=` | yes, but only via a known-domain bypass | not found |

**Result: 2 of 3 real open redirects found, 0 false alarms, 2 hardened levels
correctly left alone.** The protocol-relative payload is what catches level 2.

Juice Shop allows a redirect only if the address contains one of its own
domains, so both simple payloads are refused (406). Its real bug needs a payload
that hides the canary behind an allowed domain, which is site-specific; a generic
scanner should not guess it, so WebScout stays silent. Honest miss.

## 3. Cookie settings

Reads Set-Cookie headers. Flags a session-looking cookie with no HttpOnly (high),
a session cookie with no Secure on an HTTPS site (medium), and any cookie with no
SameSite (low). A cookie's value is never put in a finding.

| Site | Cookie | Verdict |
|---|---|---|
| DVWA | `PHPSESSID` (HttpOnly + SameSite) | correctly left alone |
| DVWA | `security` (no SameSite) | found: no SameSite (low) |
| Juice Shop | none set (uses a token in local storage) | nothing to check |

**Result: 1 real finding, 0 false alarms.** This is the weakest check on these two
labs: both set their session cookie well, so the high-value "readable by scripts"
case never fires here. The check still matters on sites that get it wrong, but
these labs barely exercise it. On an HTTP target the missing-Secure case is not
judged, because Secure can't be set there.

## Score

Before: "finding real bugs" 4/10 (XSS, SQL injection, headers only).
After: about 6/10. Three new GET-only checks that find real, proven instances:
exposed files, open redirects, cookie settings. Still GET-only (no login/checkout
POST bugs), and the practice sites are easy and were partly known in advance, so
this is a floor, not a ceiling.

## AI parameter-guessing: measured, not built

Idea: let the AI suggest parameters for the API endpoints whose parameter is not
written in the scripts, to widen what the XSS/SQL checks reach. Pass mark: the AI
must find a real bug that a plain list of common parameter names misses.

Measured on Juice Shop first (the baseline the AI had to beat): 51 endpoints, a
list of 16 common parameter names, 528 request-pairs.
- Real bugs found by the plain list: **none** (no SQL error).
- The only reflections were 7 JSON endpoints echoing `sort` into an
  `application/json` error body (`{"errors":["ws<x>test"]}`) with `nosniff` —
  not executable, so **not XSS**.

So the plain list finds nothing real here, and the AI has nothing to beat it on.
**Decision: not built.** The one injectable parameter (`products/search?q`) is
already found because it is written in the scripts.

**Bug found while measuring, and fixed:** the reflected-XSS check did not look at
the response content-type, so a payload echoed in a JSON body would have been
reported as XSS. It now reports only when the response is HTML. Latent before
(the endpoints it tested were HTML), but real. Test added. 185 tests pass.
