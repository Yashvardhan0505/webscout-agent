# WebScout Agent

An AI agent that checks **websites you own** for security problems, confirms each finding with evidence, explains the fix in plain language, and proposes the fix as a reviewable change you approve.

> **Status:** early development. This is a portfolio project.

## What makes it different: "Proof, not guesses"

Ordinary scanners raise many false alarms and miss issues that need a follow-up step. WebScout runs proven open-source scanners (OWASP ZAP, Nuclei) plus its own checks, then an AI agent **re-tests each finding safely and attaches evidence**, so it reports confirmed issues, not guesses, with the exact fix for the site's stack.

## Safety first

This is a defensive tool. It only runs against targets you own or have written permission to test.

- **Ownership check** before any scan (DNS record or a file on the site).
- **Scope lock:** every request is restricted to the verified target; off-site redirects are blocked.
- **Safe checks only:** no denial-of-service, no destructive tests.
- **Rate limiting** so a target is never overwhelmed.
- **Audit log** of every request.
- **Website content is treated as data, never as instructions** (prompt-injection defence).

See [SECURITY.md](SECURITY.md) for responsible use.

## How it works

```
verify ownership -> scope guard -> scanners (ZAP, Nuclei, own checks)
                                -> AI agent: dedupe, re-test with evidence, rank, explain
                                -> report + fix proposed as a pull request you approve
```

## Pre-flight checks on every scan

Learned from building the test lab, every scan is verified before its results are trusted:
1. target is up, 2. authenticated if it should be, 3. the scan actually completed,
4. the output was written, 5. the load stayed safe.

## The app

```bash
python -m webscout engage http://127.0.0.1:3000
```

Opens a terminal app that shows the rules and a plan. Nothing is sent until you type `/run`. It then maps the site, runs the checks and confirms each issue one by one. Ctrl+C pauses, `/run` continues, `/report file.md` saves the result. Add `--zap` for the ZAP baseline. A step that fails is listed in the report, so it never looks like a clean result.

### Logging in

To scan pages behind a login, add a **test account** to the rules file (see `roe.example.yaml`), put `WEBSCOUT_PASSWORD=...` in `.env`, and run `engage --roe roe.yaml`. While logged in:

- links that log out, delete, reset or change passwords are never opened, and you can list more under `avoid`
- the AI can only fetch pages the scan already found, and never sees the session cookie's value
- if the login fails or the session ends, the report says the scan is incomplete

It judges a link by the words in its URL, so use a test copy of the site if a plain link can change data. Login forms built by JavaScript don't work yet, and ZAP and Nuclei still run logged out.

## Finding real bugs: reflected XSS

Beyond missing headers, WebScout actively tests the inputs it finds for **reflected cross-site scripting**: it sends a harmless random marker into each search box and URL parameter and checks whether it comes back into the page uncleaned. Only safe GET requests, never a form that changes something.

On DVWA it finds the reflected-XSS bug at the "low" security level and reports nothing at "impossible", where the input is escaped. That gap is the point: it tells a broken page from a fixed one, with the exact URL and the reflected snippet as proof.

Reflected XSS runs under `engage` when `xss` is in the RoE `checks` list (it is by default).

It also tests those inputs for **SQL injection**, safely: a single quote that triggers a database error, or a `'1'='1'` / `'1'='2'` pair where the true condition reproduces the page and the false one changes it. No `UNION`, stacked queries, time delays or data-changing payloads. On DVWA it flags the SQL-injection page at "low" and stays silent at "impossible". Both active checks run under `engage` when `xss`/`sqli` are in the RoE `checks` (they are by default).

## Fix proposals

```bash
python -m webscout engage http://127.0.0.1:3000 --db scan.db
python -m webscout fix --db scan.db --repo ../my-site --server apache   # or nginx, static
```

Writes the missing security headers as a file in the site's repo and prints the commands to open a pull request. It never pushes, merges or touches a live server, and never overwrites a file. XSS and SQL injection depend on the app's code, so it says what to change instead of guessing. Issues judged a false alarm get no fix, but are listed for you to check by hand, because the AI sometimes dismisses a real one.

Only the Apache file works as soon as it is deployed (with `mod_headers` on and `AllowOverride` permitting it). The nginx file has to be included, and the static tags copied into each page. Check the Content-Security-Policy against your pages first, then scan again after deploying.

## AI verdicts

```bash
python -m webscout scan http://127.0.0.1:3000 --agent   # free: re-fetches evidence, no AI
pip install -e ".[live]"                      # once, for the Claude SDK
python -m webscout scan http://127.0.0.1:3000 --live    # Claude Haiku judges each finding
python -m webscout engage http://127.0.0.1:3000 --ollama qwen3:8b   # free: a model on your own PC
```

`--ollama` needs [Ollama](https://ollama.com) and a downloaded model that supports tools. Use one that thinks before it answers: `qwen3:8b` got 10 of 10 easy findings right with thinking and 3 of 10 without. On 23 harder ones from a real ZAP scan (15 real, 8 false), it confirmed 12 of the real ones and at most 1 false one in each of two rounds. The model sees only the start of a page, so on longer pages WebScout reports "inconclusive" instead of "false alarm": treat the AI as a way to sort findings into confirmed and check-by-hand ([results](lab/dvwa/ai-judgement/NOTES.md)). It fits an 8 GB graphics card. `--live` and `--ollama` work with both `scan` and `engage`.

`--live` costs money and sends the findings and fetched page text to the Claude API. Put `ANTHROPIC_API_KEY=...` in a local `.env` (gitignored). `max_cost_usd` in the RoE file stops the scan (default $0.50).

## Report

From the app, save a self-contained HTML report (prints to PDF):

```
webscout> /report report.html
```

It lists every confirmed issue with its evidence and fix, most severe first, and says plainly when a run was incomplete. All page and model text is HTML-escaped, so a report about an XSS bug can't run that script when you open it.

## Development

```bash
pip install -e .
pytest
```

Requires Python 3.11+. Practice targets (OWASP Juice Shop, DVWA) run locally in Docker and are never exposed beyond the local machine.
