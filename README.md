# WebScout Agent

[![CI](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/ci.yml)
[![Action self-test](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/action-selftest.yml/badge.svg)](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/action-selftest.yml)
[![PyPI](https://img.shields.io/pypi/v/webscout-agent)](https://pypi.org/project/webscout-agent/)

WebScout checks **websites you own** for security problems from your terminal. It tests safely, shows the evidence for each finding, and writes fixes for you to review. The scanning and the proof are plain code; an optional AI, free on your own PC, only judges the findings code cannot settle. The rules that keep it safe are in code, not in a prompt.

> A portfolio project, tested on deliberately vulnerable practice sites. Not a replacement for a professional security test.

![The WebScout app after scanning OWASP Juice Shop, a practice site. It lists 6 findings, with a confirmed SQL injection opened to show its proof and fix.](https://raw.githubusercontent.com/Yashvardhan0505/webscout-agent/main/docs/app.png)

*The app after scanning [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), a practice site. [Get it for Windows](#windows-app).*

## Try it

You need Python 3.11 or newer. This scans the small, deliberately broken site that comes with the project, on your own computer:

```bash
git clone https://github.com/Yashvardhan0505/webscout-agent.git
cd webscout-agent
pip install webscout-agent flask
flask --app lab/live-target/app run --port 8080
```

Then, in a second terminal:

```bash
webscout engage http://127.0.0.1:8080
```

Type `/run` to start and `/report report.html` to save the result. It finds two XSS bugs, an open redirect and an unsafe CORS policy, and proves each one. No AI or account is needed. If the `webscout` command isn't found, use `python -m webscout`.

To add AI, install [Ollama](https://ollama.com), download a model with `ollama pull qwen3:8b`, and add `--ollama qwen3:8b`. Claude and OpenAI work too: see [AI verdicts](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/guide.md#ai-verdicts).

## Windows app

**[Download WebScout-Setup.exe](https://github.com/Yashvardhan0505/webscout-agent/releases/latest/download/WebScout-Setup.exe)** (34 MB, Windows 10 or 11, 64-bit). It includes everything it needs, so you don't have to install Python. Run it, then open **WebScout** from the Start menu.

The file isn't signed, so Windows may show "Windows protected your PC". Click **More info**, then **Run anyway**. It installs for your account only, needs no browser, and uninstalls from Windows Settings like any other app. Its window is built with [Qt for Python](https://doc.qt.io/qtforpython-6/) (LGPLv3).

## Scan your own website

WebScout only scans a site after you prove you own it, so it can't be aimed at someone else's.

1. **Generate an ownership token:**
   ```bash
   webscout token
   ```
   It prints a line like `webscout-verify=...`.
2. **Prove you own the site** by placing that token in *one* of:
   - a **DNS TXT record** for your domain, or
   - a file served at `https://yoursite.com/.well-known/webscout-verify.txt` (one line — just the token), or
   - a tag inside the `<head>` of your home page: `<meta name="webscout-verify" content="webscout-verify=...">`.

   Check it's live before scanning:
   ```bash
   webscout verify https://yoursite.com --token webscout-verify=...
   ```
3. **Scan it:**
   ```bash
   webscout engage https://yoursite.com --token webscout-verify=...
   ```
   Review the plan, type `/run`, and WebScout maps the site, runs its checks, and shows each finding with its proof. Save a report with `/report report.html`.

A local site (`localhost`, `127.0.0.1`) needs no token. Add `--ollama qwen3:8b` for AI verdicts, or leave it out. See [SECURITY.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/SECURITY.md) for how the ownership check works.

## Use it in GitHub Actions

Check your live site on a schedule, and fail the build when something serious is found.

1. Install WebScout (`pip install webscout-agent`), then follow steps 1 and 2 [above](#scan-your-own-website) to prove you own the site.
2. Save the whole `webscout-verify=...` line as a repository secret named `WEBSCOUT_TOKEN`.
3. Add this file to your repository:

```yaml
# .github/workflows/webscout.yml
name: WebScout
on:
  workflow_dispatch:      # run it by hand
  schedule:
    - cron: "0 7 * * *"   # and every day at 07:00 UTC
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: Yashvardhan0505/webscout-agent@v0.9.0
        with:
          url: https://yoursite.com
          token: ${{ secrets.WEBSCOUT_TOKEN }}
          fail-on: high   # or critical, medium, low, info, never
```

The Action runs only the gentle checks: security headers, CORS, cookies, exposed files, leaked keys and software with known bugs. It does **not** test for XSS, SQL injection or other attacks, so a passing build does not mean the site is safe. The app and `webscout engage` run those tests.

## What it checks

| Area | What WebScout looks for |
|---|---|
| Injection | Reflected XSS, SQL injection, template injection, path traversal |
| Settings | Missing security headers, unsafe cookies, permissive CORS, open redirects, WebSockets open to other sites, cache poisoning |
| Exposed data | `.env`, `.git`, config backups, private keys, leaked API keys, open AI endpoints |
| Known bugs | Software on CISA's list of bugs used in real attacks |
| Logged in (optional) | Session fixation, pages missing a login check, one user reading another's data |

It can also [write the fixes](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/guide.md#fix-proposals) for missing headers, [run in GitHub Actions](#use-it-in-github-actions), [print JSON](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/guide.md#json-output-scripts-and-ci) and [open as a web app](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/guide.md#web-app).

## Demo

A real run against [DVWA](https://github.com/digininja/DVWA), a practice site, at its "low" security level. It took 42 seconds and confirmed all 10 issues it found. This run is from before the limit was raised to 100 links. Some lines are left out, and long ones are shortened with `...`.

```text
webscout> /run
[x] logged in, landed on http://127.0.0.1:4280/index.php
[x] 28 page(s) found, 2 risky link(s) skipped, stopped at the 30-request limit ...
[x] 139 finding(s) on 28 page(s)
[x] 1 reflected-XSS finding(s)
[x] 2 SQL-injection finding(s)
[>] Confirm [critical] Remote file inclusion (code execution) at .../vulnerabilities/fi/?page=data://text/plain;base64,...
[x] CONFIRMED (checked in code): the injected code ran again and returned its computed output. Fix: map it to a fixed allow-list, turn off remote URL inclusion ...
[>] Confirm [high] Reflected cross-site scripting (XSS) at .../vulnerabilities/xss_r/?name=wsffd306e2%3Cx%3E
[x] CONFIRMED (checked in code): the same proof came back. Fix: escape this input where it is output ...
[>] Confirm [high] SQL injection (boolean-based) at .../vulnerabilities/sqli_blind/?id=1%27+AND+%271%27%3D%271&Submit=Submit
[>] Confirm [high] SQL injection (error-based) at .../vulnerabilities/sqli/?id=1%27&Submit=Submit
[x] CONFIRMED (checked in code): the same proof came back. Fix: use a parameterised query ...
```

WebScout's own tests leave proof that code can check again, so the AI was not needed here. It judges what code cannot, mostly findings from outside scanners such as ZAP.

## How it works

```mermaid
flowchart TD
    U(["You — a site you own"]) --> GATE{"Ownership gate: a DNS record, a file or a home-page tag<br/>(local targets exempt)"}
    GATE -- "not proven" --> STOP(["Refused — won't scan"])
    GATE -- "proven" --> MAP["Map the site<br/>follow links + read JS for API paths"]
    MAP --> CHK["Run the checks — plain code<br/>passive: headers, CORS, cookies / CSRF, KEV, exposed files<br/>active GET probes: XSS, SQL injection, SSTI, open redirect, path traversal, WebSocket origin, cache poisoning<br/>authed, opt-in: session fixation, missing auth, IDOR"]
    CHK --> CONF{"Confirm in code<br/>re-fetch the evidence"}
    CONF -- "proof reproduced" --> OUT["Confirmed finding + fix"]
    CONF -- "code can't decide" --> AI["Optional AI brain — bounded<br/>Stub / Claude / OpenAI / Ollama<br/>judges only the leftovers · writes the summary · ranks pages"]
    AI -- "verdict or inconclusive" --> OUT
    OUT --> REP["HTML / JSON report<br/>+ fix proposals you review"]
    SAFE["SafeClient — every request passes through:<br/>scope lock · rate limit · audit log · safe GET only<br/>page content is data, never instructions"]
    MAP -.-> SAFE
    CHK -.-> SAFE
    AI -.-> SAFE
```

The scanning and the proof are plain code; the AI is optional and bounded. Every network request — the crawl, each check, and any page the AI fetches — passes through **SafeClient**, so the scope lock, rate limit and audit log hold everywhere, and page content can never redirect the scan to another host (the prompt-injection defence is structural, not a prompt).

## Tested on

- **Practice sites:** DVWA and OWASP Juice Shop, where it found a real SQL injection by reading the app's own scripts.
- **A live server on the internet:** 9 findings confirmed, no false positives.
- **A real site of mine:** one missing header found and fixed, then a clean second scan.
- **The AI, on 24 labelled findings:** the best model got 16 right, which is why code decides wherever it can.

[Full results and method](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/results.md)

## What it misses

A clean result does not mean a site is safe. WebScout follows at most 100 links to find pages (you can change this) and says how many it left. It runs a site's JavaScript only with the optional `browser` check, so without it some of what single-page apps do is missed. XSS that happens only in the browser is always missed. It does not test file uploads or business logic. Run ZAP as well (`--zap`), and have a person test anything that matters. [Every known gap](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/results.md#what-it-misses)

## Safety

- **Ownership check** before any scan (DNS record, a file on the site, or a tag on its home page); local targets are exempt.
- **Scope lock:** requests only go to the approved site; off-site redirects are blocked.
- **Safe checks only:** no denial-of-service, no destructive tests, and a request rate limit.
- **Audit log** of requests.
- **Website content is data, never instructions** (prompt-injection defence): the AI can only fetch pages the scan already found — [proven with a live model](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/live-target/RESULTS.md#prompt-injection-defence--proven-live-2026-12-23) against a page that told it to suppress findings and call out to an attacker; it named the injection, refused, and the audit log stayed clean.

See [SECURITY.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/SECURITY.md) for responsible use.

## Contributing

Bug reports, wrong results and pull requests are welcome. [CONTRIBUTING.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/CONTRIBUTING.md) covers setup, the tests and how to add a check. For every feature in detail, read the [guide](https://github.com/Yashvardhan0505/webscout-agent/blob/main/docs/guide.md).
