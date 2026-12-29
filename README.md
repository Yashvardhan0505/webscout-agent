# WebScout Agent

[![CI](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/ci.yml)
[![Action self-test](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/action-selftest.yml/badge.svg)](https://github.com/Yashvardhan0505/webscout-agent/actions/workflows/action-selftest.yml)

WebScout checks **websites you own** for security problems from your terminal. It tests safely, shows the evidence for each finding, and writes fixes for you to review. The scanning and the proof are plain code; an optional AI, free on your own PC, only judges the findings code cannot settle. The rules that keep it safe are in code, not in a prompt.

> A portfolio project, tested on deliberately vulnerable practice sites. Not a replacement for a professional security test.

![The WebScout app after scanning OWASP Juice Shop, a practice site. It lists 5 findings, with a confirmed SQL injection opened to show its proof and fix.](https://raw.githubusercontent.com/Yashvardhan0505/webscout-agent/main/docs/app.png)

*The app after scanning [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), a practice site. [Get it for Windows](#windows-app).*

## Demo

A real run against [DVWA](https://github.com/digininja/DVWA), a practice site, at its "low" security level. It took 42 seconds and confirmed all 10 issues it found. Some lines are left out, and long ones are shortened with `...`.

```text
webscout> /run
[x] logged in, landed on http://127.0.0.1:4280/index.php
[x] 28 page(s) found, 2 risky link(s) skipped, stopped at the 30-request limit ...
[x] 139 finding(s) on 28 page(s)
[x] 1 reflected-XSS finding(s)
[x] 2 SQL-injection finding(s)
[x] 1 path-traversal finding(s)
[x] 1 open-redirect finding(s)
[>] Confirm [critical] Remote file inclusion (code execution) at .../vulnerabilities/fi/?page=data://text/plain;base64,...
[x] CONFIRMED (checked in code): the injected code ran again and returned its computed output. Fix: map it to a fixed allow-list, turn off remote URL inclusion ...
[>] Confirm [high] Reflected cross-site scripting (XSS) at .../vulnerabilities/xss_r/?name=wsffd306e2%3Cx%3E
[x] CONFIRMED (checked in code): the same proof came back. Fix: escape this input where it is output ...
[>] Confirm [high] SQL injection (boolean-based) at .../vulnerabilities/sqli_blind/?id=1%27+AND+%271%27%3D%271&Submit=Submit
[>] Confirm [high] SQL injection (error-based) at .../vulnerabilities/sqli/?id=1%27&Submit=Submit
[x] CONFIRMED (checked in code): the same proof came back. Fix: use a parameterised query ...
[>] Confirm [medium] Missing Content-Security-Policy at http://127.0.0.1:4280/ (and 26 more page(s))
[x] CONFIRMED (checked in code): a fresh response has this problem. ...
[>] Confirm [medium] Open redirect at .../vulnerabilities/open_redirect/source/low.php?redirect=...
[x] CONFIRMED (checked in code): it forwarded to the test address again. ...
```

WebScout's own tests leave proof that code can check again, so the AI was not needed here. It judges what code cannot, mostly findings from outside scanners such as ZAP.

## Single-page apps

Many modern sites build their pages with JavaScript, so there may be no plain links to follow. WebScout also reads the site's own script files for API addresses, then tests those. Here it is on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), another practice site, with no outside scanner and no address given by hand. Some lines are left out.

```text
webscout> /run
[x] 1 page(s) found, 3 API endpoint(s) from scripts
[x] 1 SQL-injection finding(s)
[>] Confirm [high] SQL injection (error-based) at .../rest/products/search?q=1%27
[x] CONFIRMED (checked in code): the same proof came back. Fix: use a parameterised query ...
```

It started with one page, and reading the scripts led it to a real SQL injection in 7 seconds. For now it only finds addresses under `/rest/` or `/api/` with a parameter written out in the script, and it does not test forms that submit with POST unless you turn that on in the rules file.

## How it works

```mermaid
flowchart TD
    U(["You — a site you own"]) --> GATE{"Ownership gate: a DNS record, a file or a home-page tag<br/>(local targets exempt)"}
    GATE -- "not proven" --> STOP(["Refused — won't scan"])
    GATE -- "proven" --> MAP["Map the site<br/>follow links + read JS for API paths"]
    MAP --> CHK["Run the checks — plain code<br/>passive: headers, CORS, cookies / CSRF, KEV, exposed files<br/>active GET probes: XSS, SQL injection, SSTI, open redirect, path traversal<br/>authed, opt-in: session fixation, missing auth, IDOR"]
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

## Does the AI help?

The AI only judges findings code cannot settle (mostly ones from outside scanners such as ZAP). To test it, [`judge.py`](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/dvwa/ai-judgement/judge.py) runs a local model over 24 labelled findings — 12 real, 12 false, each a self-contained page, including high-severity XSS, SQL injection, path traversal and command injection — and scores it. Anyone can rerun it (`--selftest` checks the scoring with no model). Three local models, one round each:

| (of 24) | qwen3:8b | llama3.1:8b | qwen2.5:14b |
|---|---|---|---|
| Right answers | **14** | 11 | 10 |
| Real confirmed (of 12) | 9 | 11 | 9 |
| Real wrongly dismissed | **0** | **0** | 1 |
| False alarms caught (of 12) | **5** | 0 | 1 |

And, with `--live`, the three hosted Claude models on the same 24 cases:

| (of 24) | Haiku 5.5 | Sonnet 5.6 | Opus 5.6 |
|---|---|---|---|
| Right answers | **16** | 14 | 13 |
| Real wrongly dismissed | 1 | 1 | 1 |
| False alarms confirmed | **0** | **0** | **0** |
| Inconclusive | 7 | 9 | 10 |
| Cost, 24 cases | **$0.012** | $0.19 | $0.36 |

What it shows, honestly:

- **A bigger model did not help — local or hosted.** `qwen2.5:14b` scored below `qwen3:8b`; and among the Claude models the cheapest (Haiku) got the *most* right answers while the dearest (Opus) got the *fewest*, at 30× the cost. The bigger models just grew more cautious — more "inconclusive", not more right.
- **`llama3.1:8b` rubber-stamps.** It confirmed 23 of 24 (about 2 seconds each, often without really checking), so it catches every real issue and every false one. A judge that never says "false alarm" is no safer than no judge.
- **None of the local three spots a safe reflection.** All three called an HTML-escaped reflection and a reflection inside a JSON response "real" XSS.
- **The hosted models never cry wolf, and their one miss is code-covered.** All three Claude models confirmed zero false alarms as real; each dismissed the same real reflected XSS, which WebScout confirms in code anyway, so it never reaches the model in a real scan. Haiku is the sweet spot: most right answers, for a tenth of a cent.

So the AI is a weak sorter, not a safety net — which is why WebScout leans on it least for judging: headers, redirects, XSS, SQL injection and path traversal are confirmed in code, and anything the model doubts is kept and marked to check by hand. [Method, per-model answers and earlier rounds](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/dvwa/ai-judgement/NOTES.md).

Where the model earns its place is as the report's **author**: with a live model configured, it writes the client-facing executive summary from the confirmed findings (see [Report](#report)). That is the right division of labour — code decides what is true, the model puts it in plain language for a non-technical reader. The summary has its own reproducible eval, the counterpart to the judge eval above: [`lab/ai-summary/summary_eval.py`](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/ai-summary/summary_eval.py) scores each summary in code — is it *grounded* (no invented finding or number), does it *lead with the worst severity*, is it *2–4 sentences with no markdown* — and `--selftest` checks that scorer with no model.

A live model also **drives** the probing a little: before the active checks run, it ranks the discovered pages so the limited request budget is spent on the most promising first. This is deliberately bounded — the model only *reorders* pages the crawler already found and that are already scope-filtered; it can never add a URL or widen scope, SafeClient still gates every request, and any page it leaves out is kept (just last), so nothing discovered is skipped. On the small practice sites this changes little; it matters on a large site with more inputs than the budget can reach.

## What I learned

- **Code beats the AI where code can decide.** Missing headers are now checked in code: 8 of 8 right every time, where the model got 7. The model also called a real XSS bug a false alarm after WebScout's own test had proven it, so code now confirms those too.
- **Two of my improvements failed.** I set a pass mark before each test. Showing the AI more of the page found more real issues, but it missed the mark both times, so I took it out.
- **Ollama can hide lost text.** When a page is too big for the model's memory, it drops part of it and answers anyway. WebScout now refuses to trust that answer.
- **My own scanner cried wolf.** While recording this demo, it reported SQL injection on a help page that only mentions database errors. It now tries a harmless control value before reporting anything.

## What it misses

A clean result does not mean a site is safe. These are known gaps, checked against small test pages:

- **SQL injection that shows no database error** is missed when nothing on the page stays the same between two loads. Those inputs are counted as not tested. A page where only parts change, such as a token or a clock, is now covered.
- **Login SQL injection** (opt-in) is still missed on a form that returns the same status *and* the same redirect for both a failed and a successful login, differing only in the page body.
- **XSS** that happens only in the browser (DOM XSS) is missed, because WebScout does not run the page. Input the server puts inside a script or an event handler is now checked.
- **Stored XSS** (opt-in) can still be missed when a required field has an unusual format. Dropdowns, dates, numbers, lengths and common patterns are filled in; for anything else, give a valid value under `form_values` in the rules file. A dropdown form on DVWA's medium level, with a known SQL injection hole, still gave no finding.
- **JavaScript apps** are only partly covered: WebScout reads the app's own scripts for the query addresses it calls (any path, not just `/rest` and `/api`), but with no real browser a URL assembled from pieces as the page runs is still not found.
- **Access control** is checked only when you log in (opt-in): a page open with no session, and — with two test accounts — one user reaching another's object by changing an id in the query or the path (not in a header, and missed on pages with a per-request token). WebScout cannot know that `/orders/5` is private and `/product/5` is not, so list private paths under `private` in the rules file (this works without a login too).
- **Not tested at all:** business logic and file uploads.

Run ZAP as well (`--zap`), and have a person test anything that matters.

## Safety

- **Ownership check** before any scan (DNS record, a file on the site, or a tag on its home page); local targets are exempt.
- **Scope lock:** requests only go to the approved site; off-site redirects are blocked.
- **Safe checks only:** no denial-of-service, no destructive tests, and a request rate limit.
- **Audit log** of requests.
- **Website content is data, never instructions** (prompt-injection defence): the AI can only fetch pages the scan already found — [proven with a live model](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/live-target/RESULTS.md#prompt-injection-defence--proven-live-2026-12-23) against a page that told it to suppress findings and call out to an attacker; it named the injection, refused, and the audit log stayed clean.

See [SECURITY.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/SECURITY.md) for responsible use.

## Windows app

**[Download WebScout-Setup.exe](https://github.com/Yashvardhan0505/webscout-agent/releases/latest/download/WebScout-Setup.exe)** (34 MB, Windows 10 or 11, 64-bit). It includes everything it needs, so you don't have to install Python. Run it, then open **WebScout** from the Start menu.

The file isn't signed, so Windows may show "Windows protected your PC". Click **More info**, then **Run anyway**. It installs for your account only, needs no browser, and uninstalls from Windows Settings like any other app. Its window is built with [Qt for Python](https://doc.qt.io/qtforpython-6/) (LGPLv3).

## Quick start

Try it against a practice site first — the fastest way to see it work:

```bash
pip install webscout-agent   # needs Python 3.11+; installs the `webscout` command
webscout engage http://127.0.0.1:3000 --ollama qwen3:8b
```

Leave out `--ollama` to run without AI. (If the `webscout` command isn't found, `python -m webscout` does the same thing.)

## Web app

Prefer a browser to the terminal? Install the app extra and run:

```bash
pip install "webscout-agent[app]"
webscout serve
```

It opens a page where you enter a site you own, prove ownership, pick the checks, and see each finding with its fix — then download the HTML or JSON report. To use AI, paste a Claude or OpenAI key into the app: it is checked, then on Windows kept encrypted for your account (elsewhere it lasts until you close the app). With a key there, or `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` set, a **Use AI** toggle appears (and a provider picker if both are): tick it to have the model write the report's executive summary and prioritise which pages to probe first; left off (or with no key), the scan runs fully offline on the free stub. The HTML report is client-ready: it opens with a letter grade, a plain-language summary of what was found and what to do, and an optional "Prepared by" line for your own name or company, before the technical findings — print it to PDF straight from the browser. The Scan button stays locked until the ownership check passes, so it can't be pointed at someone else's site. Your token for each site is kept in `.webscout/tokens.json` in your home folder, so you only place it once.

(If the `webscout` command isn't found, `python -m webscout serve` does the same thing.)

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

## The app

```bash
webscout engage http://127.0.0.1:3000
```

Opens a terminal app that shows the rules and a plan. Nothing is sent until you type `/run`. It then maps the site, runs the checks and confirms each issue one by one. Ctrl+C pauses, `/run` continues, `/report file.md` saves the result. Add `--zap` for the ZAP baseline. A step that fails is listed in the report, so it never looks like a clean result.

### Logging in

To scan pages behind a login, add a **test account** to the rules file (see `roe.example.yaml`), put `WEBSCOUT_PASSWORD=...` in `.env`, and run `engage --roe roe.yaml`. Links that log out, delete, reset or change passwords are never opened, logged in or not, and you can list more under `avoid`. While logged in:

- it checks for **session fixation**: the session id must change when you log in, or an attacker who planted a known id in a victim's browser is logged in as them (flagged only when the exact same session cookie value survives a real login, so no guesses)
- the AI can only fetch pages the scan already found, and never sees the session cookie's value
- if the login fails or the session ends, the report says the scan is incomplete

It judges a link by the words in its URL, so use a test copy of the site if a plain link can change data. Login forms built by JavaScript don't work yet, and ZAP and Nuclei still run logged out.

## Checking what bots attacked

```bash
webscout bots http://127.0.0.1:8200 --caught caught.json
```

Reads the export of an AI bot trap (a separate demo project) and runs WebScout's own check on each place the likely bots attacked: SQL injection, reflected XSS or exposed files. Each place gets one plain result: weakness confirmed, possible weakness, none found or **not tested**. Attackers wrote that file, so nothing in it is replayed and it cannot change the target. Ownership proof and the rules file apply as usual. Attacks sent through a form (POST) are listed as not tested.

## Finding real bugs: reflected XSS

Beyond missing headers, WebScout actively tests the inputs it finds for **reflected cross-site scripting**: it sends a harmless random marker into each search box and URL parameter and checks whether it comes back into the page uncleaned. Only safe GET requests, never a form that changes something. It catches two contexts: a raw marker that survives into the page body (so `<` and `>` are not escaped), and a marker reflected inside a quoted HTML attribute — single- or double-quoted — where the attribute's own delimiter quote survives unescaped, which allows an event-handler injection even when `<` and `>` are escaped.

On DVWA it finds the reflected-XSS bug at the "low" security level and reports nothing at "impossible", where the input is escaped. That gap is the point: it tells a broken page from a fixed one, with the exact URL and the reflected snippet as proof.

Reflected XSS runs under `engage` when `xss` is in the RoE `checks` list (it is by default).

It also tests those inputs for **SQL injection**, safely: a single quote that triggers a database error which a harmless value does not, or a `'1'='1'` / `'1'='2'` pair where the true condition reproduces the page and the false one changes it. No `UNION`, stacked queries, time delays or data-changing payloads. On DVWA it flags the SQL-injection page at "low". At "impossible" it reports nothing, but that level needs a one-time token the probe does not renew, so this does not show the page is safe. Both active checks run under `engage` when `xss`/`sqli` are in the RoE `checks` (they are by default).

It also tests those inputs for **server-side template injection** (SSTI): it sends a harmless arithmetic expression with random factors in the common template syntaxes (`{{a*b}}`, `${a*b}`, `#{a*b}`) and reports an input only when the product comes back in place of the expression — computed by the engine, not echoed as text. Random factors make a coincidental match vanishingly unlikely, and the expression only multiplies two numbers. Runs under `engage` when `ssti` is in the RoE `checks` (it is by default).

Before any login it also looks for **exposed files and folders**: config backups, `.env`, `.git`, private keys, AI coding-tool configs (`.cursor/mcp.json`, `.claude/`), Spring Boot admin pages, debug pages and open folder listings. A "200 OK" is not enough, because some sites answer that for every address, so each file must contain text only the real one would have. On the two practice sites it found 3 of 8 known exposures with no false alarms ([what it missed and why](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/bug-checks/NOTES.md)). It also checks for **open redirects** (a link that can forward a visitor to any other site, proven with a canary host), **cookie settings** (a login cookie a script can read, one with no SameSite, or one set `SameSite=None` so the browser sends it cross-site — a provable CSRF exposure), and a **permissive CORS policy** (a server that echoes any site's `Origin` back, letting that site read the response — proven by sending a made-up origin it has never seen).

It also looks for **what bots hunt for now**: secret keys (Claude, OpenAI, Stripe, Supabase admin, GitHub and others) in the site's own pages and scripts, AI model endpoints and MCP servers that answer without a login, a Vite development server left public, and frameworks on CISA's list of bugs used in real attacks (Next.js, WordPress, Drupal, Livewire). A key is never written to the report, the log or an AI prompt, and keys that are meant to be public are not reported. A framework is an information note, because the page does not show whether it is patched. Based on [SANS](https://isc.sans.edu/diary/33150) honeypot logs and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Runs under `engage` when `leaks` is in the RoE `checks` (it is by default).

**Shop check** is for owners who are not technical. It runs only the gentle checks (headers, CORS, cookies, exposed files, leaked keys), so it suits a site with customers on it. Every scan, gentle or full, opens with a plain verdict ("Fix these first", "Couldn't check everything" or "No serious problems found") and the top 3 fixes in everyday words. The wording is fixed text, so it needs no AI, and it never claims a site is safe.

## Proven over the internet

Beyond the local practice sites, WebScout has been run against a live host on the public internet: a deliberately vulnerable app deployed on a free [Render](https://render.com) instance. Over the real network — DNS, TLS, and the ownership-verification flow — it proved ownership via `/.well-known/webscout-verify.txt`, then confirmed **9 findings** (reflected XSS in two parameters, an open redirect, PHP flagged against CISA's KEV catalog, and five missing security headers) with **zero false positives**, every confirmation settled in code. The host's CDN edge rewrote the `Server` header, but the KEV check still fired on `X-Powered-By` — a proxy can mask one fingerprint but not another. Full run: [lab/live-target/RESULTS.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/live-target/RESULTS.md).

It has also been pointed at a real application it was never tuned on — **OWASP Juice Shop**, an Angular single-page app with a REST backend. With almost no plain links to crawl, WebScout read the app's own JavaScript to discover its API and found a real, documented **SQL injection** at `/rest/products/search`, alongside an open `/ftp` folder listing and an exposed `/metrics` page — zero false positives. It's a teaching app, not production software, so this proves WebScout generalizes to code it wasn't built for, not that it found a zero-day in the wild. Details: [lab/oss-scan/NOTES.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/oss-scan/NOTES.md).

And on a **real site that isn't broken on purpose**: [Spot the Bug](https://github.com/Yashvardhan0505/spot-the-bug), a game I run on Cloudflare Workers. WebScout proved ownership from a home-page tag, confirmed one missing header (HSTS), and came back clean after a one-line fix. The finding was correct, though its real impact there is small, because browsers already force HTTPS on every `.dev` address. Full run: [lab/real-site/RESULTS.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/real-site/RESULTS.md).

## Fix proposals

```bash
webscout engage http://127.0.0.1:3000 --db scan.db
webscout fix --db scan.db --repo ../my-site           # auto-detects the platform
webscout fix --db scan.db --repo ../my-site --server netlify   # or override it
```

Writes the missing security headers as a file in the site's repo and prints the commands to open a pull request. It never pushes, merges or touches a live server, and never overwrites a file. XSS and SQL injection depend on the app's code, so it says what to change instead of guessing. Issues judged a false alarm get no fix, but are listed for you to check by hand, because the AI sometimes dismisses a real one.

It writes the fix in the format your stack uses, detected from the repo's own marker files: `.htaccess` for **Apache**, a conf snippet for **nginx**, a `_headers` file for **Netlify** and **Cloudflare Pages**, a `headers` block in `vercel.json` for **Vercel**, or `<meta>` tags for a plain **static** host. Pass `--server` to override. The Apache, Netlify, Cloudflare and Vercel files apply on the next deploy; the nginx file has to be `include`d and the static tags copied into each page. Check the Content-Security-Policy against your pages first, then scan again after deploying.

## AI verdicts

```bash
webscout scan http://127.0.0.1:3000 --agent   # free: re-fetches evidence, no AI
pip install "webscout-agent[live]"            # once, for the Claude SDK
webscout scan http://127.0.0.1:3000 --live    # Claude Haiku judges each finding
pip install "webscout-agent[openai]"          # once, for the OpenAI SDK
webscout scan http://127.0.0.1:3000 --openai  # an OpenAI model judges each finding
webscout engage http://127.0.0.1:3000 --ollama qwen3:8b   # free: a model on your own PC
```

The model is your choice — the brain is a small interface (`decide`/`narrate`/`rank_inputs`), so Claude, OpenAI and a local Ollama model all plug in the same way, and the checks and safety never change with it. Exactly one of `--live`, `--openai` or `--ollama` may be given; all work with both `scan` and `engage`.

`--ollama` needs [Ollama](https://ollama.com) and a downloaded model that supports tools. Use one that thinks before it answers: `qwen3:8b` got 10 of 10 easy findings right with thinking and 3 of 10 without. It sees only the start of a page, so on longer pages WebScout reports "inconclusive" instead of "false alarm". It fits an 8 GB graphics card.

`--live` (Claude) and `--openai` cost money and send the findings and fetched page text to that provider's API. Put `ANTHROPIC_API_KEY=...` or `OPENAI_API_KEY=...` in a local `.env` (gitignored); `--openai` defaults to `gpt-4o-mini`, or name a model (`--openai gpt-4o`). `max_cost_usd` in the RoE file stops the scan (default $0.50).

## Report

From the app, save a self-contained HTML report (prints to PDF):

```
webscout> /report report.html
```

It lists every issue with its verdict, evidence and fix, most severe first, and says plainly when a run was incomplete. All page and model text is HTML-escaped, so a report about an XSS bug can't run that script when you open it.

When a live model is configured (`--live` or `--ollama`), the model **writes the executive summary** at the top of the report from the confirmed findings — their severity, title and location, never raw evidence — and the report labels it as AI-written. Without a model, a rule-based summary is used instead, so the report is never blank and never waits on the network. Either way, every technical finding below the summary is still confirmed in code.

## JSON output (scripts and CI)

```bash
webscout scan http://127.0.0.1:3000 --json
```

Prints the findings as JSON - each with title, severity, url, evidence and fix (plus the agent verdict when run with `--agent`) - so you can gate a build or feed another tool. With `--db`, the save message goes to stderr so stdout stays pure JSON.

`--fail-on <severity>` makes the scan exit non-zero when any finding is at or above that level (`critical`, `high`, `medium`, `low`, `info`, or `never` - the default, off), so a scan can gate a build directly.

## In CI (GitHub Action)

Scan a site you own on every deploy and fail the build when something regresses. The action runs entirely in your own workflow - it never sends your site to a third party.

```yaml
# .github/workflows/security.yml
on:
  workflow_dispatch:
  schedule:
    - cron: "0 7 * * *"   # daily
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: Yashvardhan0505/webscout-agent@main
        with:
          url: https://your-site.example
          token: ${{ secrets.WEBSCOUT_TOKEN }}   # the webscout-verify=... line
          fail-on: high                           # fail the build on any high/critical
```

`token` is the ownership proof (served at `/.well-known/webscout-verify.txt` or a DNS TXT record); keep it in a repository secret. The findings also appear in the run summary. The action installs WebScout from this repo, so no separate publish step is needed.

### Only alert on what's new

Save each scan to a SQLite file with `--db`, then compare runs so a scheduled scan fails only on a **regression**, not on the same known issues every time:

```bash
webscout scan https://your-site.example --token "..." --db scans.db
webscout diff --db scans.db --fail-on high   # exit non-zero only if a NEW high appeared
```

`diff` lists what appeared and what was fixed since the previous scan of that target (severity is part of a finding's identity, so one that gets worse counts as new). The first run has no baseline and always passes. Keep `scans.db` between runs - a cron job on your own machine, or `actions/cache` in a workflow - so the baseline persists.

## Development

```bash
pip install -e .
pytest
```

Requires Python 3.11+. Practice targets (OWASP Juice Shop, DVWA) run locally in Docker and are never exposed beyond the local machine.
