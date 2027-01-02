# WebScout guide

Every feature in detail. New here? Start with the [README](../README.md).

- [The terminal app](#the-terminal-app)
- [Web app](#web-app)
- [What each check does](#what-each-check-does)
- [AI verdicts](#ai-verdicts)
- [Report](#report)
- [Fix proposals](#fix-proposals)
- [JSON output (scripts and CI)](#json-output-scripts-and-ci)
- [In CI (GitHub Action)](#in-ci-github-action)
- [Checking what bots attacked](#checking-what-bots-attacked)

## The terminal app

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

## Web app

Prefer a browser to the terminal? Install the app extra and run:

```bash
pip install "webscout-agent[app]"
webscout serve
```

It opens a page where you enter a site you own, prove ownership, pick the checks, and see each finding with its fix — then download the HTML or JSON report. To use AI, paste a Claude or OpenAI key into the app: it is checked, then on Windows kept encrypted for your account (elsewhere it lasts until you close the app). With a key there, or `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` set, a **Use AI** toggle appears (and a provider picker if both are): tick it to have the model write the report's executive summary and prioritise which pages to probe first; left off (or with no key), the scan runs fully offline on the free stub. The HTML report is client-ready: it opens with a letter grade, a plain-language summary of what was found and what to do, and an optional "Prepared by" line for your own name or company, before the technical findings — print it to PDF straight from the browser. The Scan button stays locked until the ownership check passes, so it can't be pointed at someone else's site. Your token for each site is kept in `.webscout/tokens.json` in your home folder, so you only place it once.

(If the `webscout` command isn't found, `python -m webscout serve` does the same thing.)

## What each check does

Beyond missing headers, WebScout actively tests the inputs it finds for **reflected cross-site scripting**: it sends a harmless random marker into each search box and URL parameter and checks whether it comes back into the page uncleaned. Only safe GET requests, never a form that changes something. It catches two contexts: a raw marker that survives into the page body (so `<` and `>` are not escaped), and a marker reflected inside a quoted HTML attribute — single- or double-quoted — where the attribute's own delimiter quote survives unescaped, which allows an event-handler injection even when `<` and `>` are escaped.

On DVWA it finds the reflected-XSS bug at the "low" security level and reports nothing at "impossible", where the input is escaped. That gap is the point: it tells a broken page from a fixed one, with the exact URL and the reflected snippet as proof.

Reflected XSS runs under `engage` when `xss` is in the RoE `checks` list (it is by default).

It also tests those inputs for **SQL injection**, safely: a single quote that triggers a database error which a harmless value does not, or a `'1'='1'` / `'1'='2'` pair where the true condition reproduces the page and the false one changes it. No `UNION`, stacked queries, time delays or data-changing payloads. On DVWA it flags the SQL-injection page at "low". At "impossible" it reports nothing, but that level needs a one-time token the probe does not renew, so this does not show the page is safe. Both active checks run under `engage` when `xss`/`sqli` are in the RoE `checks` (they are by default).

It also tests those inputs for **server-side template injection** (SSTI): it sends a harmless arithmetic expression with random factors in the common template syntaxes (`{{a*b}}`, `${a*b}`, `#{a*b}`) and reports an input only when the product comes back in place of the expression — computed by the engine, not echoed as text. Random factors make a coincidental match vanishingly unlikely, and the expression only multiplies two numbers. Runs under `engage` when `ssti` is in the RoE `checks` (it is by default).

Before any login it also looks for **exposed files and folders**: config backups, `.env`, `.git`, private keys, AI coding-tool configs (`.cursor/mcp.json`, `.claude/`), Spring Boot admin pages, error pages left in development mode (Django and Rails), debug pages and open folder listings. A "200 OK" is not enough, because some sites answer that for every address, so each file must contain text only the real one would have. On the two practice sites it found 3 of 8 known exposures with no false alarms ([what it missed and why](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/bug-checks/NOTES.md)). It also checks for **open redirects** (a link that can forward a visitor to any other site, proven with a canary host), **cookie settings** (a login cookie a script can read, one with no SameSite, or one set `SameSite=None` so the browser sends it cross-site — a provable CSRF exposure), and a **permissive CORS policy** (a server that echoes any site's `Origin` back, letting that site read the response — proven by sending a made-up origin it has never seen).

It also looks for **what bots hunt for now**: secret keys (Claude, OpenAI, Stripe, Supabase admin, GitHub and others) in the site's own pages and scripts, AI model endpoints and MCP servers that answer without a login, a Vite development server left public, and frameworks on CISA's list of bugs used in real attacks (Next.js, WordPress, Drupal, Livewire). A key is never written to the report, the log or an AI prompt, and keys that are meant to be public are not reported. A framework is an information note, because the page does not show whether it is patched. Based on [SANS](https://isc.sans.edu/diary/33150) honeypot logs and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Runs under `engage` when `leaks` is in the RoE `checks` (it is by default).

It also checks two things that depend on how the site is run:

- **WebSockets that other websites can open:** it finds WebSocket addresses in the pages and scripts, and opens each one with a made-up `Origin`. It sends nothing after that. A connection that needs the session cookie is medium; one open to everybody is low, because it may be meant to be public. Runs when `websocket` is in the RoE `checks` (it is by default).
- **Cache poisoning:** it sends a made-up `X-Forwarded-Host` and then asks again without it. If the made-up host comes back, the cache gives one visitor's page to others. It only uses addresses with a random query value, and an ordinary request always goes first, so real visitors should not get a test page. A page whose cache ignores the query is left alone, and the step says so. One small risk remains: if such a cache drops its copy between two requests, a visitor could see a broken link until it refreshes. Leave `cache` out of the `checks` if that matters. Runs when `cache` is in the RoE `checks` (it is by default).

When you log in, it also lists **forms without a CSRF token**, which another website may be able to submit as your user. It only reads the pages. Runs with the `cookies` check.

For a site built with JavaScript, add `browser` to the `checks` and run `pip install "webscout-agent[browser]"`. WebScout then opens the site in the Edge or Chrome on your computer, clicks buttons and fills search boxes, so it can test what plain links do not show. The browser has no network of its own: every request goes through the same scope lock, and only GET requests are sent. It does not click buttons named like "Delete", "Pay" or "Log out", but a badly built site can still change something on a GET request, so try it on a test copy first. It adds up to about 2 minutes.

**Shop check** is for owners who are not technical. It runs only the gentle checks (headers, CORS, cookies, exposed files, leaked keys), so it suits a site with customers on it. Every scan, gentle or full, opens with a plain verdict ("Fix these first", "Couldn't check everything" or "No serious problems found") and the top 3 fixes in everyday words. The wording is fixed text, so it needs no AI, and it never claims a site is safe.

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

It lists every issue with its verdict, evidence and fix, most severe first, and says plainly when a run was incomplete. It ends with a short checklist of things only you or your developer can confirm, such as how prices and payments are checked. All page and model text is HTML-escaped, so a report about an XSS bug can't run that script when you open it.

When a live model is configured (`--live` or `--ollama`), the model **writes the executive summary** at the top of the report from the confirmed findings — their severity, title and location, never raw evidence — and the report labels it as AI-written. Without a model, a rule-based summary is used instead, so the report is never blank and never waits on the network. Either way, every technical finding below the summary is still confirmed in code.

## Fix proposals

```bash
webscout engage http://127.0.0.1:3000 --db scan.db
webscout fix --db scan.db --repo ../my-site           # auto-detects the platform
webscout fix --db scan.db --repo ../my-site --server netlify   # or override it
```

Writes the missing security headers as a file in the site's repo and prints the commands to open a pull request. It never pushes, merges or touches a live server, and never overwrites a file. XSS and SQL injection depend on the app's code, so it says what to change instead of guessing. Issues judged a false alarm get no fix, but are listed for you to check by hand, because the AI sometimes dismisses a real one.

It writes the fix in the format your stack uses, detected from the repo's own marker files: `.htaccess` for **Apache**, a conf snippet for **nginx**, a `_headers` file for **Netlify** and **Cloudflare Pages**, a `headers` block in `vercel.json` for **Vercel**, or `<meta>` tags for a plain **static** host. Pass `--server` to override. The Apache, Netlify, Cloudflare and Vercel files apply on the next deploy; the nginx file has to be `include`d and the static tags copied into each page. Check the Content-Security-Policy against your pages first, then scan again after deploying.

## JSON output (scripts and CI)

```bash
webscout scan http://127.0.0.1:3000 --json
```

Prints the findings as JSON - each with title, severity, url, evidence and fix (plus the agent verdict when run with `--agent`) - so you can gate a build or feed another tool. With `--db`, the save message goes to stderr so stdout stays pure JSON.

`--fail-on <severity>` makes the scan exit non-zero when any finding is at or above that level (`critical`, `high`, `medium`, `low`, `info`, or `never` - the default, off), so a scan can gate a build directly.

## In CI (GitHub Action)

Scan a site you own on every deploy and fail the build when something regresses. It runs `webscout scan --gentle`: security headers, CORS, known-vulnerable software, exposed files, leaked keys and cookies. It does **not** test for XSS, SQL injection or other attacks, so a passing build does not mean the site is safe; run `webscout engage` for those. The action runs entirely in your own workflow - it never sends your site to a third party.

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
      - uses: Yashvardhan0505/webscout-agent@v0.9.0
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

## Checking what bots attacked

```bash
webscout bots http://127.0.0.1:8200 --caught caught.json
```

Reads the export of an AI bot trap (a separate demo project) and runs WebScout's own check on each place the likely bots attacked: SQL injection, reflected XSS or exposed files. Each place gets one plain result: weakness confirmed, possible weakness, none found or **not tested**. Attackers wrote that file, so nothing in it is replayed and it cannot change the target. Ownership proof and the rules file apply as usual. Attacks sent through a form (POST) are listed as not tested.
