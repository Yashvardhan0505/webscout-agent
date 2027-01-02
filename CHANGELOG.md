# Changelog

All notable changes to WebScout Agent are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added

- A `browser` check, off unless you turn it on in the rules file. It opens the site in the Edge or Chrome already on your computer, so pages and addresses that JavaScript builds are tested too. Every request still goes through the scope lock, and only GET requests are sent. Install it with `pip install "webscout-agent[browser]"`. The Windows app and the web app do not have it yet.
- A logged-in scan looks for forms without a CSRF token. It only reads the pages.

### Changed

- WebScout opens different kinds of page first. On a simulated shop with 200 products, 30 links used to reach 3 of 15 kinds of page and now reach 14.
- It follows up to 100 links to find pages, not 30. A scan of a larger site finds more and takes longer. Set `max_links` in the rules file to change it.
- An answer that is not a web page, such as a data API, uses only half a link of that limit.

### Fixed

- A logged-in scan now sees how the session cookie is set. Before, the site had already sent it at login, so a session cookie that scripts can read was missed.

### Documentation

- "What it misses" now states the link limit, and the weak result on a practice site WebScout had not seen before.

## [0.9.0] - 2027-01-02

### Added

- A check for WebSockets that any other website can open, and whether they rely on the visitor's session.
- A check for cache poisoning through `X-Forwarded-Host`. It uses made-up addresses, so real visitors should not get a test page.
- Four more questions in "Check these yourself": login tokens, usernames, random generators and fake IP addresses.
- "Attacks to prevent": how to prevent eight attacks WebScout does not test, such as traffic floods and request smuggling.

## [0.8.0] - 2027-01-02

### Added

- The Windows app has a dark mode. It follows the Windows setting until you choose with the button at the top.

### Changed

- The Windows app has a new design: a guided start page, live progress while a scan runs, a count of problems by
  severity, and a layout that adapts to small windows. Motion is off when Windows animations are off.

### Fixed

- API addresses written in a script after a host placeholder, such as `${host}/search?q=`, are now tested. Before,
  they were skipped, so the SQL injection in Juice Shop 20.5.0 was missed.

## [0.7.0] - 2026-12-31

### Added

- `webscout scan --gentle` also looks for exposed files, leaked keys and unsafe cookies on every page it finds,
  with no attack-style tests. A scan that could not finish exits with an error, so it never looks like a pass.

### Changed

- The GitHub Action runs these gentle checks. Before, it checked only headers, CORS and known-vulnerable
  software on the start page, so a build that passed before may now fail.

## [0.6.1] - 2026-12-31

### Fixed

- The GitHub Action now prints its findings when they fail the build. Before, the step stopped with no reason shown.
- The Action's description fits GitHub Marketplace's length limit.

## [0.6.0] - 2026-12-31

### Added

- Pages listed in `/sitemap.xml` are scanned too, under the same scope, risky-link and page limits.
- Exposed `.npmrc` files that hold an npm token are reported. The token is never shown.
- The opt-in form check now finds command injection on Windows servers.
- Sites left in development mode, which show their code details on error pages, are reported (Django, Rails).
- Every report, and the results in both apps, end with a checklist of things a scan cannot judge, such as
  prices, payments and uploads.

### Changed

- A missing HSTS header is only a note on domains where browsers always use HTTPS, such as `.dev`.
- The README is shorter and starts with a scan you can try in a minute. The details moved to `docs/guide.md`
  and `docs/results.md`.
- Added a contributing guide and issue forms.

## [0.5.0] - 2026-12-24

### Added

- **Shop check**, for owners who are not technical: a button that runs only the gentle checks, with
  no attack-style tests.
- Every scan now opens with a verdict ("Fix these first", "Couldn't check everything" or "No serious
  problems found") and the top 3 fixes in plain words, in the app, the web app and the HTML report.
  It works without AI and never says a site is safe.
- `webscout bots <target> --caught caught.json` reads an AI bot trap's export and runs the matching
  safe check on each place the bots attacked. The file is treated as hostile: nothing in it is
  replayed, and it cannot change the target.
- SQL injection is now tested on pages where part of the content changes on every load.
- Reflected XSS inside JavaScript: script tags, event handlers and `javascript:` links.
- Ids in the path, such as `/item/5`, are tested like query values, also in the two-account IDOR check.
- Forms with dropdowns, dates, numbers, length limits and common patterns are filled in with valid
  values, and dropdowns are tested as inputs too.
- `private` in the rules file: `engage` reports any page under those paths that opens without a login.
  With a login, it also notes pages with an id in the address that anyone can open.
- `form_values` in the rules file: a valid value for a form field with an unusual format.

### Fixed

- A site that refused the scan (HTTP 429 or 503, or a firewall's 403 to a test) could look clean. It
  now counts as not tested.

### Changed

- `scan` refuses a rules file that lists `private` paths, because only `engage` checks them.

## [0.4.1] - 2026-12-23

### Fixed

- **Inputs could go untested without a word.** Each check stopped after 40 requests, so path
  traversal covered about 4 inputs and SQL injection about 6. The limit is now 400, and
  `/item?id=1` and `/item?id=2` count as one input.
- The app and every report now say how many pages, scripts or inputs a check skipped, whether from
  a limit or because the site did not answer. A report with gaps no longer gets an A.
- CORS, cookie, template-injection and boolean SQL-injection findings are re-tested in code, so
  they no longer read "unconfirmed" without an AI model.
- Software on CISA's list is now INCONCLUSIVE, not CONFIRMED: a version label is not proof of a hole.

## [0.4.0] - 2026-12-23

### Added

- **Leaked keys and AI tools**, a new check for what automated attackers look for now: secret keys
  in pages and scripts, AI model endpoints and MCP servers open to anyone, a public Vite
  development server, and frameworks on CISA's known-exploited list. Keys are never repeated in
  the report, the log or an AI prompt.
- Exposed files now include AI coding-tool configs, `.env.local`, `.env.production` and Spring Boot
  admin pages.

### Fixed

- WordPress and Drupal were merged into one entry in the bundled CISA catalog.

## [0.3.0] - 2026-12-23

### Added

- **A third way to prove ownership:** a meta tag in the `<head>` of the site's home page. Only the
  home page counts, and only its head, so text that visitors post cannot prove a site.
- The Windows app saves the proof file for you, copies the tag or DNS value, and checks for an
  existing proof by itself, so a site proven once unlocks without a click.

### Fixed

- Ownership checks now follow a redirect from `http` to `https` on the same host. An address typed
  without `https://` used to fail even with the file in place.
- A failed check now says why: not published yet, a different line, blocked, or forwarded elsewhere.
- A proof file saved by Notepad with an invisible byte-order mark is accepted.

## [0.2.0] - 2026-12-23

### Changed

- **The Windows app is now a native program** (Qt) instead of the web app in a browser window. It
  no longer needs Edge or Chrome, runs no local web server, and opens faster. Scans can be stopped,
  and what was found until then is kept. `webscout serve` is unchanged.
- Opening WebScout again brings the open window forward instead of adding a second one.
- A login section that is only partly filled in now says so, instead of scanning logged out.
- The release check opens the installed app's window and closes it, so an app that cannot start
  can no longer be published.

## [0.1.7] - 2026-12-23

### Added

- **Paste an AI key into the app** instead of editing a `.env` file. The key is checked first with
  a free request. On Windows it is kept encrypted for that Windows account and can be removed with
  one click; elsewhere it is never written to disk.

### Fixed

- **Windows app: "can't reach this page" when opened from the installer.** Edge restarts itself
  when an installer starts it, so the process WebScout had launched ended while the window stayed
  open. WebScout took that as the window closing and stopped its own server. It now watches the
  browser profile's lock file, which stays until the window really closes.

## [0.1.6] - 2026-12-23

### Changed

- Windows app: re-open the window if it never reaches the loading page. This was meant to fix the
  "can't reach this page" error but was based on a wrong diagnosis and did not; see 0.1.7.

## [0.1.5] - 2026-12-23

### Changed

- The reflected-XSS attribute check now covers **single-quoted** attributes as well as
  double-quoted ones. A single combined probe carries both a raw `'` and a raw `"`, and a
  finding is reported only when the quote that actually *delimits* the attribute survives
  unescaped — so a harmless non-delimiter quote (a raw `'` left inside a `"..."` value) is
  never a false positive. Same request budget as before (one attribute probe per input).
- API discovery reads more of a JavaScript app's addresses: it now finds any site-
  relative path that carries a query parameter in a string literal (including a
  backtick template literal's fixed prefix), not only paths under `/rest` and `/api`,
  so the XSS and SQL-injection checks reach more endpoints that have no plain link.
  URLs assembled at runtime still need a real browser and are out of scope.
- The opt-in POST-form checks (stored/reflected XSS, create-time SQL errors) fill a
  form's other fields with a valid, type-appropriate placeholder instead of leaving
  them empty, so a form with more than one required field now submits and its stored
  XSS is found.
- The login SQL-injection bypass check (opt-in) no longer relies on the failed login
  being a non-2xx status: it compares the injected attempt's outcome (redirect target,
  else status) against two different wrong logins, so a form that answers 200 on failure
  and redirects after a good login is now caught. It stays false-positive-free - an
  injected value that is rejected (4xx) or redirected back to the login page is not a
  bypass.
- The no-error SQL-injection check covers more cases without new false alarms: it
  probes numeric-context inputs (`... AND 1=2`, no quotes), strips the probe in its
  encoded forms before comparing so a page that echoes the input escaped no longer
  hides the result, and skips a page that changes between two identical requests
  (a CSRF token or clock) instead of guessing from the churn.
- The crawler spends its request budget on real pages: it never fetches non-HTML
  files (stylesheets, images, PDFs, archives, README/`.md`, `.yml`), and it visits
  low-value pages (source viewers, help, docs, `about`, `phpinfo`) only after the
  feature pages. On DVWA this cut the links left at the limit from ~22 to 6.

### Added

- Choice of AI provider: alongside Claude (`--live`) and a local Ollama model (`--ollama`),
  a scan can now use OpenAI (`--openai`, default `gpt-4o-mini`, or `--openai gpt-4o`). The
  brain is a small `decide`/`narrate`/`rank_inputs` interface, so all three plug in the same
  way and the checks and safety never change with the model. New `[openai]` extra.
- Live AI in the web/desktop app: when `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is set, a
  "Use AI" toggle (with a provider picker when both keys are present) runs the scan with the
  real brain, so the AI-written summary and page prioritisation actually fire in the app. Off
  by default and hidden without a key — the app still runs fully offline on the free stub.
  The installer now bundles both AI SDKs so the toggle works in the shipped Windows app.
- Eval for the AI-written executive summary (`lab/ai-summary/summary_eval.py`), the
  counterpart to the judge eval: it scores each summary in code — grounded (no invented
  finding/number), leads with the worst severity, 2–4 sentences with no markdown — runs
  the real report path, and `--selftest` checks the scorer with no model.
- CSRF exposure via `SameSite=None` session cookie: the cookie check now flags a session
  cookie explicitly set `SameSite=None` (medium) — the browser sends it on cross-site
  requests, so without a CSRF token another site can act as the logged-in user. This is
  the reliable, browser-independent CSRF signal; a static form-level scan was deliberately
  not added, as modern browsers' SameSite=Lax default makes "tokenless POST form" a false
  positive on most apps.
- Session-fixation check: when a login is configured, flags a session cookie whose value
  is unchanged across the login boundary (the pre-auth id is still valid once
  authenticated). Zero extra requests — it reads the session cookie before and after the
  login WebScout already performs — and zero-FP: it fires only on the exact-same-value
  case. Runs automatically whenever a login is set.
- AI-prioritised probing: with a live model, the active checks' request budget is spent
  on the pages the model judges most promising first. Bounded by design — the model only
  reorders already-discovered, scope-filtered pages (never adds a URL or widens scope),
  SafeClient still gates every request, and any page left out is kept last so nothing is
  skipped. New `rank_inputs()` on the brains and `prioritise()` helper. No-op without a
  model or on failure (discovered order kept).
- AI-authored executive summary: with a live model (`--live`/`--ollama`), the model
  writes the client report's executive summary from the confirmed findings (severity,
  title and location only — never raw evidence), and the report labels it as AI-written.
  Falls back to the rule-based summary with no model or on any failure. New `narrate()`
  method on the Claude and Ollama brains; `html_report(..., ai_summary=True)`.
- Server-side template injection (SSTI) check: a safe arithmetic-differential probe
  that sends `{{a*b}}` / `${a*b}` / `#{a*b}` with random factors and flags an input
  only when the product is computed in place of the expression (not echoed). Active
  GET check under `engage`, gated by `ssti` in the RoE checks (on by default).
- CORS misconfiguration check: a safe, read-only probe that sends a made-up `Origin`
  and flags a server that reflects it into `Access-Control-Allow-Origin` (medium, or
  high when credentials are allowed), or that combines `*` with credentials. A plain
  `*` public API is not flagged. Runs in both `scan` and `engage`.
- Client-ready HTML report: the report now opens with a plain-language cover - a
  letter grade (A-F) from the worst finding, a short summary of what was found and
  what to do next, and an optional "Prepared by" line for a freelancer or agency's
  name - above the technical findings, so it can be printed to PDF and handed to a
  non-technical client. The web app has a "Prepared by" field for the branding.
- Stack-aware fixes: `webscout fix` now writes security-header fixes in the format
  the site's host uses - a `_headers` file for Netlify and Cloudflare Pages, a
  `headers` block in `vercel.json` for Vercel, alongside the existing Apache, nginx
  and static-`<meta>` outputs. It detects the platform from the repo's marker files
  (`netlify.toml`, `vercel.json`, `wrangler.toml`, ...), so `--server` is now optional
  and overrides the guess. Netlify, Cloudflare and Vercel set real HTTP headers, so
  every missing-header finding is fixable there, not just the two a static host allows.
- Change detection: `webscout diff --db <file>` compares a target's two most recent
  saved scans and lists what newly appeared and what was fixed. With `--fail-on
  <severity>` it exits non-zero only when a *new* finding is at or above that level,
  so a scheduled scan fails CI on a regression rather than on the same known issues
  every run. Severity is part of a finding's identity, so one that gets worse counts
  as new; the first scan has no baseline and passes.
- A GitHub Action (`action.yml` at the repo root) and a `scan --fail-on <severity>`
  flag, so a scan can gate CI: run WebScout against a site you own on a schedule or
  per deploy, and fail the build when any finding is at or above the chosen severity.
  The action reads its inputs from the environment (never interpolated into the shell)
  so a crafted url or token cannot inject commands, and it runs entirely in your own
  workflow without sending the site anywhere.
- The web app (`webscout serve`) can now scan as a logged-in user: an optional login
  (form URL, username, password, and the text shown only once logged in) runs the
  sign-in and the broken-access-control check, not just public pages. It also raises
  the per-request timeout for remote hosts and explains a timed-out step as a sleeping
  free host, so scanning a real site over the internet is less likely to fail silently.
- Stays current with new CVEs two ways. `--nuclei-update` refreshes the Nuclei
  template set before a scan, so community checks for new CVEs are included (off by
  default to stay offline and reproducible). And every scan now cross-references the
  software a site reveals in its `Server` / `X-Powered-By` headers against CISA's
  Known Exploited Vulnerabilities catalog, flagging components with known-exploited
  CVEs (an advisory to verify the version, not a vulnerability claim, since the
  catalog has no version ranges). Refresh the bundled catalog with `webscout
  kev-update`.
- A horizontal IDOR check (`idor`, opt-in, needs two test accounts): for each of
  account A's URLs that carries an id-like value, it requests the same URL as
  account B and reports any object B can read that belongs to A. Configure a
  second account with `login2` in the RoE and `WEBSCOUT_PASSWORD2` in `.env`.
- An access-control check (`access-control`, on by default, needs a login): it
  re-requests each page mapped while logged in with no session and reports any that
  still serve their logged-in content to an anonymous visitor — a missing
  authentication check, confirmed in code by a second cookie-less fetch.
- A path traversal / file inclusion check: it reads a known-safe system file
  (never /etc/passwd) through each input and confirms the hit in code. Finds and
  confirms the bug on DVWA's file-inclusion page.
- OS command injection detection in the opt-in `post-write` check: it submits an
  arithmetic `echo` the shell must compute, so a reflected payload cannot fake a
  hit. Found and confirmed on DVWA's command-execution page.
- Remote file inclusion with code execution: a `data://` stream wrapper carries
  PHP that prints a computed product, so only real execution (not reflection) can
  match. Reported as critical and re-proved in code. Found and confirmed on DVWA's
  file-inclusion page, where it now outranks the plain path-traversal finding.
- Reflected XSS in an HTML attribute: a probe detects a double quote that survives
  inside a tag, catching attribute-context XSS even where `<` and `>` are escaped.

### Fixed

- Blind (boolean-based) SQL injection is now found on a page that does not
  reflect its input: the page comparison stripped a short probe value like "1"
  from one response only, so two identical pages looked different. Confirmed on
  DVWA's `sqli_blind` page.
- After a failed login, later steps now say "not logged in" instead of
  "'' is outside the allowed scope".

## [0.1.4] - 2026-12-23

### Security

- Links that look like they delete or change something are now refused in every scan,
  not only when logged in.
- The rules file rejects unknown settings, unknown checks and a quoted
  `allow_state_changing: "false"`, which used to count as true.
- Responses are cut at 5 MB, so a link to a huge file cannot fill the memory.

### Added

- A "Weak Content-Security-Policy" finding, for a policy that does not stop injected scripts.
- README: a "What it misses" section.

### Changed

- The web app keeps your ownership token for each site in `~/.webscout/tokens.json`, so
  reopening it no longer asks for a new one.
- High and critical findings are confirmed one by one. One "false alarm" no longer
  marks others with the same title.
- In the web app's JSON report, `scanners` now lists every step of the scan.

### Fixed

- Scanning `http://` judged the redirect to HTTPS instead of the site. A redirect to
  another host now stops the scan and names the address to use.
- The web app's JSON report said "ok" when the scan had failed, and so did a crashed Nuclei.
- CSRF cookies were reported as stealable login cookies, and a cookie with "secure" in
  its name passed the Secure check.
- Headers with a useless value, such as HSTS `max-age=0`, counted as protection.
- A proven open redirect was reported as "unconfirmed" when no AI was used.
- Stored XSS and SQL injection in a form had no fix advice.
- `checks: []` in the rules file turned every check on. A rate of 0 crashed the scan.

## [0.1.3] - 2026-12-23

### Added

- **Windows app**: `WebScout-Setup.exe` installs WebScout with everything it needs, no
  Python required. It opens in its own window and stops when you close it.
- WebScout has its own icon.

### Changed

- **New web app look**: a dark glass workspace, inspired by Decepticon's, with the
  scan plan and activity updating live beside the findings.
- The app now needs Streamlit 1.50 or newer.

### Fixed

- The web app said "No issues were confirmed" when checks had failed to run, for
  example because the site was down. It now says the scan is incomplete.
- Findings from one site stayed on screen after you typed another target.
- `webscout serve` accepted connections from the whole network. It now listens on
  this computer only, and no longer asks for an email on first run.

## [0.1.2] - 2026-12-22

### Added

- **Paste-ready fixes**: every missing-header finding now shows the exact nginx
  and Apache directive to paste, next to the one-line hint — in the scan output,
  `scan --json` (a new `config` field per finding), the HTML report, the engage
  report, and the web app. Findings whose fix is code (XSS, SQL injection) are
  unaffected.

## [0.1.1] - 2026-12-22

### Added

- **Web app**: `webscout serve` opens a browser UI to scan a site you own —
  prove ownership (the Scan button stays locked until it verifies; local sites
  are exempt), pick the checks, see each finding with its fix, and download the
  HTML or JSON report. It reuses the same pipeline the CLI uses. Streamlit is an
  optional extra: `pip install "webscout-agent[app]"`.

## [0.1.0] - 2026-12-22

First public release: a terminal agent that scans a website you own for security
problems, confirms them with evidence, explains the fix, and never edits a live
site itself.

### Added

- **Ownership gate** before any scan of a remote target - a DNS TXT record or a
  file at `/.well-known/webscout-verify.txt`; local targets are exempt.
  `webscout token` mints a token and `webscout verify` checks it is live.
- **Rules of Engagement** (YAML): one host and its ports, a request rate cap, the
  checks allowed to run, an AI budget, an optional test login, and paths to avoid.
- **Safe HTTP client**: scope lock, refusal of risky links (logout/delete/reset),
  rate limiting, no redirect following, and an audit log of every request.
- **Passive checks** (`scan`): missing/weak security headers, with Nuclei and the
  ZAP baseline as optional external scanners.
- **Active checks** (`engage`): reflected XSS, error- and boolean-based SQL
  injection, exposed files, open redirects, and cookie flags - all safe GET probes.
- **Login SQL injection** (opt-in `auth-post`): probes a login POST for an auth
  bypass or error, and confirms it in code by replaying the request.
- **POST-form checks** (opt-in `post-write`, double gated by `allow_state_changing`):
  stored/reflected XSS and create-time SQL errors; never PUT/DELETE, payloads
  marked, submissions capped - for a disposable test copy only.
- **API/SPA discovery**: reads the site's own script files for `/rest` and `/api`
  endpoints when there are no plain links to follow.
- **Verdicts**: confirmed in code where possible, otherwise judged by a pluggable
  brain - a free stub, Claude (`--live`), or a local Ollama model (`--ollama`).
- **Reports**: a self-contained HTML report with a fix for every finding, terminal
  output, and `scan --json` for scripts and CI.
- **Fix proposals** (`fix`): writes reviewable security-header fixes into a repo
  and prints the git/PR steps - it never pushes or merges.
- **Install**: `pip install webscout-agent`, exposing the `webscout` command.

[0.1.0]: https://github.com/Yashvardhan0505/webscout-agent/releases/tag/v0.1.0
