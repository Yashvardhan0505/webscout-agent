# Results and limits

What WebScout was tested on, how well its AI judges findings, and what it still misses. Back to the [README](../README.md).

- [Proven over the internet](#proven-over-the-internet)
- [Single-page apps](#single-page-apps)
- [Compared with ZAP](#compared-with-zap)
- [What it misses](#what-it-misses)
- [Does the AI help?](#does-the-ai-help)
- [What I learned](#what-i-learned)

## Proven over the internet

Beyond the local practice sites, WebScout has been run against a live host on the public internet: a deliberately vulnerable app deployed on a free [Render](https://render.com) instance. Over the real network — DNS, TLS, and the ownership-verification flow — it proved ownership via `/.well-known/webscout-verify.txt`, then confirmed **9 findings** (reflected XSS in two parameters, an open redirect, PHP flagged against CISA's KEV catalog, and five missing security headers) with **zero false positives**, every confirmation settled in code. The host's CDN edge rewrote the `Server` header, but the KEV check still fired on `X-Powered-By` — a proxy can mask one fingerprint but not another. Full run: [lab/live-target/RESULTS.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/live-target/RESULTS.md).

It has also been pointed at a real application it was never tuned on — **OWASP Juice Shop**, an Angular single-page app with a REST backend. With almost no plain links to crawl, WebScout read the app's own JavaScript to discover its API and found a real, documented **SQL injection** at `/rest/products/search`, alongside an open `/ftp` folder listing and an exposed `/metrics` page — zero false positives. It's a teaching app, not production software, so this proves WebScout generalizes to code it wasn't built for, not that it found a zero-day in the wild. Details: [lab/oss-scan/NOTES.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/oss-scan/NOTES.md).

And on a **real site that isn't broken on purpose**: [Spot the Bug](https://github.com/Yashvardhan0505/spot-the-bug), a game I run on Cloudflare Workers. WebScout proved ownership from a home-page tag, confirmed one missing header (HSTS), and came back clean after a one-line fix. The finding was correct, though its real impact there is small, because browsers already force HTTPS on every `.dev` address. Full run: [lab/real-site/RESULTS.md](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/real-site/RESULTS.md).

## Single-page apps

Many modern sites build their pages with JavaScript, so there may be no plain links to follow. WebScout also reads the site's own script files for API addresses, then tests those. Here it is on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), another practice site, with no outside scanner and no address given by hand. Some lines are left out.

```text
webscout> /run
[x] 1 page(s) found, 3 API endpoint(s) from scripts
[x] 1 SQL-injection finding(s)
[>] Confirm [high] SQL injection (error-based) at .../rest/products/search?q=1%27
[x] CONFIRMED (checked in code): the same proof came back. Fix: use a parameterised query ...
```

It started with one page, and reading the scripts led it to a real SQL injection in 7 seconds. It finds any address with a parameter written out in the script, but not one put together while the page runs, and it does not test forms that submit with POST unless you turn that on in the rules file.

## Compared with ZAP

Both tools scanned DVWA at its "low" level, logged in. ZAP 2.17.1 ran on 21 December 2026 with its active scan capped at 10 minutes, and it reached the cap. WebScout ran on 2 January 2027: 25 seconds on its own, and about 65 seconds with the optional `browser` check.

| Found | ZAP | WebScout | WebScout with `browser` |
|---|---|---|---|
| SQL injection | 3 pages | 2 pages | 2 pages |
| Reflected XSS | 3 pages | 1 page | 2 pages, 3 inputs |
| Remote file inclusion | Yes | Yes | Yes |
| Open redirect | Yes | Yes | Yes |
| Session ID not changed at login | No | Yes | Yes |
| Forms without a CSRF token | 5 pages | 7 pages | 7 pages |
| Error messages that show debug details | Yes | No | No |
| Command injection, stored XSS, DOM XSS | No | No | No |

ZAP found more SQL injection and debug details. The browser check found two XSS inputs that ZAP did not report, on a page opened by a JavaScript button. On Juice Shop the browser check opened 6 pages and not 1, but found no new issues. The third SQL injection is in a form that looks like a login, which WebScout skips on purpose and counts as not tested. ZAP's other two XSS pages use POST forms, which WebScout leaves alone unless you allow it in the rules file.

Read this with care: it is one site, which was also used while building WebScout, and the two scans ran at different speeds and on different days. A comparison on a site new to both tools was started but not finished.

## What it misses

A clean result does not mean a site is safe. These are known gaps, checked against small test pages:

- **SQL injection that shows no database error** is missed when nothing on the page stays the same between two loads. Those inputs are counted as not tested. A page where only parts change, such as a token or a clock, is now covered.
- **Login SQL injection** (opt-in) is still missed on a form that returns the same status *and* the same redirect for both a failed and a successful login, differing only in the page body.
- **XSS** that happens only in the browser (DOM XSS) is missed, because WebScout does not run the page. Input the server puts inside a script or an event handler is now checked.
- **Stored XSS** (opt-in) can still be missed when a required field has an unusual format. Dropdowns, dates, numbers, lengths and common patterns are filled in; for anything else, give a valid value under `form_values` in the rules file. A dropdown form on DVWA's medium level, with a known SQL injection hole, still gave no finding.
- **Large sites:** WebScout follows at most 100 links to find pages, and the report says how many links were left. It opens different kinds of page first, so many products do not crowd out the search page. Set `max_links` in the rules file to change the limit.
- **A site it had not seen before:** on [OWASP VulnerableApp](https://github.com/SasanLabs/VulnerableApp) 2.3.46, which lists 191 test pages and builds its menus with JavaScript, version 0.9.0 mapped 2 pages, left 162 links untested and reported only missing security headers. It found none of the listed injection bugs, because it never reached the pages that take input. The limit was 30 links then; the site has not been tested again since. Juice Shop and DVWA, used elsewhere on this page, were also used while building WebScout, so expect results on a new site to be lower.
- **Forms without a CSRF token** are looked for only when you log in. The site may check something else, such as the `Origin` header, so each one is a lead to look at, not proof.
- **JavaScript apps** are only partly covered: unless you turn on the `browser` check, WebScout reads the app's own scripts for the query addresses it calls (any path, not just `/rest` and `/api`), but with no real browser a URL assembled from pieces as the page runs is still not found.
- **Access control** is checked only when you log in (opt-in): a page open with no session, and — with two test accounts — one user reaching another's object by changing an id in the query or the path (not in a header, and missed on pages with a per-request token). WebScout cannot know that `/orders/5` is private and `/product/5` is not, so list private paths under `private` in the rules file (this works without a login too).
- **WebSockets** are found only when the address is written in the page or its scripts, plus Socket.IO's usual one.
- **Cache poisoning** is tried with one header, `X-Forwarded-Host`. Pages whose cache ignores the query are left alone.
- **Not tested at all:** business logic, file uploads, and the attacks under "Attacks to prevent" in the report, which gives advice only.

Run ZAP as well (`--zap`), and have a person test anything that matters.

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
- **The hosted models never cry wolf, and their one miss is code-covered.** All three Claude models confirmed zero false alarms as real; each dismissed the same real reflected XSS, which WebScout confirms in code anyway, so it never reaches the model in a real scan. Haiku is the sweet spot: most right answers, for about a twentieth of a cent per finding.

So the AI is a weak sorter, not a safety net — which is why WebScout leans on it least for judging: headers, redirects, XSS, SQL injection and path traversal are confirmed in code, and anything the model doubts is kept and marked to check by hand. [Method, per-model answers and earlier rounds](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/dvwa/ai-judgement/NOTES.md).

Where the model earns its place is as the report's **author**: with a live model configured, it writes the client-facing executive summary from the confirmed findings (see [Report](guide.md#report)). That is the right division of labour — code decides what is true, the model puts it in plain language for a non-technical reader. The summary has its own reproducible eval, the counterpart to the judge eval above: [`lab/ai-summary/summary_eval.py`](https://github.com/Yashvardhan0505/webscout-agent/blob/main/lab/ai-summary/summary_eval.py) scores each summary in code — is it *grounded* (no invented finding or number), does it *lead with the worst severity*, is it *2–4 sentences with no markdown* — and `--selftest` checks that scorer with no model.

A live model also **drives** the probing a little: before the active checks run, it ranks the discovered pages so the limited request budget is spent on the most promising first. This is deliberately bounded — the model only *reorders* pages the crawler already found and that are already scope-filtered; it can never add a URL or widen scope, SafeClient still gates every request, and any page it leaves out is kept (just last), so nothing discovered is skipped. On the small practice sites this changes little; it matters on a large site with more inputs than the budget can reach.

## What I learned

- **Code beats the AI where code can decide.** Missing headers are now checked in code: 8 of 8 right every time, where the model got 7. The model also called a real XSS bug a false alarm after WebScout's own test had proven it, so code now confirms those too.
- **Two of my improvements failed.** I set a pass mark before each test. Showing the AI more of the page found more real issues, but it missed the mark both times, so I took it out.
- **Ollama can hide lost text.** When a page is too big for the model's memory, it drops part of it and answers anyway. WebScout now refuses to trust that answer.
- **My own scanner cried wolf.** While recording this demo, it reported SQL injection on a help page that only mentions database errors. It now tries a harmless control value before reporting anything.
