# Baseline scan 1: ZAP baseline vs Juice Shop

- **Date:** 2026-12-21
- **Target:** OWASP Juice Shop 20.5.0, local Docker, reached only through the internal `lab` network (no internet)
- **Tool:** ZAP stable, `zap-baseline.py` (spider + **passive** checks only, nothing sent that changes data)
- **Raw reports:** `zap-juice-shop.html` (open in a browser), `.json`, `.md`
- **Result:** 59 checks passed, 3 warnings, 0 failures

## What ZAP reported

| # | Finding | ZAP risk | What it means in plain words | Real fix |
|---|---|---|---|---|
| 1 | Content Security Policy (CSP) header not set | Medium | The site doesn't tell the browser which scripts are allowed to run. If an attacker sneaks a script in (XSS), nothing stops the browser from running it. | Send a `Content-Security-Policy` header, e.g. via the `helmet` package in Express |
| 2 | Cross-domain misconfiguration | Medium | The server answers `Access-Control-Allow-Origin: *`, so any other website can read its responses from a visitor's browser. | Allow only your own domains in the CORS settings |
| 3 | Modern web application | Info | Not a problem. ZAP is saying the site is a JavaScript app, so its simple crawler probably missed pages. | Use ZAP's AJAX spider or a browser-based crawl |

## What ZAP missed or under-reported (checked by hand)

| # | Problem | Evidence | Why it matters |
|---|---|---|---|
| A | **Stack traces leak on error pages** | `/ftp/encrypt.pyc` returns an error page showing `/juice-shop/build/routes/fileServer.js:68:18` and Express internals. ZAP's "Application Error Disclosure" check marked it **PASS**; the paths only appeared buried inside finding 3. | Tells an attacker the framework, file layout and code paths. CWE-209. |
| B | **Open file directory** | `/ftp/` lists every file: backups (`package.json.bak`, `coupons_2013.md.bak`), a password database (`incident-support.kdbx`), and a confidential `acquisitions.md`. Not flagged at all. | Anyone can browse and download internal files. CWE-548. |

## Lessons for our project

1. **A passive scan sees very little.** Juice Shop has 100+ known vulnerabilities; this scan raised 3 warnings, one of which isn't a problem.
2. **Scanners mislabel things.** Problem A was in ZAP's own output, under the wrong heading. An AI agent that reads the evidence would have caught it. That's exactly our "Proof, not guesses" angle.
3. **The simple crawler can't see JavaScript-app pages.** We need the AJAX spider (or a browser crawl) next.
4. **Risk labels need context.** "Medium" for CSP is fair on its own; combined with an XSS hole it becomes serious. Ranking needs the whole picture.

# Baseline scan 2: ZAP baseline + AJAX spider vs Juice Shop

- **Date:** 2026-12-21
- **Tool:** same passive baseline, plus the AJAX spider (a headless browser clicks through the app), 3 minutes
- **Raw reports:** `zap-ajax-juice-shop.html`, `.json`, `.md`
- **Result:** 268 URLs crawled, 53 passed, 9 warnings, 0 failures (scan 1: 3 warnings, 13 URLs with findings; scan 2: 23)

## Verdict on each finding (checked by hand)

| Finding | ZAP risk | Verdict | Why |
|---|---|---|---|
| Off-site redirect `/redirect?to=` | **High** | **Right place, wrong proof** | ZAP flagged a redirect to an *allowed* GitHub URL, which is intended. But a crafted link `to=https://example.com/?x=<allowed URL>` really does redirect to example.com: the allowlist only checks the URL *contains* an allowed address. The bug is real; ZAP didn't prove it. CWE-601. |
| CSP header not set | Medium | Real | Same as scan 1 |
| Cross-domain misconfiguration | Medium | Real | Same as scan 1 |
| Missing anti-clickjacking header | Medium | **Noise** | Only on `socket.io` background requests, which are never shown in a frame |
| Session ID in URL | Medium | **Noise** | The `sid` is socket.io's connection ID, not a login session |
| X-Content-Type-Options missing | Low | Minor | Only on `socket.io` requests |
| Private IP disclosure | Low | **Noise** | `192.168.99.100:3000` is a hard-coded sample value in the config, not this server's address |
| Timestamp disclosure | Low | **Noise** | Ordinary timestamps in API data |
| sessionStorage info | Info | Minor | Basket data stored in the browser |
| Modern web application | Info | Not a problem | Same as scan 1 |

**Still missed after scan 2:** the leaked stack traces (A) and the open `/ftp/` directory (B) from scan 1.

## Score so far (passive scans only)

| | Scan 1 | Scan 2 |
|---|---|---|
| Warnings raised | 3 | 9 |
| Real issues among them | 2 | 3 (CSP, CORS, open redirect) |
| Noise or not a problem | 1 | 4 + 2 minor |
| Real issues missed that we found by hand | 2 | 2 |

## Lessons

1. **More crawling = more findings, but also more noise.** Scan 2 found three times as many warnings; almost half were noise.
2. **The risk label can be right while the proof is wrong.** ZAP's "High" redirect finding pointed at a safe URL. Only a follow-up test showed the real bypass. That follow-up test is what our agent should do automatically.
3. **Context removes noise.** Knowing that `socket.io` requests aren't pages, or that `sid` isn't a login session, removes 3 false alarms. That's judgement an AI agent can apply.

# Baseline scan 3: Nuclei vs Juice Shop

- **Date:** 2026-12-21
- **Tool:** Nuclei v3.11.1, 14,633 templates downloaded; HTTP templates only, with `dos`, `intrusive`, `fuzz`, `default-login` and `brute-force` tags excluded; 60 requests/second max; no out-of-band callbacks
- **Safety:** templates downloaded in a separate run outside the lab; the scan itself ran on the internal `lab` network (no internet)
- **Raw results:** `nuclei-juice-shop.jsonl` (one JSON result per line, with the full request and response)
- **Result:** 16 results: 1 medium, 15 info

## Verdict on each finding (checked by hand)

| Finding | Nuclei severity | Verdict | Why |
|---|---|---|---|
| Prometheus `/metrics` exposed | Medium | **Real, new** | Anyone can read internal server stats (26 KB): request counts, error counts, startup details. Neither ZAP scan found it. |
| Public Swagger API docs | Info | **Real, worth fixing** | `/api-docs/swagger.yaml` describes the API to anyone. Fine for a public API, risky for an internal one. |
| Missing security headers (x7) | Info | Real, overlaps ZAP | Main page lacks CSP, Referrer-Policy and others (X-Frame-Options and X-Content-Type-Options are present). |
| `robots.txt` points to `/ftp` | Info | **The clue, not followed** | Nuclei pulled `/ftp` out of robots.txt but didn't check it. That's the open directory (B) from scan 1. |
| security.txt, Juice Shop detect, tech fingerprints, event listeners | Info | Not a problem | Facts about the site, not vulnerabilities. One fingerprint ("qm-system") looks wrong. |

**Side effect worth knowing:** the server's metrics showed **647 server errors (5XX)** after the three scans. Scanners hit broken paths hard; that's why we use rate limits and only scan targets we own.

# Scoreboard after 3 scans (passive/safe tools only)

| Real issue | ZAP basic | ZAP + AJAX | Nuclei | Found by hand |
|---|---|---|---|---|
| No Content Security Policy | ✅ | ✅ | ✅ | |
| Open CORS (`*`) | ✅ | ✅ | ❌ | |
| Open redirect (allowlist bypass) | ❌ | ⚠️ flagged, wrong proof | ❌ | ✅ proved |
| Stack traces on error pages | ⚠️ mislabelled | ⚠️ mislabelled | ❌ | ✅ |
| Open `/ftp/` directory with secrets | ❌ | ❌ | ⚠️ clue only | ✅ |
| `/metrics` exposed | ❌ | ❌ | ✅ | |
| Public API docs | ❌ | ❌ | ✅ | |

**Noise so far:** 4 false alarms from ZAP + AJAX, about 4 non-issues from Nuclei.

## Lessons

1. **No single tool wins.** Each found something the others missed. Our agent should run several and merge the results.
2. **Scanners collect clues but don't follow them.** Nuclei saw `/ftp` in robots.txt; ZAP saw stack traces. Neither took the next step. **Following clues safely is the agent's main job.**
3. **Most "info" results are facts, not problems.** The agent must separate them, or the report drowns the owner in noise.

## Next

- DVWA: same three scans, to see if the pattern holds on a different kind of app
