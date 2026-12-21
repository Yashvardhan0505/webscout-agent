# Baseline scan 4: logged-in ZAP scan of DVWA

- **Date:** 2026-12-21
- **Target:** DVWA (official image), security level **low**, local Docker, scanned from the internal `lab` network
- **Tool:** ZAP Automation Framework plan `zap-dvwa-plan.yaml`, run with `run-zap.sh`: crawl 2 min, passive checks, **active scan** capped at 10 min
- **Excluded on purpose:** logout, database setup, security level page, CSRF page (it changes the admin password), captcha page
- **Raw reports:** `zap-dvwa.html`, `zap-dvwa.json`

## First attempt failed, and why

The first run crawled only **9 pages**: ZAP wasn't logged in. The session cookie was fine (tested from the lab network); ZAP simply doesn't fill in `${DVWA_COOKIE}` placeholders inside replacer rules. With the cookie written directly into the plan, the crawl found **267 pages**. `run-zap.sh` now logs in, fills the cookie into a temporary copy of the plan, and deletes the copy afterwards.

**Lesson:** always check a logged-in scan is really logged in. A scan that silently runs logged out looks "clean" and is worthless. Our tool must verify this automatically.

## Real vulnerabilities found by ZAP (High)

| Finding | Where | Checked by hand |
|---|---|---|
| SQL injection | `sqli/` (id), `sqli_blind/` (id), `brute/` (username) | Accepted (DVWA low is known vulnerable) |
| Reflected XSS | `xss_r/` (name), `csp/` (include) | Accepted |
| Path traversal / file inclusion | `fi/?page=/etc/passwd` | ✅ returned `root:x:0:0:root:/root:/bin/bash` |
| Remote file inclusion | `fi/?page=http://www.google.com/` | ✅ the page pulled in Google's HTML |
| Open redirect | `open_redirect/` | Accepted |

Plus medium/low issues: missing security headers, weak CSP on the CSP page, error messages with debug details, server version leaks, a session cookie without HttpOnly/SameSite.

## What ZAP missed (DVWA modules)

| Module | Result |
|---|---|
| **Command injection** | ❌ Not reported. By hand, `ip=127.0.0.1;id` returned `uid=33(www-data)`: the server ran our command. The active scan hit its 10-minute cap (finished at 10:01), so the rule may never have run. |
| File upload | ❌ Not tested (ZAP doesn't upload files) |
| Stored XSS | ❌ Not reported |
| DOM XSS | ❌ Not reported (needs a browser) |
| Weak session IDs | ⚠️ Only cookie-flag warnings, not the predictable ID itself |
| Authorisation bypass, API, JavaScript | ❌ Not reported |
| CSRF, captcha | Skipped on purpose |

## Lab isolation note

The remote-include test worked because the **DVWA container itself can reach the internet** (it sits on a normal Docker network so its page can be published on 127.0.0.1). The **scanners** still have no internet. Fine for a lab; worth knowing, and worth mentioning in the README's safety section.

## Lessons for our project

1. **Logged-in scanning is essential** and must be verified, not assumed.
2. **Time limits hide gaps.** The 10-minute cap probably cost us command injection. The agent should spend time where clues point, not run every rule everywhere.
3. **A finding is only as good as its proof.** Our checks turned "Medium confidence" into hard evidence (`root:x:0:0`, `uid=33`). That's "Proof, not guesses".

# Baseline scan 5: logged-in Nuclei scan of DVWA

- **Date:** 2026-12-21
- **Tool:** Nuclei v3.11.1, logged-in (DVWA practice account, level low), from the internal `lab` network
- **Result:** inconclusive, and that is itself the finding.

## What happened

- Confirmed Nuclei reaches DVWA: a small targeted run detected PHP 8.6, Apache 2.4.71 (Debian), a missing-security-headers set, and robots.txt.
- The full run (10,187 templates at 20 req/s, 5 concurrent) **returned 0 results** even with the host-error cut-off disabled, and ran so slowly it was stopped after ~15 minutes.
- Likely cause: DVWA (Apache + PHP) is slow under many template requests. Nuclei's default behaviour is to mark a host that errors too often as unresponsive and **skip the remaining templates**, so a scan can finish "clean" while having tested almost nothing.

## Why this matters (the real finding)

A scanner can report **0 findings because it gave up on a fragile target**, not because the target is safe. A clean report is worthless if the scan didn't actually run. **Our agent must verify the scan completed and the target stayed responsive**, and treat "0 findings on a reachable, known-vulnerable app" as a red flag, not a pass. This is a strong README point and a concrete test case.

Nuclei's value in this project is confirmed on Juice Shop (it found the exposed `/metrics` and API docs that ZAP missed). On DVWA, ZAP's active scanner is the right tool because DVWA's bugs live in custom parameters, which signature-based Nuclei is not built to find. **Conclusion: tool choice depends on the target; run both and merge.**

# Phase 1 scoreboard (final)

Two apps, scanners alone. Chat keeps this at finding + location; raw payloads are in these notes and the raw report files.

| App | Scanner wins | Scanner gaps |
|---|---|---|
| **Juice Shop** | ZAP: no CSP, open CORS. Nuclei: exposed /metrics, public API docs | Both missed the open `/ftp/` folder and leaked stack traces; ZAP's open-redirect proof was wrong; ~4 false alarms |
| **DVWA (low)** | ZAP active scan: SQL injection, reflected XSS, path traversal, remote file inclusion, open redirect | ZAP missed command injection (time cap) and file upload; Nuclei skipped the host and found nothing |

**Phase 1 lessons, carried into the build:**
1. No single tool wins; run several and merge.
2. Tools collect clues but don't follow them (robots.txt -> /ftp, a mislabelled stack trace). Following clues safely is the agent's core job.
3. A finding's risk label can be right while its proof is wrong; re-test to get evidence.
4. A "clean" scan may mean the scan didn't run (logged out, or host skipped). Verify completion.
5. Time and resource caps hide findings; spend effort where clues point.

**Phase 1 is complete.** Next: Phase 2 (repo + safety core).
