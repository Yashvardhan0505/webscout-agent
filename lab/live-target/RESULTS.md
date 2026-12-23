# Live over-the-internet scan — results

WebScout run against the target app deployed on a real host (Render free tier) at
`https://webscout-agent.onrender.com`, over the public internet — not localhost.
This exercises the full remote path: DNS, TLS, the ownership-verification flow, and
the scan itself. Date: 2026-12-23.

## Ownership gate (over the internet)
```
webscout verify https://webscout-agent.onrender.com --token "webscout-verify=..."
→ verified: you own webscout-agent.onrender.com. You can scan it now.
```
The token was fetched from `/.well-known/webscout-verify.txt` on the live host and
matched, so the active scan was allowed. A non-local host with no proof is refused.

## Findings (all CONFIRMED, settled in code — $0 AI)

| Severity | Finding | Location |
|---|---|---|
| high | Reflected XSS (HTML body) | `/greet?name=` |
| high | Reflected XSS (HTML attribute) | `/search?q=` |
| medium | Open redirect | `/go?url=` |
| medium | Software with known-exploited vulnerabilities (PHP, CISA KEV) | all pages (`X-Powered-By`) |
| medium | Missing Content-Security-Policy | all pages |
| medium | Missing Strict-Transport-Security (HSTS) | all pages |
| low | Missing Referrer-Policy | all pages |
| low | Missing X-Content-Type-Options: nosniff | all pages |
| low | No clickjacking protection (X-Frame-Options) | all pages |

**Zero false positives:** the SQL-injection, path-traversal and cookie probes all
returned 0 on a target with none of those bugs. Every confirmation re-fetched the
page and re-checked the proof in code, so no AI budget was spent.

## Reproducing the CORS check (run locally)

The target now also plants a **permissive CORS policy**: every response reflects the
request `Origin` with credentials. To see the check fire against a running instance, on
your own machine:

```
PORT=8099 python lab/live-target/app.py &                 # start the target (localhost)
webscout scan http://127.0.0.1:8099                       # local target: no ownership proof needed
```

Expected new finding, confirmed in code:

| Severity | Finding | Location | Why it fires |
|---|---|---|---|
| high | Permissive CORS policy (any origin reflected) | base URL | the server echoes a made-up `Origin` WebScout never sent before, with `Access-Control-Allow-Credentials: true` |

SSTI is not planted in this public target (a Jinja template-injection endpoint is a real
RCE, and this app is meant to be deployable to a throwaway host). Its detection is proven
instead by `tests/test_ssti.py` over the exact response shape a template engine produces;
the CORS detection is likewise covered by `tests/test_cors.py`.

## Honest notes
- **Render's edge rewrote the `Server` header** to `cloudflare`, dropping our planted
  `Apache/2.4.29`. The KEV check still fired because it also reads `X-Powered-By`
  (`PHP/8.1.2`), which passed through — a realistic reminder that a proxy/CDN can mask
  one fingerprint but not another.
- The confirmation step settled every finding in code (header re-fetch, reflected-marker
  echo, redirect-to-canary), so the AI judge was not needed here.
- This is a **controlled target we deployed** (a deliberately vulnerable app), not a
  third-party production site. It proves WebScout works end-to-end against a real
  public HTTPS host, with the ownership gate enforced — not that it was pointed at
  someone else's site.
