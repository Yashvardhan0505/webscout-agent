# Scanning a real OSS app: OWASP Juice Shop

WebScout was tuned and tested on DVWA. This run points it at a different real
application it was never tuned on — **OWASP Juice Shop** (an Angular single-page
app with an Express/REST backend) — to see whether it finds real, un-planted bugs.
Run locally in Docker (`bkimminich/juice-shop`) and scanned at `http://127.0.0.1:3000`
(local, so ownership is exempt). Date: 2026-12-23.

## The headline: a real SQL injection, found via the SPA's own scripts

Juice Shop has almost no plain `<a>` links — it's a JavaScript app — so a naive
crawler finds nothing to test. WebScout read the app's **script files**, extracted
the `/rest/products/search?q=` API endpoint, and probed it:

```
[high] SQL injection (error-based) at /rest/products/search?q=1'
  CONFIRMED (checked in code): the same proof came back.
```

This is Juice Shop's documented product-search SQLi. WebScout wasn't tuned for this
app; it found the bug by discovering the endpoint from the client code, then sending
a single safe error-probe. That is the "generalizes to software it wasn't built for"
proof the local-practice-site runs couldn't give.

## Full result (all CONFIRMED, settled in code — $0 AI)

| Severity | Finding | Location |
|---|---|---|
| high | SQL injection (error-based) | `/rest/products/search?q=` |
| medium | Open folder listing | `/ftp` |
| medium | Missing Content-Security-Policy | `/` |
| low | Exposed debug/status page | `/metrics` |
| low | Missing Referrer-Policy | `/` |

Plus 2 exposed files/folders found during mapping. The reflected-XSS, path-traversal,
open-redirect and cookie probes returned **0** — no false positives. Juice Shop's XSS
is DOM-based (it executes in the browser, not reflected server-side), which WebScout's
server-side probe correctly does not claim to find — an honest negative, not a miss it
hides.

## Honest notes
- Juice Shop is itself a **deliberately vulnerable teaching app**, like DVWA — not
  production software in the wild. So this proves WebScout generalizes to an app it
  wasn't tuned on and finds real bugs through API discovery; it is not a claim about
  finding a zero-day in someone's live product.
- The SPA shape is the real test here: WebScout's script-reading API discovery is what
  turned "1 page, nothing to test" into a confirmed high-severity finding.
- Scanned locally (ownership-exempt). The over-the-internet path is proven separately
  in [../live-target/RESULTS.md](../live-target/RESULTS.md).
