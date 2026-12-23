# Live test target

A tiny, **deliberately vulnerable** Flask app used to scan WebScout against a real
host over the internet (not just localhost). It plants a few real bugs and serves
WebScout's ownership-proof token, so the whole remote path — DNS, TLS, ownership
verification, and the scan — can be exercised on a free host.

**It is not for production.** Deploy it, scan it, then delete the service. It holds
no data and no accounts; every response is a known, self-contained test case.

## What a scan should find
- Reflected XSS (HTML body) at `/greet?name=`
- Reflected XSS (HTML attribute) at `/search?q=`
- Open redirect at `/go?url=`
- Missing security headers (no CSP, no `X-Frame-Options`, …)
- Server version disclosed, and software with known-exploited vulnerabilities
  (the app sends `Server: Apache/2.4.29` and `X-Powered-By: PHP/8.1.2`, both in
  CISA's KEV catalog)

## Deploy free on Render (no credit card)
1. Sign in to <https://render.com> with GitHub.
2. **New → Web Service**, pick this repository.
3. Set **Root Directory** to `lab/live-target`. Render reads the `Dockerfile`.
4. Instance type: **Free**. Create the service.
5. When it is live, note the `https://<name>.onrender.com` URL.

## Scan it
```
webscout verify https://<name>.onrender.com --token "webscout-verify=gDWIgEqZS9AcaRHh6a4e-nceDJdM6pew"
webscout scan https://<name>.onrender.com --token "webscout-verify=gDWIgEqZS9AcaRHh6a4e-nceDJdM6pew"
```

Then **delete the Render service** so the vulnerable app is not left running.
