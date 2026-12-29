# Scanning a real site: Spot the Bug

The other runs in `lab/` are against apps that are broken on purpose. This one is
against a normal site I built and run: [Spot the Bug](https://github.com/Yashvardhan0505/spot-the-bug),
a game on Cloudflare Workers, live at
`https://spot-the-bug.yashvardhansingh053.workers.dev`. WebScout found a header I had
missed, I fixed it, and a second scan came back clean. Date: 2026-12-29, WebScout 0.5.0.

## 1. Ownership

The site is not local, so WebScout asked for proof first. The token went into a tag on
the home page ([commit](https://github.com/Yashvardhan0505/spot-the-bug/commits/main/game/index.html)):

```
verified: you own spot-the-bug.yashvardhansingh053.workers.dev. You can scan it now.
```

## 2. The finding

| Severity | Finding | Location | Confirmation |
|---|---|---|---|
| medium | Missing Strict-Transport-Security (HSTS) | `/` | CONFIRMED (checked in code): a fresh response has this problem |

The site already sent a Content-Security-Policy, `nosniff`, a Referrer-Policy and
`frame-ancestors 'none'`, and WebScout reported none of those as missing.

## 3. The fix

One line in the site's
[`_headers`](https://github.com/Yashvardhan0505/spot-the-bug/blob/main/game/public/_headers) file:

```
Strict-Transport-Security: max-age=31536000
```

WebScout suggests one day (`86400`), a careful start for a site it knows nothing about.
This address always has HTTPS, so I used a year.

## 4. The scan after the fix

```
webscout scan https://spot-the-bug.yashvardhansingh053.workers.dev --token "webscout-verify=..."
spot-the-bug.yashvardhansingh053.workers.dev: no issues from the built-in checks.
scanners: security-headers=ok
```

## Honest notes

- **The finding was right, but "medium" is too high here.** Browsers ship with a list
  of domains that must use HTTPS, and all of `.dev` is on it. Visitors were already
  protected, so the header adds little on this address. It would matter on a domain
  outside that list. WebScout doesn't know about the list yet.
- **One finding on one site.** It shows the whole path on a site that wasn't built to
  be scanned: prove ownership, find, confirm, fix, scan again. It doesn't show how much
  WebScout would find elsewhere.
- **The scan after the fix was `webscout scan`**, the header checks only, so "no issues"
  covers those and nothing more. I know the site's code, and it is my own site.
