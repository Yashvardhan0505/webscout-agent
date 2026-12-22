# Plan: reach the pages a JavaScript app builds

## The problem, measured
On Juice Shop, WebScout's site map finds **1 page**. ZAP, run beside it, reaches
116 addresses. WebScout reads plain `<a href>` links only (`map_site` in
`engagement.py`), and Juice Shop builds its links and calls its API with
JavaScript, so there is nothing to follow.

**This is a discovery gap, not a detection gap.** Fed the address by hand,
WebScout's own SQL-injection check already proves a real bug on Juice Shop:

    GET /rest/products/search?q='   ->  SQLITE_ERROR: near "'%'": syntax error

So every address we add to the map, the existing XSS and SQL-injection checks
test for free.

## Two ways to find those addresses

### Option A - read the site's own script files (recommended)
Fetch the `.js` files the page already loads and pull the `/rest/...` and
`/api/...` paths out of them with a regex.
- **Measured on Juice Shop:** 7 scripts, **51 API paths, 4 with a parameter**,
  including the real SQL-injection one. About 2 seconds.
- **Cost:** small. A new step that fetches scripts (SafeClient already can) and
  a regex. No new dependency. ~40 lines and one test.
- **Limits:** regex on minified code misses paths built from pieces at runtime,
  and guesses which need a parameter. It reads, so it only finds GET addresses.

### Option B - drive a real browser (Playwright)
Open each screen in Chrome and record the requests it makes.
- **Measured on Juice Shop:** 9 screens, 55 requests, **10 data addresses, 3
  with a parameter**, 15 seconds. It found *fewer* testable addresses than
  option A, because it only sees what the screens it reached happen to call.
- **Cost:** large. Playwright is a heavy dependency (a whole browser). Every
  request it makes would have to go through SafeClient's scope, rate and
  risky-link rules, or the safety promise breaks. Clicking actions can log in,
  change data or log out. This is a project of its own.

## Recommendation
Do **Option A** first. It is small, needs nothing installed, and on this site it
found more than the browser did. Measure what it adds, then decide if Option B
is ever worth its weight.

## Steps for Option A
1. `discover_api(client, start)`: fetch the scripts the start page links, pull
   `/rest|/api` paths, return the ones with a query parameter.
2. Feed them into the existing page list before the XSS and SQL-injection
   checks. Respect `max_pages` and the risky-link rule (SafeClient already does).
3. One test on a mock script, asserting the SQLi path is found. A small assert
   that a script with no API paths yields nothing.
4. Rerun Juice Shop. **Pass mark, set now:** WebScout finds the
   `/rest/products/search` SQL injection on its own, with no hand-fed URL.

## What this will not do
- Still GET-only, so login, checkout and other POST bugs are out of reach.
- A regex guesses badly on heavily minified or runtime-built URLs.
- Not every API path takes a query parameter; those are skipped, not tested.
