# WebScout report for http://127.0.0.1:3000

- Login: none, public pages only
- Coverage: 1 page(s) found

## Issues judged: 10

### [medium] Content Security Policy (CSP) Header Not Set

Checked at http://127.0.0.1:3000/: CONFIRMED (checked in code): a fresh response has this problem. A CSP greatly reduces the impact of cross-site scripting (XSS).

Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.

Also reported, not checked one by one:
- http://127.0.0.1:3000/ftp/coupons_2013.md.bak
- http://127.0.0.1:3000/ftp/eastere.gg
- http://127.0.0.1:3000/ftp/package.json.bak
- http://127.0.0.1:3000/sitemap.xml

### [medium] Cross-Domain Misconfiguration

Checked at http://127.0.0.1:3000/assets/public/favicon_js.ico: CONFIRMED: The server allows cross-origin access via `Access-Control-Allow-Origin: *`, which is a cross-domain misconfiguration. Fix: Restrict `Access-Control-Allow-Origin` to specific domains or remove it if the resource shouldn't be publicly accessible.

Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance). Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Ori

Also reported, not checked one by one:
- http://127.0.0.1:3000/chunk-DBPdFzgj.js
- http://127.0.0.1:3000/robots.txt
- http://127.0.0.1:3000/rolldown-runtime-BoHGiXSq.js
- http://127.0.0.1:3000/styles.css

### [medium] Missing Content-Security-Policy

Checked at http://127.0.0.1:3000/: CONFIRMED (checked in code): a fresh response has this problem. A CSP greatly reduces the impact of cross-site scripting (XSS).

A CSP greatly reduces the impact of cross-site scripting (XSS).

### [low] Cross-Origin-Embedder-Policy Header Missing or Invalid

Checked at http://127.0.0.1:3000/: INCONCLUSIVE: the model contradicted itself. It said: CONFIRMED FALSE ALARM The fetched response shows no COEP header present, confirming the finding is valid. Fix: Add "Cross-Origin-Embedder-Policy: strict-origin-when-cross-origin" to the server's response headers.

Ensure that the application/web server sets the Cross-Origin-Embedder-Policy header appropriately, and that it sets the Cross-Origin-Embedder-Policy header to 'require-corp' for documents. If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross

Also reported, not checked one by one:
- http://127.0.0.1:3000/ftp
- http://127.0.0.1:3000/juice-shop/build/routes/fileServer.js:68:18
- http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5
- http://127.0.0.1:3000/sitemap.xml

### [low] Cross-Origin-Opener-Policy Header Missing or Invalid

Checked at http://127.0.0.1:3000/: CONFIRMED The server did not include the Cross-Origin-Opener-Policy header in its response. Add `Cross-Origin-Opener-Policy: sameorigin` to the HTTP response headers to prevent cross-origin opener attacks.

Ensure that the application/web server sets the Cross-Origin-Opener-Policy header appropriately, and that it sets the Cross-Origin-Opener-Policy header to 'same-origin' for documents. 'same-origin-allow-popups' is considered as less secured and should be avoided. If possible, ensure that the end use

Also reported, not checked one by one:
- http://127.0.0.1:3000/ftp
- http://127.0.0.1:3000/juice-shop/build/routes/fileServer.js:68:18
- http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5
- http://127.0.0.1:3000/sitemap.xml

### [low] Dangerous JS Functions

Checked at http://127.0.0.1:3000/chunk-ChpS9ZCw.js: INCONCLUSIVE: the model saw only the start of the page. It said: FALSE ALARM - The fetched JavaScript file contains standard module setup code with no visible dangerous functions like eval() or new Function(). The code appears to be part of a build tool (Rollup/ESM) and handles error propagation/subscription management. No immediate fix needed unless specific flagged functions are present in the minified code.

See the references for security advice on the use of these functions.

Also reported, not checked one by one:
- http://127.0.0.1:3000/main.js

### [low] Missing Referrer-Policy

Checked at http://127.0.0.1:3000/: CONFIRMED (checked in code): a fresh response has this problem. Set a Referrer-Policy so full URLs are not leaked to other sites.

Set a Referrer-Policy so full URLs are not leaked to other sites.

### [info] Modern Web Application

Checked at http://127.0.0.1:3000/: CONFIRMED The site's meta description explicitly states "Probably the most modern and sophisticated insecure web application" in the HTML source. The fix is already implemented as this is a known test application.

This is an informational alert and so no changes are required.

Also reported, not checked one by one:
- http://127.0.0.1:3000/juice-shop/build/routes/fileServer.js:68:18
- http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/index.js:328:13
- http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/index.js:421:3
- http://127.0.0.1:3000/sitemap.xml

### [info] Storable and Cacheable Content

Checked at http://127.0.0.1:3000/robots.txt: FALSE ALARM The robots.txt file is properly served with text/plain content-type and standard caching headers (ETag, Vary). Cacheable by design for public crawlability. No fix needed.

Validate that the response does not contain sensitive, personal or user-specific information. If it does, consider the use of the following HTTP response headers, to limit, or prevent the content being stored and retrieved from the cache by another user: Cache-Control: no-cache, no-store, must-reval

### [info] Storable but Non-Cacheable Content

Checked at http://127.0.0.1:3000/: INCONCLUSIVE: the model saw only the start of the page. It said: FALSE ALARM The response includes "Cache-Control: public, max-age=0" which explicitly allows caching (public) but with a zero-second max-age. The content is technically cacheable, so the finding is incorrect. Fix: Adjust Cache-Control to include a reasonable max-age if caching is intended.

The response contents are storable by caching components such as proxy servers, but will not be retrieved directly from the cache, without validating the request upstream, in response to similar requests from other users.

Also reported, not checked one by one:
- http://127.0.0.1:3000/assets/public/favicon_js.ico
- http://127.0.0.1:3000/chunk-DBPdFzgj.js
- http://127.0.0.1:3000/rolldown-runtime-BoHGiXSq.js
- http://127.0.0.1:3000/styles.css

AI cost: $0.0000
