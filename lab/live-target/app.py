"""A deliberately vulnerable web app, for scanning WebScout against a real host
over the internet. It plants a handful of real bugs and serves WebScout's
ownership-proof token, so the whole remote path (DNS, TLS, verify, scan) can be
exercised on a free host.

NOT for production. Deploy it, scan it, then delete the service. It holds no data
and no accounts; everything it does is a known, self-contained test case.
"""
import os

from flask import Flask, Response, redirect, request

app = Flask(__name__)

# the ownership token this target serves, generated with `webscout token`; pass the
# same line to the scan with --token. Not a secret: it only proves we own the host.
TOKEN = "webscout-verify=gDWIgEqZS9AcaRHh6a4e-nceDJdM6pew"

HOME = """<!doctype html>
<html><head><title>WebScout live test target</title></head>
<body>
  <h1>WebScout live test target</h1>
  <p>Deliberately vulnerable, for security scanning only. Pages:</p>
  <ul>
    <li><a href="/greet?name=friend">greet</a></li>
    <li><a href="/search?q=widget">search</a></li>
    <li><a href="/go?url=/">go</a></li>
  </ul>
</body></html>"""


@app.after_request
def weaken(resp):
    # no security headers (so the header checks fire) and a faked version string that
    # matches CISA's KEV catalog (so the KEV check fires) - this is a test target
    resp.headers["Server"] = "Apache/2.4.29"
    resp.headers["X-Powered-By"] = "PHP/8.1.2"
    # permissive CORS: reflect whatever Origin is sent, with credentials (so the CORS
    # check fires). A real app must never echo an untrusted Origin like this.
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/")
def home():
    return HOME


@app.route("/greet")
def greet():  # reflected XSS in the HTML body
    return f"<html><body><p>Hello, {request.args.get('name', '')}!</p></body></html>"


@app.route("/search")
def search():  # reflected XSS in an HTML attribute
    return f'<html><body><input type="text" value="{request.args.get("q", "")}"></body></html>'


@app.route("/go")
def go():  # open redirect
    return redirect(request.args.get("url", "/"), code=302)


@app.route("/.well-known/webscout-verify.txt")
def verify():
    return Response(TOKEN + "\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
