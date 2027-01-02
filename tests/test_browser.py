"""The browser step against a small JavaScript site, in a real browser. Skipped where there is none."""
import gzip

import httpx
import pytest

from webscout import SafeClient

pytest.importorskip("playwright")
from webscout import browser  # noqa: E402

URL = "http://127.0.0.1:3000/"
APP = """<div id=app></div><script>
const app = document.getElementById('app');
function show() {
  if (location.hash === '#/shop') app.innerHTML = '<input id=q><form action="/find"><input name=word></form>';
  else app.innerHTML = '<a href="#/shop">shop</a><a href="http://other.example/">x</a><b id=more>more</b><button id=del>Delete all</button>';
  const more = document.getElementById('more');
  if (more) more.addEventListener('click', () => fetch('/api/item?ref=7'));
  const del = document.getElementById('del');
  if (del) del.onclick = () => fetch('/api/wipe?all=1');
  const q = document.getElementById('q');
  if (q) q.onkeydown = e => { if (e.key === 'Enter') fetch('/api/search?name=' + q.value); };
}
onhashchange = show; show();
fetch('/api/save', {method: 'POST', body: 'x'}); fetch('http://other.example/leak?x=1');
fetch('/away'); fetch('/socket.io/?EIO=4&transport=polling');
</script>"""


@pytest.fixture(scope="module")
def run():
    sent = []

    def handler(request):
        sent.append((request.method, str(request.url)))
        if request.url.path == "/":
            return httpx.Response(200, content=gzip.compress(APP.encode()), headers={
                "content-type": "text/html", "content-encoding": "gzip"})
        if request.url.path == "/away":
            return httpx.Response(302, headers={"location": "http://other.example/"})
        return httpx.Response(200, json={})

    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))
    try:
        return (*browser.explore(client, URL), sent)
    except RuntimeError as exc:
        pytest.skip(str(exc))


def test_finds_what_only_javascript_shows(run):
    pages, links, note, _ = run
    addresses = [url for url, _ in pages]
    assert URL + "#/shop" in links and "action=\"/find\"" in dict(pages)[URL + "#/shop"].text
    assert URL + "api/item?ref=7" in addresses  # behind a click
    assert URL + "api/search?name=1" in addresses  # behind a search box
    assert "not sent" in note


def test_never_leaves_the_site_or_changes_anything(run):
    sent = run[3]
    assert {method for method, _ in sent} == {"GET"}
    assert all(url.startswith(URL) for _, url in sent)
    assert not any("wipe" in url or "polling" in url for _, url in sent)
