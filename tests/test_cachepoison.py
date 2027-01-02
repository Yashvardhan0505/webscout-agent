import httpx

from webscout import SafeClient
from webscout.cachepoison import TITLE, cache_check
from webscout.checks import proof_verdict

URL = "http://127.0.0.1:3000/"


class Site:
    """A page that trusts X-Forwarded-Host, behind a cache."""

    def __init__(self, *, trusts=True, stores=True, query_in_key=True, says_hit=True):
        self.trusts, self.stores, self.query_in_key, self.says_hit = trusts, stores, query_in_key, says_hit
        self.cache, self.served = {}, []

    def __call__(self, request):
        key = str(request.url) if self.query_in_key else request.url.path
        hit = key in self.cache
        host = request.headers.get("x-forwarded-host", "shop.test") if self.trusts else "shop.test"
        body = self.cache[key] if hit else f'<script src="//{host}/app.js"></script>'
        if self.stores:
            self.cache[key] = body
        self.served.append(request)
        return httpx.Response(200, html=body, headers={"x-cache": "HIT" if hit and self.says_hit else "MISS"})


def _check(site, *paths):
    client = SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(site))
    return client, cache_check(client, [(URL + p, None) for p in paths or ("",)])


def test_a_poisoned_cache_is_found_and_confirmed():
    client, ((found,), tested, left_alone) = _check(Site())
    assert (found.title, found.severity, tested, left_alone) == (TITLE, "high", 1, 0)
    assert proof_verdict(client, found).startswith("CONFIRMED")


def test_safe_sites_are_not_flagged():
    for site in (Site(trusts=False), Site(stores=False)):
        assert _check(site)[1] == ([], 1, 0)


def test_the_address_real_visitors_use_is_never_poisoned():
    for says_hit in (True, False):  # also with a cache that hides that it answered
        site = Site(query_in_key=False, says_hit=says_hit)
        _, (found, _, _) = _check(site, "", "sale?id=1")
        assert found == []
        assert all("webscout-" not in body for body in site.cache.values())
    assert all("webscout-cache-test=" in str(r.url) for r in site.served)


def test_a_page_already_in_such_a_cache_is_left_alone():
    site = Site(query_in_key=False)
    site.cache["/"] = "<p>clean</p>"
    assert _check(site)[1] == ([], 0, 1)
    assert not any("x-forwarded-host" in r.headers for r in site.served)


def test_pages_past_the_limit_are_counted():
    client, (_, tested, _) = _check(Site(trusts=False), *(f"p{i}" for i in range(25)), "p1?id=2")
    assert tested == 20 and client.untested == 5
