import httpx

from webscout import SafeClient
from webscout.checks import proof_verdict
from webscout.findings import Finding
from webscout.idor import idor_check

URL = "http://127.0.0.1:3000/"
HTML = {"content-type": "text/html"}
DATA = {"1": "ALICE-PRIVATE-ACCOUNT-DATA-1111", "2": "BOB-PRIVATE-ACCOUNT-DATA-2222"}
OWNER = {"1": "a", "2": "b"}


def _client(account, *, secure):
    """A client that behaves as `account`: /item?id=N returns object N, and when
    `secure` only its owner may read it."""
    def handler(request):
        if request.url.path != "/item":
            return httpx.Response(404, html="x")
        i = request.url.params.get("id")
        if i not in DATA:
            return httpx.Response(404, html="no such object")
        if secure and OWNER[i] != account:
            return httpx.Response(403, html="forbidden")
        return httpx.Response(200, headers=HTML, html=f"<p>{DATA[i]}</p>")
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def _a_pages(a):  # account A navigated to its own object
    return [(URL + "item?id=1", a.get(URL + "item?id=1"))]


def test_idor_flagged_when_b_reads_as_object():
    a, b = _client("a", secure=False), _client("b", secure=False)
    found = idor_check(a, b, _a_pages(a))
    assert len(found) == 1
    assert found[0].check == "idor" and found[0].severity == "high"
    assert found[0].url == URL + "item?id=1"


def test_not_flagged_when_object_access_is_enforced():
    a, b = _client("a", secure=True), _client("b", secure=True)
    assert idor_check(a, b, _a_pages(a)) == []


def test_not_flagged_when_id_selects_nothing():
    # a static page that ignores the id: same body for every id, so no object is leaked
    def handler(request):
        return httpx.Response(200, headers=HTML, html="<p>same page for everyone</p>")
    a = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    b = SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))
    assert idor_check(a, b, [(URL + "item?id=1", a.get(URL + "item?id=1"))]) == []


def test_idor_confirms_by_refetching_the_object():
    a = _client("a", secure=False)
    f = Finding("idor", "high", "Broken access control (IDOR)", URL + "item?id=1", "", "x")
    verdict = proof_verdict(a, f)
    assert verdict and "CONFIRMED" in verdict
