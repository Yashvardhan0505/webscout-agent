import httpx

from webscout.runner import run_scan


def test_run_scan_collects_findings_for_local_target():
    transport = httpx.MockTransport(lambda r: httpx.Response(200, headers={}))
    findings = run_scan(
        "http://127.0.0.1:3000", transport=transport, rate_per_second=1000
    )
    assert findings  # a bare response is missing every security header
    assert all(f.check == "security-headers" for f in findings)


def test_run_scan_fetches_the_root_in_scope():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200)

    run_scan(
        "127.0.0.1:3000",  # no scheme -> defaults to http root
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    )
    # the header check and the CORS probe both GET the root; both must stay in scope
    assert set(seen) == {"http://127.0.0.1:3000/"}


def test_run_scan_keeps_the_target_path():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200)

    run_scan(
        "http://127.0.0.1:3000/app/web/?a=1#top",
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    )
    assert set(seen) == {"http://127.0.0.1:3000/app/web/?a=1"}  # every request keeps the path
