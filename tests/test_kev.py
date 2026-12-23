import httpx

from webscout import kev
from webscout.checks import evaluate_headers, proof_verdict
from webscout.client import SafeClient
from webscout.findings import Finding


def test_distill_counts_and_keeps_latest_date():
    raw = {"catalogVersion": "2026.12.22", "vulnerabilities": [
        {"product": "HTTP Server", "vendorProject": "Apache", "dateAdded": "2024-01-01"},
        {"product": "HTTP Server", "vendorProject": "Apache", "dateAdded": "2026-12-16"},
        {"product": "nginx", "vendorProject": "F5", "dateAdded": "2023-05-05"},
    ]}
    d = kev.distill(raw)
    assert d["catalog_version"] == "2026.12.22"
    assert d["products"]["http server"] == {"vendor": "Apache", "count": 2, "latest": "2026-12-16"}


def test_header_match_is_product_specific():
    # Apache httpd and PHP are in the bundled catalog; a bare vendor with no KEV product is not
    assert kev.known_exploited_from_header("Apache/2.4.29 (Ubuntu)")[0] == "http server"
    assert kev.known_exploited_from_header("nginx", "PHP/8.1.2")[0] == "php"
    assert kev.known_exploited_from_header("nginx/1.25.3") is None  # nginx: no KEV product


def _resp(server):
    req = httpx.Request("GET", "http://127.0.0.1/")
    return httpx.Response(200, headers={"server": server}, html="<html></html>", request=req)


def test_evaluate_headers_reports_kev_software():
    found = evaluate_headers(_resp("Apache/2.4.29"), "http://127.0.0.1/")
    kevs = [f for f in found if f.check == "kev"]
    assert len(kevs) == 1 and kevs[0].severity == "medium"
    assert "Known Exploited" in kevs[0].detail


def test_kev_confirm_refetches_and_matches():
    def handler(request):
        return httpx.Response(200, headers={"server": "Apache/2.4.29"}, html="x")
    c = SafeClient("http://127.0.0.1:3000/", rate_per_second=1000,
                   transport=httpx.MockTransport(handler))
    f = Finding("kev", "medium", "Software with known-exploited vulnerabilities",
                "http://127.0.0.1:3000/", "", "Server: Apache/2.4.29")
    verdict = proof_verdict(c, f)
    assert verdict.startswith("INCONCLUSIVE")  # a name is not proof of a hole


def test_products_named_only_core_keep_their_vendor():
    raw = {"vulnerabilities": [
        {"vendorProject": "Drupal", "product": "Core", "dateAdded": "2026-01-01"},
        {"vendorProject": "WordPress", "product": "Core", "dateAdded": "2026-01-02"}]}
    assert set(kev.distill(raw)["products"]) == {"drupal core", "wordpress core"}
