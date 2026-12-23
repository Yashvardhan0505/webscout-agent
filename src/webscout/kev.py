"""Cross-reference software a site reveals in its HTTP headers against CISA's
Known Exploited Vulnerabilities (KEV) catalog - the authoritative, regularly
updated list of CVEs attackers are actually using.

Honest by design: the KEV catalog lists PRODUCTS with exploited CVEs, not the
affected version ranges, so this never claims "you are vulnerable". It reports
that a disclosed component has known-exploited CVEs and asks the operator to
confirm their version is patched. Matching is limited to products that can be
fingerprinted from a `Server` or `X-Powered-By` header, by exact product name,
to avoid flagging every site a big vendor ships software for.

Refresh the bundled snapshot with `webscout kev-update`; that is how the tool
stays current as new CVEs are added, like updating virus definitions.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_DATA = Path(__file__).parent / "data" / "kev.json"

# header token (searched case-insensitively) -> exact KEV product key.
# only components a site actually reveals in an HTTP Server / X-Powered-By header.
_FINGERPRINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"apache/|apache httpd"), "http server"),
    (re.compile(r"coyote|tomcat"), "tomcat"),
    (re.compile(r"microsoft-iis|\biis/"), "internet information services (iis)"),
    (re.compile(r"\bphp/|\bphp\b"), "php"),
    (re.compile(r"coldfusion"), "coldfusion"),
    (re.compile(r"openssl/"), "openssl"),
    (re.compile(r"jboss|wildfly"), "jboss"),
)


def _load() -> tuple[str, dict]:
    try:
        data = json.loads(_DATA.read_text(encoding="utf-8"))
        return str(data.get("catalog_version", "")), dict(data.get("products", {}))
    except (OSError, json.JSONDecodeError):
        return "", {}


CATALOG_VERSION, _PRODUCTS = _load()


def known_exploited_from_header(server: str, powered_by: str = "") -> tuple[str, dict] | None:
    """Match a disclosed Server / X-Powered-By value to a KEV product.
    Returns (product_key, {vendor, count, latest}) or None."""
    hay = f"{server} {powered_by}".lower()
    for pattern, key in _FINGERPRINTS:
        if pattern.search(hay) and key in _PRODUCTS:
            return key, _PRODUCTS[key]
    return None


def product_info(product: str) -> dict | None:
    """The catalog's {vendor, count, latest} for a product, or None if it has no entry."""
    return _PRODUCTS.get(product)


def distill(catalog: dict) -> dict:
    """Reduce the full KEV feed to {catalog_version, products: {name: {vendor, count, latest}}}."""
    products: dict[str, dict] = {}
    for entry in catalog.get("vulnerabilities", []):
        name = str(entry.get("product", "")).lower()
        if not name:
            continue
        if name == "core":  # WordPress and Drupal both use this name
            name = f"{entry.get('vendorProject', '')} core".lower()
        info = products.setdefault(name, {"vendor": entry.get("vendorProject", ""),
                                          "count": 0, "latest": ""})
        info["count"] += 1
        info["latest"] = max(info["latest"], str(entry.get("dateAdded", "")))
    return {"catalog_version": str(catalog.get("catalogVersion", "")), "products": products}


def update_kev_catalog(url: str = DEFAULT_KEV_URL, *, timeout: float = 30.0) -> tuple[str, int]:
    """Fetch the latest KEV feed and rewrite the bundled snapshot. Returns
    (catalog_version, product_count)."""
    import httpx

    catalog = httpx.get(url, timeout=timeout, follow_redirects=True,
                        headers={"user-agent": "webscout"}).raise_for_status().json()
    distilled = distill(catalog)
    _DATA.parent.mkdir(parents=True, exist_ok=True)
    _DATA.write_text(json.dumps(distilled, separators=(",", ":"), sort_keys=True),
                     encoding="utf-8")
    return distilled["catalog_version"], len(distilled["products"])
