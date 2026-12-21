from webscout.findings import Finding
from webscout.store import FindingStore


def test_save_and_read_round_trip(tmp_path):
    db = tmp_path / "nested" / "webscout.db"  # parent dir is created
    findings = [
        Finding("security-headers", "medium", "Missing CSP", "http://x/", "why", ""),
        Finding("security-headers", "info", "Server disclosed", "http://x/", "", "Server: Apache/2.4"),
    ]
    with FindingStore(str(db)) as store:
        scan_id = store.save_scan("http://x", findings)
        assert store.findings_for(scan_id) == findings


def test_scans_are_isolated(tmp_path):
    with FindingStore(str(tmp_path / "webscout.db")) as store:
        a = store.save_scan("http://a", [Finding("c", "low", "A", "u")])
        b = store.save_scan("http://b", [])
        assert a != b
        assert len(store.findings_for(a)) == 1
        assert store.findings_for(b) == []


def test_sources_status_round_trip(tmp_path):
    with FindingStore(str(tmp_path / "s.db")) as store:
        sid = store.save_scan(
            "http://x",
            [Finding("c", "low", "A", "u")],
            {"nuclei": "ok", "zap": "error: no docker"},
        )
        assert store.sources_for(sid) == {"nuclei": "ok", "zap": "error: no docker"}
        assert store.sources_for(sid + 1) == {}  # unknown scan -> empty
