import json

from webscout.audit import AuditLog


def test_record_appends_json_lines(tmp_path):
    path = tmp_path / "nested" / "audit.jsonl"  # parent is created
    log = AuditLog(str(path))

    rec = log.record(target="example.com", method="GET", url="http://example.com/")
    assert "ts" in rec

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    got = json.loads(lines[0])
    assert got["target"] == "example.com"
    assert got["method"] == "GET"
    assert got["url"] == "http://example.com/"

    log.record(target="example.com", method="POST", url="http://example.com/x")
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2
