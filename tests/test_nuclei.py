from pathlib import Path

from webscout.nuclei import UNSAFE_TAGS, parse_nuclei_jsonl

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nuclei-sample.jsonl"


def test_parses_jsonl_and_skips_bad_lines():
    findings = parse_nuclei_jsonl(FIXTURE.read_text(encoding="utf-8"))
    assert len(findings) == 3  # blank line and the non-JSON line are skipped
    assert all(f.check == "nuclei" for f in findings)

    by_title = {f.title: f for f in findings}
    assert by_title["Public Swagger API - Detect"].severity == "info"
    assert by_title["Public Swagger API - Detect"].url.endswith("/swagger.yaml")
    assert by_title["Example Critical RCE"].severity == "critical"
    assert by_title["Example Critical RCE"].evidence == "CVE-2021-1234"


def test_unknown_severity_falls_back_to_info():
    findings = parse_nuclei_jsonl('{"info":{"name":"X","severity":"bogus"}}')
    assert findings[0].severity == "info"


def test_unsafe_tags_are_the_dangerous_ones():
    assert set(UNSAFE_TAGS) == {"dos", "intrusive", "fuzz"}
