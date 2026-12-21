from webscout.agent import dedupe, rank, severity_rank, triage
from webscout.findings import Finding


def test_dedupe_merges_same_issue_keeping_highest_severity():
    findings = [
        Finding("security-headers", "low", "Missing CSP", "http://x/"),
        Finding("zap", "medium", "Missing CSP", "http://x/"),  # same title+url, worse
    ]
    out = dedupe(findings)
    assert len(out) == 1
    assert out[0].severity == "medium"
    assert out[0].check == "security-headers+zap"  # both sources recorded


def test_dedupe_keeps_distinct_findings_and_order():
    findings = [
        Finding("c", "low", "A", "http://x/"),
        Finding("c", "low", "B", "http://x/"),
        Finding("c", "low", "A", "http://y/"),  # same title, different url -> distinct
    ]
    out = dedupe(findings)
    assert [(f.title, f.url) for f in out] == [
        ("A", "http://x/"),
        ("B", "http://x/"),
        ("A", "http://y/"),
    ]


def test_dedupe_title_match_is_case_insensitive():
    findings = [
        Finding("a", "low", "Missing CSP", "http://x/"),
        Finding("b", "high", "missing csp", "http://x/"),
    ]
    assert len(dedupe(findings)) == 1


def test_rank_orders_most_severe_first():
    findings = [
        Finding("c", "info", "i", "u"),
        Finding("c", "critical", "c", "u"),
        Finding("c", "medium", "m", "u"),
    ]
    assert [f.severity for f in rank(findings)] == ["critical", "medium", "info"]


def test_severity_rank_unknown_is_lowest():
    assert severity_rank(Finding("c", "weird", "t", "u")) == -1


def test_triage_dedupes_then_ranks():
    findings = [
        Finding("security-headers", "low", "Missing CSP", "http://x/"),
        Finding("zap", "critical", "SQL Injection", "http://x/q"),
        Finding("zap", "medium", "Missing CSP", "http://x/"),  # merges with the first
    ]
    out = triage(findings)
    assert len(out) == 2
    assert out[0].title == "SQL Injection"  # critical first
    assert out[1].severity == "medium"  # merged CSP kept the worse severity
