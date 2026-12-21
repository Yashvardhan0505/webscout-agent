from pathlib import Path

from webscout.findings import SEVERITIES
from webscout.zap import parse_zap_json

# the real ZAP report from the DVWA lab run (committed under lab/)
REPORT = Path(__file__).resolve().parents[1] / "lab" / "dvwa" / "zap-dvwa.json"


def test_parses_real_report_into_findings():
    findings = parse_zap_json(REPORT.read_text(encoding="utf-8"))
    assert len(findings) == 27  # one per alert
    assert all(f.check == "zap" for f in findings)
    assert all(f.severity in SEVERITIES for f in findings)
    # the DVWA run flagged reflected XSS at high risk
    xss = [f for f in findings if "Cross Site Scripting (Reflected)" in f.title]
    assert xss and xss[0].severity == "high"
    # descriptions come through as plain text, not HTML
    assert not any("<p>" in f.detail for f in findings)


def test_riskcode_maps_to_severity():
    data = {
        "site": [
            {
                "@name": "http://x",
                "alerts": [
                    {"alert": "A", "riskcode": "2", "desc": "<p>d</p>",
                     "instances": [{"uri": "http://x/a", "evidence": "e"}]},
                    {"alert": "B", "riskcode": "0", "instances": []},
                ],
            }
        ]
    }
    a, b = parse_zap_json(data)
    assert (a.severity, a.url, a.detail, a.evidence) == ("medium", "http://x/a", "d", "e")
    assert (b.severity, b.url) == ("info", "http://x")  # no instances -> falls back to site
