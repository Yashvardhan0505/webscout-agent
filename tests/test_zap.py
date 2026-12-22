import json
from pathlib import Path

from webscout.findings import SEVERITIES
from webscout.zap import parse_zap_json, run_zap_baseline

# the real ZAP report from the DVWA lab run (committed under lab/)
REPORT = Path(__file__).resolve().parents[1] / "lab" / "dvwa" / "zap-dvwa.json"


def test_parses_real_report_into_findings():
    findings = parse_zap_json(REPORT.read_text(encoding="utf-8"))
    alerts = [a for s in json.loads(REPORT.read_text(encoding="utf-8"))["site"] for a in s["alerts"]]
    assert len(alerts) == 27
    assert len(findings) == sum(len(a["instances"]) for a in alerts)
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
                     "instances": [{"uri": "http://x/a", "evidence": "e"},
                                   {"uri": "http://x/b", "evidence": "e2"}]},
                    {"alert": "B", "riskcode": "0", "instances": []},
                ],
            }
        ]
    }
    a, a2, b = parse_zap_json(data)
    assert (a.severity, a.url, a.detail, a.evidence) == ("medium", "http://x/a", "d", "e")
    assert (a2.severity, a2.url, a2.detail, a2.evidence) == ("medium", "http://x/b", "d", "e2")
    assert (b.severity, b.url) == ("info", "http://x")  # no instances -> falls back to site


def test_loopback_target_is_reachable_from_the_container(monkeypatch, tmp_path):
    commands = []

    def fake_run(cmd, timeout):
        commands.append(cmd)
        uri = "http://host.docker.internal:3000/app/"
        alert = {"alert": "A", "riskcode": "1", "instances": [{"uri": uri}]}
        (tmp_path / "report.json").write_text(json.dumps({"site": [{"alerts": [alert]}]}))

    monkeypatch.setattr("webscout.zap.subprocess.run", fake_run)
    [finding] = run_zap_baseline("http://127.0.0.1:3000/app/", workdir=str(tmp_path))
    assert "http://host.docker.internal:3000/app/" in commands[0]
    assert finding.url == "http://127.0.0.1:3000/app/"  # in scope for the confirm step


def test_an_issue_both_zap_and_webscout_report_is_listed_once():
    import httpx

    from webscout.agent import triage
    from webscout.checks import _DECIDABLE, evaluate_headers
    from webscout.zap import _SAME_AS

    assert set(_SAME_AS.values()) <= _DECIDABLE
    alert = {"alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
             "instances": [{"uri": "http://x/"}]}
    response = httpx.Response(200, request=httpx.Request("GET", "http://x/"))
    both = evaluate_headers(response, "http://x/") + parse_zap_json({"site": [{"alerts": [alert]}]})
    csp = [f for f in triage(both) if "Content-Security-Policy" in f.title]
    assert [f.check for f in csp] == ["security-headers+zap"]
