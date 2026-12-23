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


def test_run_nuclei_applies_rate_limit_and_keeps_safe_flags(monkeypatch):
    from webscout import nuclei

    captured = {}

    class _P:
        stdout = ""
        returncode = 0

    def _run(cmd, **kw):
        captured["cmd"] = cmd
        return _P()

    monkeypatch.setattr(nuclei.shutil, "which", lambda b: "/usr/bin/nuclei")
    monkeypatch.setattr(nuclei.subprocess, "run", _run)
    nuclei.run_nuclei("http://x", rate_per_second=5)

    cmd = captured["cmd"]
    assert "-rl" in cmd and cmd[cmd.index("-rl") + 1] == "5"
    assert "-exclude-tags" in cmd  # unsafe-tag exclusion still enforced
    assert "-disable-update-check" in cmd  # default: do not touch templates


def test_update_templates_refreshes_the_template_set():
    from webscout.nuclei import _nuclei_command

    default = _nuclei_command("http://x", "nuclei", ("high",), None, False)
    fresh = _nuclei_command("http://x", "nuclei", ("high",), None, True)
    assert "-disable-update-check" in default and "-update-templates" not in default
    assert "-update-templates" in fresh and "-disable-update-check" not in fresh
    assert "-exclude-tags" in fresh  # safety flags still present when updating
