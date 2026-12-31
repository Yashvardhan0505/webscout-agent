from webscout.cli import main


def test_cli_refuses_remote_target_without_token(capsys):
    # no network should happen: the guard returns before any scan
    rc = main(["scan", "http://example.com"])
    assert rc == 2
    assert "prove ownership" in capsys.readouterr().err


def test_severity_order_covers_every_severity():
    # guards the bug where a new severity (e.g. "critical") sorts to the bottom
    from webscout.cli import _ORDER
    from webscout.findings import SEVERITIES

    assert set(_ORDER) == set(SEVERITIES)
    assert _ORDER["critical"] < _ORDER["high"] < _ORDER["info"]


def test_fail_on_threshold():
    from webscout.cli import _fails
    from webscout.findings import Finding

    lows = [Finding("h", "low", "x", "http://u")]
    highs = lows + [Finding("h", "high", "y", "http://u")]
    assert _fails(highs, "high") is True       # a high finding meets the bar
    assert _fails(lows, "high") is False        # below the bar -> pass
    assert _fails(highs, "critical") is False   # nothing reaches critical -> pass
    assert _fails(highs, "never") is False      # gating off
    assert _fails([], "high") is False          # no findings -> pass


def test_diff_reports_new_and_fixed_and_gates(tmp_path, capsys):
    from webscout.findings import Finding
    from webscout.store import FindingStore

    db = str(tmp_path / "s.db")
    t = "http://127.0.0.1:3000"
    old = [Finding("h", "medium", "Missing CSP", t), Finding("h", "low", "Old low", t)]
    new = [Finding("h", "medium", "Missing CSP", t), Finding("h", "high", "New SQLi", t)]
    with FindingStore(db) as s:
        s.save_scan(t, old)
        s.save_scan(t, new)

    rc = main(["diff", t, "--db", db, "--fail-on", "high"])
    out = capsys.readouterr().out
    assert rc == 1  # a new high finding trips the gate
    assert "1 new, 1 fixed" in out
    assert "New SQLi" in out and "Old low" in out


def test_diff_first_scan_has_no_baseline(tmp_path, capsys):
    from webscout.findings import Finding
    from webscout.store import FindingStore

    db = str(tmp_path / "s.db")
    with FindingStore(db) as s:
        s.save_scan("http://127.0.0.1:3000", [Finding("h", "high", "X", "http://127.0.0.1:3000")])
    assert main(["diff", "--db", db, "--fail-on", "high"]) == 0  # nothing to compare -> pass
    assert "no baseline" in capsys.readouterr().out


def test_cli_rejects_malformed_target(capsys):
    assert main(["scan", "http://"]) == 2
    assert "invalid target" in capsys.readouterr().err


def test_cli_rejects_malformed_token_before_any_request(capsys):
    # a guessable token like "html" used to verify any SPA that returns 200 for every path
    assert main(["scan", "http://example.com", "--token", "html"]) == 2
    assert "malformed --token" in capsys.readouterr().err


def test_run_scanner_reports_ok_and_error():
    from webscout.cli import _run_scanner

    assert _run_scanner(lambda t: ["f"], "http://x", "nuclei") == (["f"], "ok")
    findings, status = _run_scanner(lambda t: 1 / 0, "http://x", "zap")
    assert findings == [] and status.startswith("error:")


def test_token_command_prints_a_valid_token(capsys):
    from webscout.verify import is_valid_token

    assert main(["token"]) == 0
    assert is_valid_token(capsys.readouterr().out.strip())


def test_scan_reports_unreachable_target(monkeypatch, capsys):
    import httpx

    import webscout.cli as cli

    def _boom(*a, **k):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(cli, "run_scan", _boom)
    assert cli.main(["scan", "http://127.0.0.1:3000"]) == 3
    assert "could not reach" in capsys.readouterr().err


def test_roe_rejects_scanner_not_in_checks(tmp_path, capsys):
    roe = tmp_path / "roe.yaml"
    roe.write_text(
        "target: http://127.0.0.1:3000\nchecks: [security-headers]\n", encoding="utf-8"
    )
    # --nuclei requested but the roe does not allow it -> refuse before scanning
    assert main(["scan", "--roe", str(roe), "--nuclei"]) == 2
    assert "not in the roe allowed checks" in capsys.readouterr().err


def test_roe_rejects_mismatched_positional_target(tmp_path, capsys):
    roe = tmp_path / "roe.yaml"
    roe.write_text("target: http://127.0.0.1:3000\n", encoding="utf-8")
    assert main(["scan", "http://evil.com", "--roe", str(roe)]) == 2
    assert "does not match the roe" in capsys.readouterr().err


def test_scan_needs_target_or_roe(capsys):
    assert main(["scan"]) == 2
    assert "give a target" in capsys.readouterr().err


def test_cli_agent_flag_prints_report(monkeypatch, capsys):
    import contextlib

    import webscout.cli as cli
    from webscout.findings import Finding
    from webscout.pipeline import Assessment

    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: [Finding("c", "high", "X", "http://127.0.0.1:3000/")])
    monkeypatch.setattr(cli, "SafeClient", lambda *a, **k: contextlib.nullcontext(object()))
    monkeypatch.setattr(
        cli, "investigate",
        lambda findings, client, brain, **k: [Assessment(findings[0], "CONFIRMED (stub)")],
    )
    assert cli.main(["scan", "http://127.0.0.1:3000", "--agent"]) == 0
    out = capsys.readouterr().out
    assert "WebScout report" in out and "CONFIRMED (stub)" in out


def test_print_explains_an_issue_once_but_lists_every_url(capsys):
    from webscout.cli import _print
    from webscout.findings import Finding

    _print([Finding("zap", "low", "X", f"http://x/{p}", "why") for p in "ab"], "x")
    out = capsys.readouterr().out
    assert out.count("why") == 1
    assert "at http://x/a" in out and "at http://x/b" in out and "2 finding(s)" in out


def test_ownership_steps_name_the_file_and_the_token():
    from webscout.cli import _ownership_steps
    from webscout.verify import make_token

    token = make_token()
    steps = _ownership_steps("https://example.com", token)
    assert token in steps
    assert "example.com/.well-known/webscout-verify.txt" in steps
    assert "DNS TXT record" in steps


def test_verify_command_passes_local_without_network(capsys):
    assert main(["verify", "http://127.0.0.1:3000", "--token", "ignored"]) == 0
    assert "local" in capsys.readouterr().out


def test_verify_command_wants_a_token_for_remote(capsys):
    assert main(["verify", "https://example.com"]) == 2
    assert "--token" in capsys.readouterr().err


def test_verify_command_rejects_malformed_token(capsys):
    assert main(["verify", "https://example.com", "--token", "html"]) == 2
    assert "malformed --token" in capsys.readouterr().err


def test_scan_json_output(monkeypatch, capsys, tmp_path):
    import json as _json

    import webscout.cli as cli
    from webscout.findings import Finding

    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: [
        Finding("security-headers", "medium", "No clickjacking protection", "http://127.0.0.1:3000/")])
    assert cli.main(["scan", "http://127.0.0.1:3000", "--json",
                     "--audit", str(tmp_path / "a.jsonl")]) == 0
    data = _json.loads(capsys.readouterr().out)
    assert data["host"] == "127.0.0.1" and data["counts"]["medium"] == 1
    f = data["findings"][0]
    assert f["title"] == "No clickjacking protection" and "X-Frame-Options" in f["fix"]
    assert "verdict" not in f  # no agent ran


def test_scan_json_includes_verdict_with_agent(monkeypatch, capsys, tmp_path):
    import contextlib
    import json as _json

    import webscout.cli as cli
    from webscout.findings import Finding
    from webscout.pipeline import Assessment

    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: [Finding("c", "high", "X", "http://127.0.0.1:3000/")])
    monkeypatch.setattr(cli, "SafeClient", lambda *a, **k: contextlib.nullcontext(object()))
    monkeypatch.setattr(cli, "investigate",
                        lambda findings, client, brain, **k: [Assessment(findings[0], "CONFIRMED (stub)")])
    assert cli.main(["scan", "http://127.0.0.1:3000", "--json", "--agent",
                     "--audit", str(tmp_path / "a.jsonl")]) == 0
    data = _json.loads(capsys.readouterr().out)
    assert data["findings"][0]["verdict"] == "CONFIRMED (stub)"


def test_serve_needs_streamlit(monkeypatch, capsys):
    import importlib.util

    import webscout.cli as cli
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert cli.main(["serve"]) == 2
    assert "Streamlit" in capsys.readouterr().err


def test_serve_launches_streamlit(monkeypatch):
    import importlib.util
    import subprocess

    import webscout.cli as cli
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
    captured = {}
    monkeypatch.setattr(subprocess, "call", lambda cmd: captured.update(cmd=cmd) or 0)
    assert cli.main(["serve"]) == 0
    assert "streamlit" in captured["cmd"] and any(c.endswith("webapp.py") for c in captured["cmd"])
    assert "--server.address=127.0.0.1" in captured["cmd"]  # not open to the network


def _gentle(monkeypatch, tmp_path, handler, *args):
    """`scan --gentle` against a made-up site; returns the exit code and what was asked for."""
    import httpx

    import webscout.cli as cli
    from webscout.webrun import scan_site

    sent = []

    def answer(request):
        sent.append(request.url)
        return handler(request)

    monkeypatch.setattr(cli, "scan_site", lambda *a, **k: scan_site(
        *a, **{**k, "rate_per_second": 1000}, transport=httpx.MockTransport(answer)))
    return cli.main(["scan", "--gentle", "--fail-on", "high", "--audit", str(tmp_path / "a.jsonl"),
                     *args]), sent


def _leaky(request):
    import httpx

    if request.url.path == "/.env":
        return httpx.Response(200, text="DB_PASSWORD=hunter2")
    if request.url.path == "/":
        return httpx.Response(200, html='<a href="/item?id=1">item</a>')
    return httpx.Response(404 if request.url.path != "/item" else 200)


def test_a_gentle_scan_fails_the_build_on_an_exposed_file_and_sends_no_attacks(
        monkeypatch, tmp_path, capsys):
    code, sent = _gentle(monkeypatch, tmp_path, _leaky, "http://127.0.0.1:3000")
    out = capsys.readouterr().out
    assert code == 1 and "Exposed config or password file" in out and "hunter2" not in out
    assert {str(u.query, "ascii") for u in sent} <= {"", "id=1"}  # only links the site has


def test_a_gentle_scan_that_broke_off_is_not_a_pass(monkeypatch, tmp_path, capsys):
    import httpx

    def down(request):
        raise httpx.ConnectError("refused")

    code, _ = _gentle(monkeypatch, tmp_path, down, "http://127.0.0.1:3000")
    shown = capsys.readouterr()
    assert code == 3 and "incomplete" in shown.err and "no issues" not in shown.out


def test_a_gentle_scan_keeps_to_the_checks_the_roe_allows(monkeypatch, tmp_path):
    roe = tmp_path / "roe.yaml"
    roe.write_text("target: http://127.0.0.1:3000\nchecks: [cookies]\n", encoding="utf-8")
    code, sent = _gentle(monkeypatch, tmp_path, _leaky, "--roe", str(roe))
    assert code == 0 and "/.env" not in {u.path for u in sent}
