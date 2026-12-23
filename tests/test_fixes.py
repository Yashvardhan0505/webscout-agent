import json

from webscout.cli import main
from webscout.findings import Finding
from webscout.fixes import detect_stack, propose_fixes
from webscout.store import FindingStore

URL = "http://127.0.0.1:3000/"


def _f(title, sev="medium"):
    return Finding("c", sev, title, URL)


ALL = [
    _f("Missing Content-Security-Policy"),
    _f("Missing X-Content-Type-Options: nosniff", "low"),
    _f("Missing Referrer-Policy", "low"),
    _f("No clickjacking protection", "low"),
]


def test_apache_writes_every_header():
    files, notes = propose_fixes(ALL, "apache")
    conf = files[".htaccess"]
    for header in ("Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy",
                   "X-Frame-Options"):
        assert f'Header always set {header} "' in conf
    assert notes == []


def test_nginx_uses_add_header():
    files, _ = propose_fixes([_f("No clickjacking protection")], "nginx")
    assert 'add_header X-Frame-Options "DENY" always;' in files["webscout-headers.conf"]


def test_static_can_only_do_csp_and_referrer():
    files, notes = propose_fixes(ALL, "static")
    html = files["webscout-headers.html"]
    assert '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">' in html
    assert '<meta name="referrer" content="no-referrer">' in html
    assert "X-Frame-Options" not in html
    assert any("nosniff" in n for n in notes) and any("clickjacking" in n for n in notes)


def test_netlify_and_cloudflare_use_a_headers_file():
    for server in ("netlify", "cloudflare"):
        files, notes = propose_fixes(ALL, server)
        text = files["_headers"]
        assert "/*" in text
        assert "  Content-Security-Policy: default-src 'self'" in text
        assert "  X-Frame-Options: DENY" in text
        assert notes == []  # real headers, so every finding is fixable (unlike static)


def test_vercel_writes_valid_json_headers():
    files, _ = propose_fixes(ALL, "vercel")
    rule = json.loads(files["vercel.json"])["headers"][0]
    assert rule["source"] == "/(.*)"
    values = {h["key"]: h["value"] for h in rule["headers"]}
    assert values["Content-Security-Policy"] == "default-src 'self'"
    assert values["X-Frame-Options"] == "DENY"


def test_detect_stack_from_marker_files(tmp_path):
    assert detect_stack(str(tmp_path)) is None
    (tmp_path / "netlify.toml").write_text("")
    assert detect_stack(str(tmp_path)) == "netlify"
    (tmp_path / "vercel.json").write_text("{}")
    assert detect_stack(str(tmp_path)) == "vercel"  # vercel.json is checked first


def test_fix_auto_detects_platform(tmp_path, capsys):
    repo = tmp_path / "site"
    (repo / ".git").mkdir(parents=True)
    (repo / "netlify.toml").write_text("", encoding="utf-8")
    db = _db(tmp_path, ALL)
    assert main(["fix", "--db", db, "--repo", str(repo)]) == 0  # no --server
    out = capsys.readouterr().out
    assert "detected platform: netlify" in out
    assert (repo / "_headers").read_text(encoding="utf-8").startswith("# Added by WebScout")


def test_code_bugs_are_never_guessed():
    findings = [_f("SQL injection (error-based)", "high"),
                _f("Reflected cross-site scripting (XSS)", "high")]
    files, notes = propose_fixes(findings, "apache")
    assert files == {}  # nothing safe to auto-write
    assert any("parameterised" in n for n in notes) and any("escape" in n for n in notes)


def _db(tmp_path, findings):
    path = str(tmp_path / "scan.db")
    with FindingStore(path) as store:
        store.save_scan(URL, findings)
    return path


def test_fix_writes_into_a_repo_and_prints_pr_steps(tmp_path, capsys):
    repo = tmp_path / "site"
    (repo / ".git").mkdir(parents=True)
    db = _db(tmp_path, ALL + [_f("SQL injection (error-based)", "high")])
    assert main(["fix", "--db", db, "--repo", str(repo), "--server", "apache"]) == 0
    assert (repo / ".htaccess").read_text(encoding="utf-8").count("Header always set") == 4
    out = capsys.readouterr().out
    assert "gh pr create" in out and "parameterised" in out


def test_fix_refuses_to_overwrite_or_write_outside_a_repo(tmp_path, capsys):
    repo = tmp_path / "site"
    (repo / ".git").mkdir(parents=True)
    (repo / ".htaccess").write_text("existing\n", encoding="utf-8")
    db = _db(tmp_path, ALL)
    assert main(["fix", "--db", db, "--repo", str(repo), "--server", "apache"]) == 2
    assert "not overwriting" in capsys.readouterr().err
    assert (repo / ".htaccess").read_text(encoding="utf-8") == "existing\n"
    assert main(["fix", "--db", db, "--repo", str(tmp_path / "no-git"), "--server", "apache"]) == 2


def test_fix_uses_the_newest_scan_and_never_creates_a_database(tmp_path, capsys):
    path = str(tmp_path / "scan.db")
    with FindingStore(path) as store:
        assert store.latest_scan() is None
        store.save_scan(URL, [_f("old")])
        store.save_scan("http://b.test/", [_f("new")])
        target, findings = store.latest_scan()
    assert (target, [f.title for f in findings]) == ("http://b.test/", ["new"])
    (tmp_path / ".git").mkdir()
    missing = tmp_path / "typo.db"
    assert main(["fix", "--db", str(missing), "--repo", str(tmp_path), "--server", "nginx"]) == 2
    assert not missing.exists()


def test_apache_fix_cannot_break_a_server_without_mod_headers():
    conf = propose_fixes(ALL, "apache")[0][".htaccess"]
    assert conf.index("<IfModule mod_headers.c>") < conf.index("Header always")
    assert conf.endswith("</IfModule>")


def test_engage_keeps_doubted_findings_and_fix_only_mentions_them(tmp_path, monkeypatch):
    import webscout.cli as cli
    from webscout.pipeline import Assessment

    def fake_run(engagement, roe):
        engagement.findings = ALL[:2]
        engagement.assessments = [Assessment(ALL[0], "CONFIRMED"),
                                  Assessment(ALL[1], "FALSE ALARM: not there")]

    monkeypatch.setattr(cli, "run_app", fake_run)
    path = str(tmp_path / "scan.db")
    assert main(["engage", URL, "--db", path, "--audit", str(tmp_path / "a.jsonl")]) == 0
    with FindingStore(path) as store:
        saved = store.latest_scan()[1]
    assert [f.title for f in saved] == [f.title for f in ALL[:2]]
    files, notes = propose_fixes(saved, "apache")
    assert "nosniff" not in files[".htaccess"]
    assert "Check by hand" in notes[0]


def test_fix_hint_covers_headers_guidance_and_unknown():
    from webscout.fixes import fix_hint
    assert "X-Frame-Options" in fix_hint("No clickjacking protection")
    assert "parameterised" in fix_hint("SQL injection (error-based, login)")
    assert fix_hint("Something brand new") == "needs a person to look at it"


def test_fix_config_gives_nginx_and_apache_for_headers():
    from webscout.fixes import fix_config
    cfg = fix_config("Missing Content-Security-Policy")
    assert cfg is not None
    assert 'nginx:   add_header Content-Security-Policy "default-src \'self\'" always;' in cfg
    assert 'Apache:  Header always set Content-Security-Policy "default-src \'self\'"' in cfg


def test_fix_config_is_none_when_the_fix_is_code():
    from webscout.fixes import fix_config
    assert fix_config("Reflected cross-site scripting (XSS)") is None
    assert fix_config("Something brand new") is None
