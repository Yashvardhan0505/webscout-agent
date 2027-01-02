"""UI smoke tests for the Streamlit app, via Streamlit's own AppTest. Skipped
where the `app` extra is not installed (e.g. CI, which installs only `dev`)."""
from pathlib import Path

import pytest

from webscout.webrun import CHECKS

pytest.importorskip("streamlit")  # needs the `app` extra


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # the same, on Windows
    import webscout.verify
    monkeypatch.setattr(webscout.verify, "check_ownership",  # no test looks at the real example.com
                        lambda *a, **kw: webscout.verify.Ownership(False, "no <head> tag"))
    return tmp_path


def _app():
    from streamlit.testing.v1 import AppTest

    import webscout
    return AppTest.from_file(str(Path(webscout.__file__).with_name("webapp.py")))


def _checks(at):
    pills = at.get("pills") or at.get("button_group")  # the name depends on the version
    return len(pills[0].value)


def test_app_loads_without_error():
    at = _app().run(timeout=30)
    assert at.title and not at.exception


def test_remote_target_is_gated_until_verified():
    at = _app().run(timeout=30)
    at.text_input[0].set_value("https://example.com").run(timeout=30)
    labels = [b.label for b in at.button]
    assert "Verify ownership" in labels and "Scan" not in labels  # locked
    assert not at.exception


def test_a_failed_check_says_why_and_a_proven_site_unlocks_by_itself(monkeypatch):
    at = _app().run(timeout=30)
    at.text_input[0].set_value("https://example.com").run(timeout=30)
    assert not at.error
    next(b for b in at.button if b.label == "Verify ownership").click().run(timeout=30)
    assert "head" in at.error[0].value
    import webscout.verify
    monkeypatch.setattr(webscout.verify, "check_ownership", lambda *a, **kw: webscout.verify.Ownership(True))
    at.text_input[0].set_value("https://example.org").run(timeout=30)
    assert "Scan" in [b.label for b in at.button] and not at.exception


def test_the_token_survives_reopening_the_app():
    shown = []
    for _ in range(2):
        at = _app().run(timeout=30)
        at.text_input[0].set_value("https://example.com").run(timeout=30)
        shown.append(at.code[0].value)
    assert "webscout-verify=" in shown[0] and shown[0] == shown[1]


def test_local_target_unlocks_the_scan():
    at = _app().run(timeout=30)
    at.text_input[0].set_value("http://127.0.0.1:3000").run(timeout=30)
    assert "Scan" in [b.label for b in at.button] and _checks(at) == len(CHECKS)
    assert not at.exception


def _engagement(target, status="done"):
    from types import SimpleNamespace as NS
    step = NS(title="Map the site", status=status, untested=0, result="<img src=x>")
    return NS(untested=lambda: [], attack_checks_off=False, target=target, findings=[], assessments=[], objectives=[step], coverage="",
              login=None, brain=None)


def _scanned(monkeypatch, status):
    import webscout.report
    import webscout.webrun
    monkeypatch.setattr(webscout.webrun, "scan_site",
                        lambda target, **kw: _engagement(target, status))
    monkeypatch.setattr(webscout.report, "html_report", lambda e, **kw: "report")
    at = _app().run(timeout=30)
    at.text_input[0].set_value("http://127.0.0.1:3000").run(timeout=30)
    next(b for b in at.button if b.label == "Scan").click().run(timeout=30)
    assert not at.exception
    return at


def test_a_step_that_failed_never_looks_clean(monkeypatch):
    at = _scanned(monkeypatch, "failed")
    assert at.warning and not at.success


def test_results_do_not_follow_you_to_another_target(monkeypatch):
    at = _scanned(monkeypatch, "done")
    assert at.success and "Check these yourself" in [e.label for e in at.expander]
    at.text_input[0].set_value("http://127.0.0.1:4000").run(timeout=30)
    assert not at.success and not at.exception


def test_rail_escapes_text_from_the_scanned_site(monkeypatch):
    at = _scanned(monkeypatch, "done")
    page = "".join(str(h.proto.body) for h in at.get("html"))
    assert "&lt;img src=x&gt;" in page and "<img" not in page
