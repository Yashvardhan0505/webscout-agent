"""The native window, driven without a screen. Skipped where the `desktop` extra is missing."""
import os
import sys
import threading
import time
from types import SimpleNamespace as NS

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from webscout import aikey, desktop  # noqa: E402
from webscout.findings import Finding  # noqa: E402
from webscout.verify import Ownership  # noqa: E402

LOCAL, REMOTE = "http://127.0.0.1:3000", "https://example.com"


def wait(ready, seconds=10):
    deadline = time.monotonic() + seconds
    while not ready():
        assert time.monotonic() < deadline, "timed out"
        desktop.QApplication.processEvents()
        time.sleep(0.005)


@pytest.fixture
def window(monkeypatch, tmp_path):
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(tmp_path))
    for name in aikey._NAMES:
        monkeypatch.setenv(name, "")
    app = desktop.make_app()
    w = desktop._Window()
    w.show()
    yield w
    w.close()
    w.deleteLater()  # or every later theme change restyles this window too
    app.processEvents()
    app.sendPostedEvents(None, 52)  # DeferredDelete


def enter(window, target):
    window.url.setText(target)
    window._continue()


def engagement(target=LOCAL, status="done", findings=()):
    found = [NS(finding=f, verdict="CONFIRMED") for f in findings]
    return NS(target=target, findings=list(findings), assessments=found, coverage="", login=None,
              brain=None, untested=lambda: [], attack_checks_off=False, also_reported=lambda f: [],
              objectives=[NS(title="Map the site", status=status, result="<img src=x>")])


def test_a_remote_site_is_locked_until_verified(window, monkeypatch):
    answers = [Ownership(False, "secret"), Ownership(False, "not there yet"), Ownership(True)]
    monkeypatch.setattr(desktop, "check_ownership", lambda *a, **kw: answers.pop(0))
    enter(window, REMOTE)
    assert "webscout-verify=" in window.steps.text()
    wait(window.verify.isEnabled)  # the first look is ours, so finding nothing is not an error
    assert not window.scan.isEnabled() and "unlocks once" in window.note.text()
    window._verify()
    wait(window.verify.isEnabled)
    assert not window.scan.isEnabled() and window.note.text() == "not there yet"
    window._verify()
    wait(window.verify.isEnabled)
    assert window.scan.isEnabled()
    window.url.setText(REMOTE + ".evil.test.com")  # proof for one site is not proof for another
    assert not window.scan.isEnabled()
    answers.append(Ownership(False))
    window._continue()
    wait(window.verify.isEnabled)
    assert not window.scan.isEnabled()


def test_a_site_already_proven_unlocks_by_itself_but_a_crash_does_not(window, monkeypatch):
    def crash(*a, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(desktop, "check_ownership", crash)
    enter(window, REMOTE)
    wait(window.verify.isEnabled)
    assert not window.scan.isEnabled()
    monkeypatch.setattr(desktop, "check_ownership", lambda *a, **kw: Ownership(True))
    window.url.setText("")
    enter(window, REMOTE)
    wait(window.scan.isEnabled)
    assert not window.ownership.isVisible()


def test_the_saved_file_and_copied_tag_carry_this_sites_line(window, monkeypatch, tmp_path):
    monkeypatch.setattr(desktop, "check_ownership", lambda *a, **kw: Ownership(False))
    enter(window, REMOTE)
    wait(window.verify.isEnabled)
    line = desktop.saved_token("example.com")
    out = tmp_path / "webscout-verify.txt"
    monkeypatch.setattr(desktop.QFileDialog, "getSaveFileName", lambda *a: (str(out), ""))
    window._save_proof()
    assert out.read_bytes().strip() == line.encode()
    copied = []
    monkeypatch.setattr(desktop.QApplication, "clipboard", lambda: NS(setText=copied.append))
    next(b for b in window.findChildren(desktop.QPushButton) if b.text() == "Copy the tag").click()
    assert copied == [f'<meta name="webscout-verify" content="{line}">']


def test_verifying_one_site_does_not_unlock_the_one_typed_meanwhile(window, monkeypatch):
    go = threading.Event()
    monkeypatch.setattr(desktop, "check_ownership",
                        lambda target, *a, **kw: Ownership(go.wait(5) and target == REMOTE))
    enter(window, REMOTE)
    enter(window, "https://example.org")
    go.set()
    wait(lambda: window._verified)
    wait(window.verify.isEnabled)
    assert not window.scan.isEnabled() and window._verified == {"example.com"}


def test_a_scan_shows_its_findings_and_saves_a_report(window, monkeypatch, tmp_path):
    bad = Finding(check="xss", severity="high", title="Bad <b>thing</b>", url=LOCAL, detail="detail", evidence="<script>alert(1)</script>")
    seen = {}

    def scan(target, **kw):
        seen.update(kw, target=target, thread=threading.current_thread())
        kw["on_update"](engagement())
        return engagement(findings=[bad])
    monkeypatch.setattr(desktop, "scan_site", scan)
    enter(window, LOCAL)
    window.checks["sqli"].setChecked(False)
    window.scan.click()
    wait(lambda: not window._scanning)
    assert seen["target"] == LOCAL and "sqli" not in seen["checks"] and len(seen["checks"]) == len(desktop.CHECKS) - 1
    assert seen["thread"] is not threading.main_thread()  # the window stays usable
    assert window.summary.text() == "1 high" and not window.warning.isVisible()
    assert "<script>alert(1)</script>" in window.details.toPlainText()  # shown, not interpreted

    window.findings.setCurrentRow(1)  # the owner's questions come after the last finding
    assert "work out the final price" in window.details.toPlainText()
    assert "Attacks to prevent" in window.details.toPlainText()

    monkeypatch.setattr(desktop, "html_report", lambda e, **kw: "report by " + kw["prepared_by"])
    out = tmp_path / "r.html"
    monkeypatch.setattr(desktop.QFileDialog, "getSaveFileName", lambda *a: (str(out), ""))
    window.prepared_by.setText("Me")
    window.save_html.click()
    wait(window.save_html.isEnabled)
    assert out.read_text(encoding="utf-8") == "report by Me"
    window.url.setText("http://127.0.0.1:4000")  # never show another site's results
    assert window.findings.count() == 0 and not window.save_html.isEnabled()


def test_a_step_that_failed_never_looks_clean(window, monkeypatch):
    monkeypatch.setattr(desktop, "scan_site", lambda t, **kw: engagement(status="failed"))
    enter(window, LOCAL)
    window.scan.click()
    wait(lambda: not window._scanning)
    assert "incomplete" in window.warning.text() and "No issues" not in window.summary.text()


def test_stop_and_a_crash_keep_what_was_found(window, monkeypatch):
    found = engagement(status="pending", findings=[Finding(check="xss", severity="low", title="Small", url=LOCAL, detail="d")])

    def scan(target, *, on_update, **kw):
        while True:
            on_update(found)
            time.sleep(0.01)
    monkeypatch.setattr(desktop, "scan_site", scan)
    enter(window, LOCAL)
    window.scan.click()
    assert window.scan.text() == "Stop"
    window.scan.click()
    wait(lambda: not window._scanning)
    assert "Small" in window.findings.item(0).text() and "incomplete" in window.warning.text()

    def crash(target, *, on_update, **kw):
        on_update(found)
        raise RuntimeError("no credit")
    monkeypatch.setattr(desktop, "scan_site", crash)
    window.scan.click()
    wait(lambda: not window._scanning)
    assert "Small" in window.findings.item(0).text() and "no credit" in window.warning.text()
    assert window.scan.isEnabled()


def test_a_half_filled_login_does_not_scan_logged_out(window, monkeypatch):
    calls = []
    monkeypatch.setattr(desktop, "scan_site", lambda t, **kw: calls.append(kw) or engagement())
    enter(window, LOCAL)
    window.login.setChecked(True)
    window.username.setText("me")
    window.scan.click()
    assert not calls and "login" in window.note.text()
    window.login_url.setText(LOCAL + "/login")
    window.password.setText(" pw ")
    window.marker.setText("Logout")
    window.scan.click()
    wait(lambda: not window._scanning)
    assert calls[0]["login"].logged_in_text == "Logout" and calls[0]["password"] == " pw "


def test_a_key_is_checked_then_turns_ai_on(window, monkeypatch):
    enter(window, LOCAL)
    assert not window.use_ai.isVisible() and window.add_key.isVisible()
    answers = ["That key was not accepted.", None]
    monkeypatch.setattr(aikey, "problem_with", lambda name, key: answers.pop(0))
    dialog = desktop._KeyDialog(window)
    dialog.show()
    dialog.key.setText("sk-ant-test-0123")
    dialog._check()
    wait(dialog.save.isEnabled)
    assert "not accepted" in dialog.message.text() and not aikey.has_saved()
    dialog._check()
    wait(lambda: not dialog.isVisible())
    window._show_ai()
    assert window.use_ai.isVisible() and not window.add_key.isVisible()
    window._remove_key()
    assert window.use_ai.isVisible() is not aikey.CAN_SAVE  # only a saved key can be removed


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mutex")
def test_only_one_copy_claims_the_app():
    import ctypes
    name = f"WebScoutTest{os.getpid()}"  # test runs may overlap
    first = desktop._claim(name)
    assert first and desktop._claim(name) is None
    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(first))
    assert desktop._claim(name)


def test_shop_check_runs_only_the_gentle_checks_and_shows_the_verdict(window, monkeypatch):
    seen = {}
    bug = Finding("cookies", "high", "Session cookie readable by scripts", LOCAL, "", "x")

    def scan(target, *, checks, **kw):
        seen["checks"] = set(checks)
        return engagement(findings=[bug])
    monkeypatch.setattr(desktop, "scan_site", scan)
    assert not window.shop_check.isEnabled()  # no site yet
    enter(window, LOCAL)
    window.shop_check.click()
    wait(window.shop_check.isEnabled)
    assert seen["checks"] == {"exposure", "leaks", "cookies"}
    assert window.verdict.text() == "Fix these first"
    assert "take over a customer's login" in window.verdict_note.text()


def test_the_page_follows_the_scan_from_the_first_click(window, monkeypatch):
    go = threading.Event()

    def scan(target, *, on_update, **kw):
        go.wait(5)
        return engagement()
    monkeypatch.setattr(desktop, "scan_site", scan)
    assert window.pages.currentWidget() is window.start and not window.foot.isVisible()
    enter(window, LOCAL)
    assert window.start_title.text() == "Ready to check" and window.foot.isVisible()
    window.scan.click()  # nothing has answered yet, and the page already shows it
    assert window.pages.currentWidget() is window.scanning and window.plan.count() == 1
    go.set()
    wait(lambda: not window._scanning)
    assert window.pages.currentWidget() is window.results
    window.findings.setCurrentRow(window.findings.count() - 1)
    assert "<img src=x>" in window.details.toPlainText()  # the steps, shown and not interpreted


def test_a_scan_that_cannot_start_says_why(window, monkeypatch):
    def scan(target, **kw):
        raise RuntimeError("no such AI key")
    monkeypatch.setattr(desktop, "scan_site", scan)
    enter(window, LOCAL)
    window.scan.click()
    wait(lambda: not window._scanning)
    assert window.pages.currentWidget() is window.start and window.start_text.isVisible()
    assert window.start_text.text() == "no such AI key"


def test_a_narrow_window_stacks_the_results(window, monkeypatch):
    monkeypatch.setattr(desktop, "scan_site", lambda t, **kw: engagement())
    enter(window, LOCAL)
    window.scan.click()
    wait(lambda: not window._scanning)
    lists = window.findings.parentWidget()
    for width, way in ((1180, "Horizontal"), (700, "Vertical"), (1180, "Horizontal")):
        window.resize(width, 700)
        wait(lambda way=way: lists.orientation().name == way)


def test_messages_move_nothing_below_them(window, monkeypatch):
    monkeypatch.setattr(desktop, "check_ownership", lambda *a, **kw: Ownership(False, "not there yet"))
    enter(window, REMOTE)
    wait(window.verify.isEnabled)
    places = set()
    settle = time.monotonic() + 0.3
    wait(lambda: time.monotonic() > settle)  # the new section is still being laid out
    for text in ("", "Short.", "The tag was not found on the home page of this site. Check it again."):
        window._error(text)
        for _ in range(20):
            desktop.QApplication.processEvents()
        places.add(window.ownership.y())
    assert max(places) - min(places) <= 1  # a pixel of rounding is not a shift


def test_the_dark_theme_recolours_open_results_and_is_remembered(window, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # the choice is saved in the folder the app runs in
    desktop._use_theme("light")
    bug = Finding("cookies", "high", "Session cookie readable by scripts", LOCAL, "", "x")
    monkeypatch.setattr(desktop, "scan_site", lambda t, **kw: engagement(findings=[bug]))
    enter(window, LOCAL)
    window.scan.click()
    wait(lambda: not window._scanning)
    light, dark = (desktop._THEMES[name]["high"] for name in ("light", "dark"))
    assert light in window.details.toHtml()
    size = window.size()
    window.theme.click()
    for _ in range(20):
        desktop.QApplication.processEvents()
    assert window.size() == size
    assert dark in window.details.toHtml() and light not in window.details.toHtml()
    assert window.theme.text() == "Light mode" and window.verdict.text() == "Fix these first"
    desktop._use_theme("light")
    desktop.make_app()  # as on the next start
    assert desktop._C["high"] == dark
    desktop._use_theme("light")


def test_a_long_title_keeps_its_severity_in_view(window, monkeypatch):
    short, long = "Open redirect", "Session cookie sent on cross-site requests (SameSite=None) " * 2
    bugs = [Finding("x", "high", title, LOCAL, "", "x") for title in (short, long)]
    monkeypatch.setattr(desktop, "scan_site", lambda t, **kw: engagement(findings=bugs))
    enter(window, LOCAL)
    window.scan.click()
    wait(lambda: not window._scanning)
    line = window.findings.fontMetrics().lineSpacing()
    one, several = (window.findings.visualItemRect(window.findings.item(n)).height() for n in (0, 1))
    assert several >= one + line
