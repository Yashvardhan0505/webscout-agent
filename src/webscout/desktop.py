"""The Windows app: a native window (Qt) over the same pipeline as the CLI and web app.
The installer's shortcut runs `pythonw -m webscout.desktop`.

No browser and no server. Anything that touches the network runs in a background
thread, and only `_Window._ui` brings its results back: Qt widgets belong to the main
thread. Text from a scanned site is always shown as plain text or escaped.
"""
from __future__ import annotations

import os
import sys
import threading
import traceback
from collections import Counter
from html import escape
from pathlib import Path

import dns.resolver
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QIcon
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import aikey
from .cli import _json_report, _load_env
from .fixes import fix_config, fix_hint
from .login import Login
from .report import checklist_html, html_report
from .scope import ScopeGuard, is_local_target, root_url
from .shopcheck import CHECKLIST_TITLE, fixes_heading, top_fixes, verdict
from .verify import WELL_KNOWN_PATH, check_ownership, meta_tag, saved_token
from .webrun import (
    CHECKS,
    GENTLE,
    GLYPH,
    SEVERITIES,
    ai_providers,
    build_brain,
    incomplete_note,
    scan_site,
    step_statuses,
)

_ICON = str(Path(__file__).with_name("icon.png"))
_APP_ID = "Yashvardhan0505.WebScout"  # also on the shortcut, so the taskbar groups them
_COLOURS = {"critical": "#ff5c6c", "high": "#ff8a65", "medium": "#f0c48a", "low": "#8ec7d2",
            "info": "#b6c7c7", "failed": "#ff8a94", "running": "#f0c48a", "done": "#8fd0b0"}
_STYLE = """
QWidget { font-size: 10pt; }
QMainWindow, QDialog, #setup { background: #12191b; }
QLabel#title { font-size: 17pt; font-weight: 600; }
QLabel#heading { font-size: 11pt; font-weight: 600; }
QLabel#hint { color: #b6c7c7; }
QLabel#error { color: #ff8a94; }
QLabel#verdict { font-size: 15pt; font-weight: 600; }
QLineEdit, QComboBox, QListWidget, QTextBrowser {
  background: #0b1012; border: 1px solid #3a474a; border-radius: 6px; padding: 6px; }
QLineEdit:focus, QListWidget:focus, QTextBrowser:focus { border-color: #ee6674; }
QListWidget::item { padding: 5px 4px; }
QListWidget::item:selected { background: #24454c; color: #ffffff; }
QPushButton { background: #243033; border: 1px solid #44555a; border-radius: 6px; padding: 7px 14px; }
QPushButton:hover { background: #2e3d41; }
QPushButton:focus { border-color: #ee6674; }
QPushButton:disabled { color: #75868a; }
QPushButton#scan { background: #ee6674; color: #1a0a0d; font-weight: 600; }
QPushButton#scan:hover { background: #f57f8b; }
QPushButton#scan:disabled { background: #55393e; color: #b09a9d; }
QScrollBar { background: transparent; border: 0; }
QScrollBar:vertical { width: 10px; }
QScrollBar:horizontal { height: 10px; }
QScrollBar::handle { background: #44555a; border-radius: 5px; min-height: 28px; min-width: 28px; }
QScrollBar::handle:hover { background: #5d7277; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QProgressBar { background: #0b1012; border: 0; border-radius: 3px; max-height: 6px; }
QProgressBar::chunk { background: #8fd0b0; border-radius: 3px; }
"""


class _Stopped(Exception):
    """The user pressed Stop."""


def _label(text: str = "", name: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)  # Qt guesses otherwise, and would render a site's HTML
    label.setWordWrap(True)
    label.setObjectName(name)
    return label


def _column(*widgets) -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    for widget in widgets:
        layout.addWidget(widget)
    return box


def finding_html(engagement, assessment) -> str:
    """One finding for the details pane. Every part can quote the site, so all is escaped."""
    f = assessment.finding

    def block(text: str) -> str:
        return ('<p style="font-family:Consolas; white-space:pre-wrap; background:#1b2628">'
                f"{escape(text)}</p>")

    out = [f"<h3>{escape(f.title)}</h3><p>{escape(assessment.verdict)}</p>"]
    if f.detail and f.detail not in assessment.verdict:
        out.append(f"<p>{escape(f.detail)}</p>")
    if f.evidence:
        out.append("<p><b>Proof</b></p>" + block(f.evidence))
    out.append(f"<p><b>Fix:</b> {escape(fix_hint(f.title))}</p>")
    if (config := fix_config(f.title)):
        out.append(block(config))
    out.append(f"<p>Checked at {escape(f.url)}</p>")
    if (others := engagement.also_reported(f)):
        out.append("<p>Also reported, not checked one by one:<br>"
                   + "<br>".join(map(escape, others)) + "</p>")
    return "".join(out)


class _KeyDialog(QDialog):
    """Paste an AI key once. It is checked before it is kept, and never shown again."""

    def __init__(self, window: _Window) -> None:
        super().__init__(window)
        self._window = window
        self.setWindowTitle("Add an AI key")
        self.setMinimumWidth(440)
        kept = ("Windows encrypts it for your account on this PC." if aikey.CAN_SAVE
                else "It is kept only until you close the app.")
        info = QLabel(  # fixed text of ours, so its links may work
            'Paste a key from <a style="color:#8ec7d2" href="https://platform.claude.com/settings/keys">'
            'Claude</a> or <a style="color:#8ec7d2" href="https://platform.openai.com/api-keys">OpenAI</a>. '
            f"{kept} It is sent only to that provider, which charges you for AI scans.")
        info.setWordWrap(True)
        info.setOpenExternalLinks(True)
        self.key = QLineEdit(placeholderText="sk-...", echoMode=QLineEdit.EchoMode.Password)
        self.key.setAccessibleName("AI key")
        self.message = _label(name="error")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                                   | QDialogButtonBox.StandardButton.Cancel)
        self.save = buttons.button(QDialogButtonBox.StandardButton.Save)
        self.save.setText("Save key")
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        for widget in (info, self.key, self.message, buttons):
            layout.addWidget(widget)

    def _check(self) -> None:
        key = self.key.text().strip()
        name = aikey.env_name(key)
        if name is None:
            self.message.setText("That does not look like a Claude or OpenAI key. They start with sk-.")
            return
        self.save.setEnabled(False)
        self.message.setText("Checking the key...")

        def checked(problem, error) -> None:
            if not self.isVisible():  # cancelled meanwhile: keep nothing
                return
            self.save.setEnabled(True)
            if error or problem:
                self.message.setText(problem or "The key could not be checked. Try again.")
                return
            try:
                aikey.remember(name, key)
            except OSError:
                self.message.setText("Windows could not save the key.")
                return
            self.accept()

        self._window.in_background(lambda: aikey.problem_with(name, key), checked)


class _Window(QMainWindow):
    _ui = Signal(object)  # a function to run on the main thread

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("WebScout")
        self.setWindowIcon(QIcon(_ICON))
        self.resize(1180, 780)
        self._ui.connect(self._run_on_ui)
        self._target = self._host = ""  # what was checked, not what is typed since
        self._verified: set[str] = set()
        self._engagement = None
        self._stop = threading.Event()
        self._scanning = False

        split = QSplitter()
        split.addWidget(self._build_setup())
        split.addWidget(self._build_results())
        split.setSizes([430, 750])
        split.setChildrenCollapsible(False)
        self.setCentralWidget(split)
        self._show_ai()
        self._retarget()

    # --- threads ---
    def _run_on_ui(self, call) -> None:
        call()

    def in_background(self, work, then) -> None:
        """Run work() in a thread, then then(result, error) on the main thread."""
        def run() -> None:
            try:
                result, error = work(), None
            except Exception as exc:
                if not isinstance(exc, _Stopped):
                    traceback.print_exc()  # to webscout.log
                result, error = None, exc
            self._ui.emit(lambda: then(result, error))
        threading.Thread(target=run, daemon=True).start()

    # --- layout ---
    def _build_setup(self) -> QWidget:
        self.url = QLineEdit(placeholderText="https://example.com or http://127.0.0.1:3000")
        self.url.setAccessibleName("Website address")
        self.url.textChanged.connect(self._retarget)
        self.url.returnPressed.connect(self._continue)
        self.next = QPushButton("Continue")
        self.next.clicked.connect(self._continue)
        self.note = _label()

        self.steps = _label()
        self.steps.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                           | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.tag_step, self.file_step, self.dns_step = _label(), _label(), _label()
        copy_tag = QPushButton("Copy the tag")
        copy_tag.clicked.connect(lambda: self._copy(meta_tag(saved_token(self._host))))
        save_file = QPushButton("Save the file...")
        save_file.clicked.connect(self._save_proof)
        copy_line = QPushButton("Copy the DNS value")
        copy_line.clicked.connect(lambda: self._copy(saved_token(self._host)))
        self.verify = QPushButton("Verify ownership")
        self.verify.clicked.connect(lambda: self._verify())
        self.ownership = _column(
            _label("Prove you own this site", "heading"), self.steps,
            self.tag_step, copy_tag, self.file_step, save_file, self.dns_step, copy_line,
            _label("Then come back and check. You only do this once per site.", "hint"), self.verify)

        self.checks = {}
        for key, name in CHECKS.items():
            self.checks[key] = QCheckBox(name, checked=True)
        self.use_ai = QCheckBox("Use AI (writes the report summary and prioritises pages)")
        self.provider = QComboBox()
        self.provider.setAccessibleName("AI provider")
        self.ai_note = _label(name="hint")
        self.add_key = QPushButton("Add an AI key...")
        self.add_key.clicked.connect(self._add_key)
        self.remove_key = QPushButton("Remove saved AI key")
        self.remove_key.clicked.connect(self._remove_key)

        self.login = QGroupBox("Log in first (optional)", checkable=True, checked=False)
        self.login_url, self.username, self.marker = QLineEdit(), QLineEdit(), QLineEdit()
        self.password = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.marker.setPlaceholderText("Logout")
        form = QFormLayout(self.login)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        for name, field in (("Login page URL", self.login_url), ("Username", self.username),
                            ("Password", self.password),
                            ("Text shown only once logged in", self.marker)):
            form.addRow(name, field)

        self.options = _column(
            _label("Checks", "heading"), *self.checks.values(),
            _label("Security headers are always checked. These checks send harmless test requests "
                   "to your site.", "hint"),
            _label("AI (optional)", "heading"), self.use_ai, self.provider, self.ai_note,
            self.add_key, self.remove_key, self.login)
        self.scan = QPushButton("Scan")
        self.scan.setObjectName("scan")
        self.scan.clicked.connect(self._scan_or_stop)
        self.shop_check = QPushButton("Shop check")
        self.shop_check.clicked.connect(lambda: self._start_scan(list(GENTLE)))

        inside = _column(
            _label("WebScout", "title"),
            _label("Scan a website you own for security issues. It never scans a site until you "
                   "prove you own it.", "hint"),
            _label("Website", "heading"), self.url, self.next, self.note, self.ownership, self.options)
        inside.setObjectName("setup")
        inside.layout().setContentsMargins(18, 16, 18, 16)
        inside.layout().addStretch()
        scroll = QScrollArea(widgetResizable=True, frameShape=QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(inside)
        foot = _column(self.shop_check,
                       _label("Runs only the gentle checks, whatever is ticked above. Use it on a busy site.", "hint"),
                       self.scan)
        foot.layout().setContentsMargins(18, 0, 18, 12)
        side = _column(scroll, foot)  # Scan stays in view however long the options are
        side.setMinimumWidth(380)
        return side

    def _build_results(self) -> QWidget:
        self.progress = QProgressBar(textVisible=False)
        self.plan = QListWidget(wordWrap=True)
        self.plan.setAccessibleName("Scan steps")
        self.verdict = _label(name="verdict")
        self.verdict_note = _label()
        self.summary = _label("No scan yet.")
        self.warning = _label(name="error")
        self.findings = QListWidget(wordWrap=True)
        self.findings.setAccessibleName("Findings")
        for box in (self.plan, self.findings):
            box.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.findings.currentRowChanged.connect(self._show_finding)
        self.details = QTextBrowser()
        self.details.setAccessibleName("Finding details")
        self.prepared_by = QLineEdit(placeholderText="Prepared by (optional, shown on the report)")
        self.prepared_by.setAccessibleName("Prepared by")
        self.save_html = QPushButton("Save report...")
        self.save_html.clicked.connect(lambda: self._save("html"))
        self.save_json = QPushButton("Save JSON...")
        self.save_json.clicked.connect(lambda: self._save("json"))

        lists = QSplitter()
        lists.addWidget(self.findings)
        lists.addWidget(self.details)
        lists.setSizes([330, 420])
        saving = QWidget()
        row = QHBoxLayout(saving)
        row.setContentsMargins(0, 0, 0, 0)
        for widget in (self.prepared_by, self.save_html, self.save_json):
            row.addWidget(widget)
        top = _column(_label("Progress", "heading"), self.progress, self.plan)
        bottom = _column(self.verdict, self.verdict_note, _label("Findings", "heading"), self.summary, self.warning, lists, saving)
        bottom.layout().setStretchFactor(lists, 1)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(top)
        split.addWidget(bottom)
        split.setSizes([290, 490])
        split.setChildrenCollapsible(False)
        box = _column(split)
        box.layout().setContentsMargins(12, 16, 18, 12)
        self._show_engagement(None)
        return box

    # --- target and ownership ---
    def _retarget(self) -> None:
        """The address changed: nothing proven or found for the old one applies to it."""
        self._target = self._host = ""
        self.note.clear()
        self.ownership.hide()
        self.options.hide()
        self.next.show()
        self._show_engagement(None)
        self._refresh_scan()

    def _error(self, text: str) -> None:
        self.note.setObjectName("error")
        self._say(text)

    def _hint(self, text: str) -> None:
        self.note.setObjectName("hint")
        self._say(text)

    def _say(self, text: str) -> None:
        self.note.setText(text)
        self.note.style().polish(self.note)  # the colour follows the name

    def _continue(self) -> None:
        target = self.url.text().strip()
        if not target or self._scanning:
            return
        try:
            host = ScopeGuard(target).host
        except ValueError as exc:
            self._error(f"Invalid address: {exc}")
            return
        self._target, self._host = target, host
        if is_local_target(host):
            self._unlock(f"{host} is local, so no ownership check is needed.")
        elif host in self._verified:
            self._unlock(f"✓ Verified: you own {host}.")
        else:
            home = root_url(target)
            self.steps.setText(f"Do any one of these. Your line is:\n{saved_token(host)}")
            self.tag_step.setText(f"1. Paste a tag inside the <head> of your home page, {home}")
            self.file_step.setText(f"2. Or upload a file so that it opens at {home.rstrip('/')}{WELL_KNOWN_PATH}")
            self.dns_step.setText(f"3. Or add a DNS TXT record for {host}")
            self.next.hide()
            self.ownership.show()
            self._verify(first_look=True)  # the proof may be in place already

    def _copy(self, text: str) -> None:
        QApplication.clipboard().setText(text)
        self.statusBar().showMessage("Copied", 4000)

    def _save_proof(self) -> None:
        name = WELL_KNOWN_PATH.rsplit("/", 1)[1]
        path, _ = QFileDialog.getSaveFileName(self, "Save", str(Path.home() / "Downloads" / name),
                                              "Text (*.txt)")
        if not path:
            return
        try:
            Path(path).write_text(saved_token(self._host) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, "WebScout", f"The file could not be saved.\n{exc}")
        else:
            self.statusBar().showMessage(f"Saved to {path}", 15000)

    def _unlock(self, text: str) -> None:
        self._hint(text)
        self.next.hide()
        self.ownership.hide()
        self.login_url.setPlaceholderText(f"{self._target.rstrip('/')}/login")
        self.options.show()
        self._refresh_scan()

    def _verify(self, *, first_look: bool = False) -> None:
        target, host, token = self._target, self._host, saved_token(self._host)
        self.verify.setEnabled(False)
        self._hint("Checking whether you already proved this site..." if first_look
                   else "Looking for your proof on the site...")

        def checked(owned, error) -> None:
            self.verify.setEnabled(True)
            if owned:
                self._verified.add(host)
            if target != self._target:  # another address was typed meanwhile
                return
            if owned:
                self._unlock(f"✓ Verified: you own {host}.")
            elif first_look:
                self._hint("The scan unlocks once you prove this site is yours.")
            else:
                self._error("The check failed. Try again." if owned is None else owned.problem)

        self.in_background(lambda: check_ownership(target, token, resolver=dns.resolver), checked)

    # --- AI key ---
    def _show_ai(self) -> None:
        providers = ai_providers()
        self.provider.clear()
        for name, kind in providers.items():
            self.provider.addItem(name, kind)
        self.use_ai.setVisible(bool(providers))
        if not providers:
            self.use_ai.setChecked(False)
        self.provider.setVisible(len(providers) > 1)
        self.ai_note.setText(
            "Uses your API key. The provider charges you, and receives the findings and text from "
            "scanned pages." if providers else "Scans work without AI. It adds a written summary.")
        self.add_key.setVisible(not providers)
        self.remove_key.setVisible(aikey.has_saved())

    def _add_key(self) -> None:
        if _KeyDialog(self).exec():
            self._show_ai()

    def _remove_key(self) -> None:
        aikey.forget()
        self._show_ai()

    # --- scan ---
    def _refresh_scan(self) -> None:
        allowed = bool(self._host) and (is_local_target(self._host) or self._host in self._verified)
        self.scan.setEnabled(allowed or self._scanning)
        self.scan.setText("Stop" if self._scanning else "Scan")
        self.shop_check.setEnabled(allowed and not self._scanning)

    def _scan_or_stop(self) -> None:
        if self._scanning:
            self._stop.set()
            self.scan.setEnabled(False)
            self.scan.setText("Stopping after this step...")
            return
        self._start_scan([key for key, box in self.checks.items() if box.isChecked()])

    def _start_scan(self, chosen: list[str]) -> None:
        login, password = None, ""
        if self.login.isChecked():
            fields = [f.text().strip() for f in (self.login_url, self.username, self.marker)]
            password = self.password.text()
            if not all(fields) or not password:
                self._error("Fill in all four login boxes, or untick Log in first.")
                return
            login = Login(*fields)
        target, local = self._target, is_local_target(self._host)
        kind = self.provider.currentData() if self.use_ai.isChecked() else None
        latest = []  # kept even if the scan stops early, so what it found is not lost

        def update(engagement) -> None:  # in the scan's thread: hand over a copy, not the live plan
            latest[:] = [engagement]
            steps = [(o.status, o.title, o.result) for o in engagement.objectives]
            self._ui.emit(lambda: self._show_plan(steps))
            if self._stop.is_set():
                raise _Stopped

        def work():
            return scan_site(target, verified=True, checks=chosen, login=login, password=password,
                             brain=build_brain(kind) if kind else None,
                             timeout=10.0 if local else 20.0, on_update=update)

        def finished(engagement, error) -> None:
            self._set_scanning(False)
            self._show_engagement(engagement or (latest[0] if latest else None))
            if error and not isinstance(error, _Stopped):
                self._warn(f"The scan stopped early: {error}")

        self._stop.clear()
        self._show_engagement(None)
        self.summary.setText("Scanning...")
        self._set_scanning(True)
        self.in_background(work, finished)

    def _set_scanning(self, on: bool) -> None:
        self._scanning = on
        self.url.setEnabled(not on)
        self.options.setEnabled(not on)
        self._refresh_scan()

    # --- results ---
    def _show_plan(self, steps) -> None:
        self.plan.clear()
        for status, title, result in steps:
            item = QListWidgetItem(f"{GLYPH[status]}  {title}" + (f"\n     {result}" if result else ""))
            if status in _COLOURS:
                item.setForeground(QColor(_COLOURS[status]))
            self.plan.addItem(item)
            if status in ("running", "done", "failed"):
                self.plan.scrollToItem(item)
        self.progress.setMaximum(max(len(steps), 1))
        self.progress.setValue(sum(s[0] in ("done", "failed") for s in steps))

    def _warn(self, text: str) -> None:
        self.warning.setText(f"{self.warning.text()} {text}".strip())
        self.warning.show()

    def _show_engagement(self, engagement) -> None:
        self._engagement = engagement
        self.findings.clear()
        self.details.clear()
        self.warning.clear()
        self.warning.hide()
        self.verdict.setVisible(engagement is not None)
        self.verdict_note.setVisible(engagement is not None)
        self.save_html.setEnabled(engagement is not None)
        self.save_json.setEnabled(engagement is not None)
        if engagement is None:
            self._show_plan([])
            self.summary.setText("No scan yet.")
            return
        self._show_plan([(o.status, o.title, o.result) for o in engagement.objectives])
        headline, meaning = verdict(engagement)
        self.verdict.setText(headline)
        fixes = [f"{n}. {harm} {todo} Send this to {who}."
                 for n, (harm, todo, who) in enumerate(top_fixes(engagement), 1)]
        self.verdict_note.setText("\n".join(
            [meaning, *([f"\n{fixes_heading(headline)}:", *fixes] if fixes else [])]))
        found = engagement.assessments
        counts = Counter(a.finding.severity for a in found)
        summary = " · ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        incomplete = incomplete_note(engagement)
        if incomplete:
            self._warn(incomplete)
        if not found:
            summary = ("Nothing found by the steps that ran." if incomplete
                       else "✓ No issues were found by these checks.")
        self.summary.setText(summary or f"{len(found)} finding(s)")
        for a in found:
            item = QListWidgetItem(f"{a.finding.severity.upper()}  {a.finding.title}")
            item.setForeground(QColor(_COLOURS.get(a.finding.severity, "#ffffff")))
            self.findings.addItem(item)
        self.findings.addItem(CHECKLIST_TITLE)  # always last, after the findings
        self.findings.setCurrentRow(0)

    def _show_finding(self, row: int) -> None:
        if self._engagement and row >= 0:
            found = self._engagement.assessments
            self.details.setHtml(finding_html(self._engagement, found[row]) if row < len(found)
                                 else f"<h3>{CHECKLIST_TITLE}</h3>{checklist_html()}")

    def _save(self, kind: str) -> None:
        engagement, host = self._engagement, self._host
        name = "webscout-report.html" if kind == "html" else "webscout-findings.json"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save", str(Path.home() / "Documents" / name), f"{kind.upper()} (*.{kind})")
        if not path:
            return
        prepared_by = self.prepared_by.text().strip()
        self._saving(True)

        def write() -> None:  # with AI on, this also asks it for the summary
            if kind == "html":
                text = html_report(engagement, prepared_by=prepared_by, ai_summary=True)
            else:
                text = _json_report(engagement.target, host, engagement.findings,
                                    step_statuses(engagement),
                                    {a.finding: a.verdict for a in engagement.assessments})
            Path(path).write_text(text, encoding="utf-8")

        def saved(_, error) -> None:
            self._saving(False)
            if error:
                QMessageBox.warning(self, "WebScout", f"The file could not be saved.\n{error}")
            else:
                self.statusBar().showMessage(f"Saved to {path}", 15000)

        self.in_background(write, saved)

    def _saving(self, on: bool) -> None:
        if on:
            self.statusBar().showMessage("Saving...")
        for button in (self.save_html, self.save_json):
            button.setEnabled(not on and self._engagement is not None)

    def come_forward(self) -> None:
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()


def _claim(name: str = "WebScout") -> int | None:
    """A handle that marks the app as open, or None when it already is.

    The installer looks for this name too (AppMutex), to ask people to close the app.
    """
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return None
    return handle


def _message_box(text: str) -> None:
    import ctypes
    ctypes.windll.user32.MessageBoxW(None, text, "WebScout", 0x10)


def make_app() -> QApplication:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("WebScout")
    app.setStyle("Fusion")
    app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    app.setStyleSheet(_STYLE)
    return app


def _run() -> int:
    import ctypes
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(_APP_ID)
    app = make_app()
    pipe = f"WebScout-{os.environ.get('USERNAME', '')}"
    if _claim() is None:  # already open: bring that window forward instead
        ctypes.windll.user32.AllowSetForegroundWindow(-1)  # Windows lets only us hand over focus
        socket = QLocalSocket()
        socket.connectToServer(pipe)
        socket.waitForConnected(2000)
        return 0
    _load_env()
    aikey.load_saved()
    window = _Window()
    server = QLocalServer(window)
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    server.newConnection.connect(window.come_forward)
    server.listen(pipe)
    window.show()
    return app.exec()


def main() -> None:
    data = Path(os.environ["LOCALAPPDATA"], "WebScout")
    data.mkdir(parents=True, exist_ok=True)
    os.chdir(data)  # the scan log goes to ./scans, and the install folder may be read-only
    # pythonw has no console, so without this the first print would crash
    log = open(data / "webscout.log", "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stderr = log
    try:
        code = _run()
    except Exception:
        traceback.print_exc()
        _message_box(f"WebScout could not start. Details are in {data / 'webscout.log'}")
        code = 1
    log.flush()
    os._exit(code)  # a scan still running must not keep a closed app alive


if __name__ == "__main__":
    main()
