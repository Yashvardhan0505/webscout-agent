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
from PySide6.QtCore import (
    QEasingCurve,
    QPoint,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPen, QPixmap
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
    QGraphicsOpacityEffect,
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
    QStackedWidget,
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
_TICK = Path(__file__).with_name("tick.png").as_posix()
_APP_ID = "Yashvardhan0505.WebScout"  # also on the shortcut, so the taskbar groups them
_COLOURS = {"critical": "#b4323c", "high": "#a8541f", "medium": "#86651a", "low": "#2f6f86",
            "info": "#566274", "failed": "#b4323c", "running": "#2b5c9e", "done": "#2f7553"}
_ACCENT, _INK, _MUTED = "#2b5c9e", "#17202e", "#566274"
_STYLE = """
QWidget { font-size: 10pt; color: #17202e; }
QMainWindow, QDialog, QStatusBar, #page { background: #f6f8fb; }
QLabel#title { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 22pt; font-weight: 700; }
QLabel#verdict { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 30pt; font-weight: 700; }
QLabel#heading { font-family: "Cascadia Mono", Consolas; color: #566274; font-size: 8pt; padding-top: 8px; }
QLabel#caption { font-size: 11pt; color: #3a4658; }
QLabel#count { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 26pt; font-weight: 700; }
QLabel#hint { color: #566274; }
QLabel#error { color: #a83740; }
QLabel#card { background: #ffffff; border: 1px solid #dce3ec; border-radius: 12px; padding: 14px 16px; }
QLabel#step, QLabel#stepdone { color: #566274; font-size: 11pt; padding: 11px 16px; }
QLabel#stepnow { background: #2b5c9e; color: #ffffff; border-radius: 12px;
  font-size: 11pt; font-weight: 600; padding: 11px 16px; }
QLineEdit, QComboBox, QListWidget, QTextBrowser {
  background: #ffffff; border: 1px solid #dce3ec; border-radius: 10px; padding: 8px; }
QLineEdit:focus, QListWidget:focus, QTextBrowser:focus { border-color: #2b5c9e; }
QListWidget { outline: 0; }
QListWidget::item { padding: 8px; border-radius: 8px; }
QListWidget::item:hover { background: #f6f8fb; }
QListWidget::item:selected { background: #e4edf8; color: #17202e; }
QPushButton { background: #ffffff; border: 1px solid #b6c2d1; border-radius: 10px; padding: 9px 16px; font-weight: 600; }
QPushButton:hover { border-color: #17202e; }
QPushButton:pressed { background: #eaeff5; }
QPushButton:focus { border-color: #2b5c9e; }
QPushButton:disabled { color: #8792a3; border-color: #dce3ec; }

#side, #side #setup { background: #17263d; }
#side QLabel, #side QCheckBox, #side QGroupBox { color: #ffffff; }
#side QLabel#hint, #side QLabel#heading { color: #c3cfdf; }
#side QLabel#error { background: #ffffff; color: #a83740; border-radius: 8px; padding: 4px 8px; }
#side QCheckBox:disabled, #side QLabel:disabled { color: #7f90a8; }
#side QLineEdit, #side QComboBox { border-color: #ffffff; }
#side QLineEdit:disabled { background: #cdd7e4; border-color: #cdd7e4; }
#side QLineEdit:focus { border: 2px solid #3b76c0; padding: 7px; }
#side QPushButton { background: #17263d; color: #ffffff; border-color: #6d83a3; }
#side QPushButton:hover { background: #223552; border-color: #ffffff; }
#side QPushButton:focus { border: 2px solid #ffffff; padding: 8px 15px; }
#side QPushButton:disabled { color: #7f90a8; border-color: #364a68; }
#side QPushButton#primary { background: #3b76c0; border-color: #3b76c0; color: #ffffff; }
#side QPushButton#primary:hover { background: #4c86cf; border-color: #4c86cf; }
#side QPushButton#primary:focus { border-color: #ffffff; }
#side QPushButton#primary:disabled { background: #17263d; border-color: #364a68; color: #7f90a8; }
#side QGroupBox { border: 1px solid #364a68; border-radius: 10px; margin-top: 10px; padding: 22px 10px 8px 10px; }
#side ::indicator { width: 16px; height: 16px; border: 1px solid #c3cfdf; border-radius: 5px; }
#side ::indicator:hover { border-color: #ffffff; }
#side ::indicator:checked { background: #3b76c0; border-color: #3b76c0; image: url("TICK"); }
#side ::indicator:checked:disabled { background: #6d83a3; border-color: #6d83a3; }
#side QCheckBox { spacing: 9px; padding: 1px; border: 1px solid transparent; border-radius: 5px; }
#side QCheckBox:focus { border-color: #ffffff; }
#side QGroupBox::title { subcontrol-origin: margin; left: 10px; top: 2px; }

QSplitter::handle { background: transparent; }
QScrollBar { background: transparent; border: 0; }
QScrollBar:vertical { width: 10px; }
QScrollBar:horizontal { height: 10px; }
QScrollBar::handle { background: #c6d0dc; border-radius: 5px; min-height: 28px; min-width: 28px; }
QScrollBar::handle:hover { background: #9dabbd; }
#side QScrollBar::handle { background: #364a68; }
#side QScrollBar::handle:hover { background: #6d83a3; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QProgressBar { background: #dfe6ef; border: 0; border-radius: 3px; max-height: 6px; }
QProgressBar::chunk { background: #2b5c9e; border-radius: 3px; }
"""


STEPS_TITLE = "What was checked"


class _Stopped(Exception):
    """The user pressed Stop."""


def _label(text: str = "", name: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)  # Qt guesses otherwise, and would render a site's HTML
    label.setWordWrap(True)
    label.setIndent(0)  # or padded labels start 2px further in than the rest
    label.setObjectName(name)
    if name == "heading":
        font = label.font()
        font.setCapitalization(QFont.Capitalization.AllUppercase)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 1.5)
        label.setFont(font)
    return label


def _rename(widget: QWidget, name: str) -> None:
    widget.setObjectName(name)
    widget.style().unpolish(widget)  # the style follows the name
    widget.style().polish(widget)


def _column(*widgets) -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    for widget in widgets:
        layout.addWidget(widget)
    return box


def _motion() -> bool:
    """False when the person turned animations off in Windows."""
    if sys.platform != "win32":
        return True
    import ctypes
    on = ctypes.c_int(1)
    ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(on), 0)  # SPI_GETCLIENTAREAANIMATION
    return bool(on.value)


def _animate(target, name: bytes, start, end, ms: int) -> QPropertyAnimation:
    move = QPropertyAnimation(target, name, target)
    move.setDuration(ms)
    move.setStartValue(start)
    move.setEndValue(end)
    move.setEasingCurve(QEasingCurve.Type.OutCubic)
    move.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)
    return move


def _fade_from(widget: QWidget) -> None:
    """Call just before changing `widget`: a picture of it as it was fades away over the change,
    so the new content is there, and usable, from the first moment."""
    if not widget.isVisible() or not _motion():
        return
    old = QLabel(widget)
    old.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    old.setPixmap(widget.grab())
    old.resize(widget.size())
    effect = QGraphicsOpacityEffect(old)
    old.setGraphicsEffect(effect)
    old.show()
    _animate(effect, b"opacity", 1.0, 0.0, 260).finished.connect(old.deleteLater)


class _Paper(QWidget):
    """A page with a faint grid, like drawing paper."""

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#f6f8fb"))
        painter.setPen(QColor("#eaeff5"))
        for x in range(0, self.width(), 36):
            painter.drawLine(x, 0, x, self.height())
        for y in range(0, self.height(), 36):
            painter.drawLine(0, y, self.width(), y)


class _Figure(QWidget):
    """A line drawing of a web page. A scan line passes over it and turns what it has read blue:
    once when it appears, or again and again with `loop`."""

    def __init__(self, width: int, height: int, *, loop: bool = False) -> None:
        super().__init__()
        self.setFixedSize(width, height)
        self._sweep = QVariantAnimation(self, startValue=0.0, endValue=1.0, duration=2200,
                                        loopCount=-1 if loop else 1)
        self._sweep.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._sweep.valueChanged.connect(lambda _: self.update())

    def showEvent(self, event) -> None:
        if _motion():
            self._sweep.start()

    def hideEvent(self, event) -> None:
        self._sweep.stop()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width() - 2.0, self.height() - 2.0
        line = h * (self._sweep.currentValue() if _motion() else 1.0)
        for colour, top, bottom in ((_ACCENT, 0.0, line), (_INK, line, h + 2)):
            painter.setClipRect(QRectF(0, top, w + 2, bottom - top))
            painter.setPen(QPen(QColor(colour), 1.3))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(1, 1, w, h), 9, 9)
            painter.drawLine(QPointF(1, h * 0.16), QPointF(w, h * 0.16))
            for n in range(3):
                painter.drawEllipse(QPointF(w * 0.05 + n * w * 0.04, h * 0.085), w * 0.011, w * 0.011)
            painter.drawRoundedRect(QRectF(w * 0.58, h * 0.27, w * 0.35, h * 0.34), 5, 5)
            painter.drawLine(QPointF(w * 0.58, h * 0.61), QPointF(w * 0.72, h * 0.4))
            painter.drawLine(QPointF(w * 0.72, h * 0.4), QPointF(w * 0.93, h * 0.58))
            for y, end in ((0.3, 0.5), (0.39, 0.44), (0.48, 0.48), (0.74, 0.93), (0.83, 0.78)):
                painter.drawLine(QPointF(w * 0.07, h * y), QPointF(w * end, h * y))
            painter.drawRoundedRect(QRectF(w * 0.07, h * 0.54, w * 0.17, h * 0.09), 4, 4)
        if 0 < line < h:
            painter.setClipping(False)
            painter.fillRect(QRectF(0, line - 1, w + 2, 2), QColor(_ACCENT))


class _Skeleton(QWidget):
    """Grey shapes where the results will be, with a slow shine while a scan runs."""

    def __init__(self) -> None:
        super().__init__()
        self.setAccessibleName("Results are loading")
        self.setFixedHeight(150)
        self._shine = QVariantAnimation(self, startValue=-0.4, endValue=1.4, duration=1900, loopCount=-1)
        self._shine.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._shine.valueChanged.connect(lambda _: self.update())

    def showEvent(self, event) -> None:
        if _motion():
            self._shine.start()

    def hideEvent(self, event) -> None:
        self._shine.stop()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        middle = self._shine.currentValue() or 0.0
        shade = QLinearGradient(0, 0, self.width(), 0)
        for at, colour in ((middle - 0.3, "#e5ebf2"), (middle, "#f5f8fb"), (middle + 0.3, "#e5ebf2")):
            shade.setColorAt(min(max(at, 0.0), 1.0), QColor(colour))
        painter.setBrush(shade)
        for row in range(self.height() // 50):
            for top, height, share in ((4, 14, (0.62, 0.48, 0.55)[row % 3]), (26, 10, 0.24)):
                painter.drawRoundedRect(QRectF(0, row * 50 + top, self.width() * share, height), 5, 5)


class _Reflow(QSplitter):
    """Two panes side by side, or one above the other when there is no room for that."""

    def resizeEvent(self, event) -> None:
        narrow = self.width() < 560
        way = Qt.Orientation.Vertical if narrow else Qt.Orientation.Horizontal
        if way != self.orientation():
            self.setOrientation(way)
            self.setSizes([170, 270] if narrow else [330, 420])
        self.setMinimumHeight(440 if narrow else 260)
        super().resizeEvent(event)


def _dot(colour: str) -> QIcon:
    picture = QPixmap(20, 20)
    picture.fill(Qt.GlobalColor.transparent)
    painter = QPainter(picture)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(colour))
    painter.drawEllipse(4, 4, 12, 12)
    painter.end()
    icon = QIcon(picture)
    icon.addPixmap(picture, QIcon.Mode.Selected)  # or Qt tints it in the selected row
    return icon


def steps_html(engagement) -> str:
    """Every step of the scan and how it went. A result can quote the site, so it is escaped."""
    return f"<h3>{STEPS_TITLE}</h3>" + "".join(
        f'<p><span style="color:{_COLOURS.get(o.status, _MUTED)}">{GLYPH[o.status]}</span>&nbsp; '
        f"{escape(o.title)}" + (f'<br><span style="color:#566274">{escape(o.result)}</span>' if o.result else "")
        + "</p>" for o in engagement.objectives)


def finding_html(engagement, assessment) -> str:
    """One finding for the details pane. Every part can quote the site, so all is escaped."""
    f = assessment.finding

    def block(text: str) -> str:
        return ('<p style="font-family:Consolas; white-space:pre-wrap; background:#eaeff5">'
                f"{escape(text)}</p>")

    out = [f'<p style="color:{_COLOURS.get(f.severity, _INK)}"><b>{escape(f.severity.capitalize())}</b></p>'
           f"<h3>{escape(f.title)}</h3><p>{escape(assessment.verdict)}</p>"]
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
            'Paste a key from <a style="color:#2b5c9e; text-decoration:underline" href="https://platform.claude.com/settings/keys">'
            'Claude</a> or <a style="color:#2b5c9e; text-decoration:underline" href="https://platform.openai.com/api-keys">OpenAI</a>. '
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
        split.setSizes([390, 790])
        split.setStretchFactor(1, 1)  # a wider window gives the room to the results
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
        self.next.setObjectName("primary")
        self.next.clicked.connect(self._continue)
        self.note = _label()
        self.note.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.note.setMinimumHeight(2 * self.note.fontMetrics().lineSpacing() + 10)  # so a message moves nothing

        self.steps = _label()
        self.steps.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                           | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.tag_step, self.file_step, self.dns_step = _label(), _label(), _label()
        copy_tag = QPushButton("Copy the tag")
        copy_tag.clicked.connect(lambda: self._copy(meta_tag(saved_token(self._host)), copy_tag))
        save_file = QPushButton("Save the file...")
        save_file.clicked.connect(self._save_proof)
        copy_line = QPushButton("Copy the DNS value")
        copy_line.clicked.connect(lambda: self._copy(saved_token(self._host), copy_line))
        self.verify = QPushButton("Verify ownership")
        self.verify.setObjectName("primary")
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
        self.scan.setObjectName("primary")
        self.scan.clicked.connect(self._scan_or_stop)
        self.shop_check = QPushButton("Shop check")
        self.shop_check.clicked.connect(lambda: self._start_scan(list(GENTLE)))

        inside = _column(
            _label("WebScout", "title"),
            _label("Security checks for websites you own.", "hint"),
            _label("Website", "heading"), self.url, self.next, self.note, self.ownership, self.options)
        inside.setObjectName("setup")
        inside.layout().setContentsMargins(20, 20, 20, 16)
        inside.layout().addStretch()
        scroll = QScrollArea(widgetResizable=True, frameShape=QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(inside)
        # the margin gives up the scroll bar's 10px, so nothing moves when the bar comes and goes
        scroll.verticalScrollBar().rangeChanged.connect(
            lambda _, most: inside.layout().setContentsMargins(20, 20, 10 if most else 20, 16))
        self.foot = foot = _column(self.shop_check,
                                   _label("Runs only the gentle checks, whatever is ticked above. "
                                          "Use it on a busy site.", "hint"),
                                   self.scan)
        foot.layout().setContentsMargins(20, 12, 20, 16)
        self.setup = side = _column(scroll, foot)  # Scan stays in view however long the options are
        side.setObjectName("side")
        side.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        side.setMinimumWidth(310)
        return side

    def _build_start(self) -> QWidget:
        """Shown while there is nothing to report: what to do, with the current step marked."""
        self.start_title, self.start_text = _label(name="verdict"), _label(name="caption")
        self.start_steps = [_label(f"{n}   {text}", "step") for n, text in enumerate((
            "Enter your website's address",
            "Prove the site is yours, once",
            "Run a check and get the fixes in plain words"), 1)]
        inside = _column(_Figure(250, 160), self.start_title, self.start_text, *self.start_steps)
        inside.layout().insertSpacing(1, 14)
        inside.layout().insertSpacing(4, 10)
        inside.setMaximumWidth(540)
        page = _Paper()
        row = QHBoxLayout(page)
        row.setContentsMargins(28, 24, 28, 24)
        row.addWidget(inside, 1, Qt.AlignmentFlag.AlignVCenter)
        return page

    def _build_results(self) -> QWidget:
        self.progress = QProgressBar(textVisible=False)
        self.plan = QListWidget(wordWrap=True)
        self.plan.setAccessibleName("Scan steps")
        self.verdict = _label(name="verdict")
        self.meaning = _label(name="caption")
        self.verdict_note = _label(name="card")
        self.verdict_note.setTextFormat(Qt.TextFormat.RichText)  # our own text, and escaped
        self.summary = _label(name="hint")
        self.counts = {}
        tiles = QWidget()
        tiles_row = QHBoxLayout(tiles)
        tiles_row.setContentsMargins(0, 4, 0, 4)
        tiles_row.setSpacing(28)
        for severity in SEVERITIES:
            number = _label(name="count")
            number.setStyleSheet(f"color: {_COLOURS[severity]}")
            self.counts[severity] = (_column(number, _label(severity, "heading")), number)
            self.counts[severity][0].layout().setSpacing(0)
            tiles_row.addWidget(self.counts[severity][0])
        tiles_row.addStretch(1)
        self.warning = _label(name="error")
        self.findings = QListWidget(wordWrap=True)
        self.findings.setAccessibleName("Findings")
        self.findings.setIconSize(QSize(20, 20))
        for box in (self.plan, self.findings):
            box.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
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

        lists = _Reflow()
        lists.addWidget(self.findings)
        lists.addWidget(self.details)
        lists.setChildrenCollapsible(False)
        lists.setSizes([330, 420])
        saving = QWidget()
        row = QHBoxLayout(saving)
        row.setContentsMargins(0, 0, 0, 0)
        for widget in (self.prepared_by, self.save_html, self.save_json):
            row.addWidget(widget)

        self.start = self._build_start()
        self.scanning_title = _label(name="verdict")
        self.scanning_step = _label(name="caption")
        head = QWidget()
        head_row = QHBoxLayout(head)
        head_row.setContentsMargins(0, 0, 0, 8)
        head_row.addWidget(_column(self.scanning_title, self.scanning_step), 1, Qt.AlignmentFlag.AlignVCenter)
        head_row.addWidget(_Figure(150, 96, loop=True))
        self.scanning = _column(head, self.progress, _label("Steps", "heading"), self.plan,
                                _label("Findings", "heading"), _Skeleton())
        self.scanning.layout().setStretchFactor(self.plan, 1)
        report = _column(self.verdict, self.meaning, self.summary, self.warning, tiles, self.verdict_note,
                         _label("Findings", "heading"), lists)
        report.setObjectName("page")
        report.layout().setStretchFactor(lists, 1)
        scroll = QScrollArea(widgetResizable=True, frameShape=QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(report)
        self.results = _column(scroll, saving)
        for page in (self.scanning, self.results):
            page.layout().setContentsMargins(24, 20, 24, 16)
        self.pages = QStackedWidget()
        for page in (self.start, self.scanning, self.results):
            self.pages.addWidget(page)
        self.pages.setMinimumWidth(360)
        return self.pages

    def _go(self, page: QWidget) -> None:
        if self.pages.currentWidget() is not page:
            _fade_from(self.pages)
            self.pages.setCurrentWidget(page)
            if self.pages.isVisible() and _motion():  # the new page settles into place
                _animate(page, b"pos", QPoint(0, 18), QPoint(0, 0), 320)

    def _show_start(self, title: str = "", text: str = "") -> None:
        """The page for "no results", for where the person is now or for a given message."""
        at = 0 if not self._host else 2 if self._allowed() else 1
        self.start_title.setText(title or ("Check your website", "Prove it's yours", "Ready to check")[at])
        self.start_text.setText(text or (
            "WebScout looks for security problems on a site you own and explains how to fix them.",
            f"This stops anyone else from scanning {self._host}. You only do it once.",
            f"Shop check is the gentle choice for a busy site. Scan runs every check you ticked on {self._host}.",
        )[at])
        for n, step in enumerate(self.start_steps):
            _rename(step, "stepdone" if n < at else "stepnow" if n == at else "step")
            step.setText(("✓" if n < at else str(n + 1)) + step.text()[1:])

    # --- target and ownership ---
    def _retarget(self) -> None:
        """The address changed: nothing proven or found for the old one applies to it."""
        self._target = self._host = ""
        self.note.clear()
        self._section(None)
        self.next.setEnabled(True)
        self._show_engagement(None)
        self._refresh_scan()

    def _section(self, shown: QWidget | None) -> None:
        """Show the ownership steps, the scan options, or neither."""
        boxes = (self.ownership, self.options)
        if any(box.isHidden() == (box is shown) for box in boxes):
            _fade_from(self.setup)
            for box in boxes:
                box.setVisible(box is shown)
            self.foot.setVisible(shown is self.options)  # no dead buttons before there is a site to scan

    def _error(self, text: str) -> None:
        self.note.setText(text)
        _rename(self.note, "error")

    def _hint(self, text: str) -> None:
        self.note.setText(text)
        _rename(self.note, "hint")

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
            self.next.setEnabled(False)
            self._section(self.ownership)
            self._refresh_scan()
            self._verify(first_look=True)  # the proof may be in place already

    def _copy(self, text: str, button: QPushButton) -> None:
        QApplication.clipboard().setText(text)
        label = button.text()
        if label != "✓ Copied":
            button.setText("✓ Copied")
            QTimer.singleShot(1600, button, lambda: button.setText(label))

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
        self.next.setEnabled(False)
        self.login_url.setPlaceholderText(f"{self._target.rstrip('/')}/login")
        self._section(self.options)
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
    def _allowed(self) -> bool:
        return bool(self._host) and (is_local_target(self._host) or self._host in self._verified)

    def _refresh_scan(self) -> None:
        allowed = self._allowed()
        self.scan.setEnabled(allowed or self._scanning)
        self.scan.setText("Stop" if self._scanning else "Scan")
        self.shop_check.setEnabled(allowed and not self._scanning)
        self._show_start()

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
                if self._engagement is None:
                    self._show_start("The scan could not start", str(error))
                self._warn(f"The scan stopped early: {error}")

        self._stop.clear()
        self._set_scanning(True)
        self.scanning_title.setText(f"Checking {self._host}")
        self._show_plan([("running", "Starting", "")])  # at once; the real steps follow
        self._go(self.scanning)
        self.in_background(work, finished)

    def _set_scanning(self, on: bool) -> None:
        self._scanning = on
        self.url.setEnabled(not on)
        self.options.setEnabled(not on)
        self._refresh_scan()

    # --- results ---
    def _show_plan(self, steps) -> None:
        while self.plan.count() > len(steps):
            self.plan.takeItem(self.plan.count() - 1)
        for row, (status, title, result) in enumerate(steps):
            if row == self.plan.count():
                self.plan.addItem("")
            item = self.plan.item(row)  # changed in place, so the list does not flicker
            item.setText(f"{GLYPH[status]}  {title}" + (f"  ·  {result}" if result else ""))
            item.setForeground(QColor(_COLOURS.get(status, _MUTED)))
            if status == "running":
                self.scanning_step.setText(f"Step {row + 1} of {len(steps)}" if len(steps) > 1 else "Starting")
                self.plan.scrollToItem(item)
        done = sum(s[0] in ("done", "failed") for s in steps)
        self.progress.setMaximum(max(len(steps), 1) * 100)
        if done and _motion():
            _animate(self.progress, b"value", self.progress.value(), done * 100, 450)
        else:
            self.progress.setValue(done * 100)

    def _warn(self, text: str) -> None:
        self.warning.setText(f"{self.warning.text()} {text}".strip())
        self.warning.show()

    def _show_engagement(self, engagement) -> None:
        self._engagement = engagement
        self.findings.clear()
        self.details.clear()
        self.warning.clear()
        self.warning.hide()
        self.save_html.setEnabled(engagement is not None)
        self.save_json.setEnabled(engagement is not None)
        if engagement is None:
            self._go(self.start)
            return
        headline, meaning = verdict(engagement)
        self.verdict.setText(headline)
        self.meaning.setText(meaning)
        fixes = [f'<tr><td style="color:{_ACCENT}; padding:5px 14px 5px 0"><b>{n:02}</b></td>'
                 f'<td style="padding:5px 0"><b>{escape(harm, quote=False)}</b><br>{escape(todo, quote=False)} '
                 f'<span style="color:{_MUTED}">Send this to {escape(who, quote=False)}.</span></td></tr>'
                 for n, (harm, todo, who) in enumerate(top_fixes(engagement), 1)]
        self.verdict_note.setText(f"<b>{fixes_heading(headline)}</b><table>{''.join(fixes)}</table>")
        self.verdict_note.setVisible(bool(fixes))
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
        self.summary.setVisible(not found)  # the big numbers say it otherwise
        for severity, (tile, number) in self.counts.items():
            number.setText(str(counts[severity]))
            tile.setVisible(counts[severity] > 0)
        for a in found:
            self.findings.addItem(QListWidgetItem(_dot(_COLOURS.get(a.finding.severity, _INK)),
                                                  f"{a.finding.title}\n{a.finding.severity.capitalize()}"))
        for title in (CHECKLIST_TITLE, STEPS_TITLE):  # always after the findings
            self.findings.addItem(QListWidgetItem(_dot("#b6c2d1"), title))
        self.findings.setCurrentRow(0)
        self._go(self.results)

    def _show_finding(self, row: int) -> None:
        if self._engagement and row >= 0:
            found = self._engagement.assessments
            self.details.setHtml(finding_html(self._engagement, found[row]) if row < len(found)
                                 else f"<h3>{CHECKLIST_TITLE}</h3>{checklist_html()}" if row == len(found)
                                 else steps_html(self._engagement))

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
    app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    app.setStyleSheet(_STYLE.replace("TICK", _TICK))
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
