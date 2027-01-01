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
from string import Template

import dns.resolver
from PySide6.QtCore import (
    QEasingCurve,
    QPoint,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSettings,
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
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QStyledItemDelegate,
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
_THEMES = {
    "light": {
        "page": "#f6f8fb", "card": "#ffffff", "line": "#dce3ec", "edge": "#b6c2d1", "grid": "#eaeff5",
        "ink": "#17202e", "muted": "#566274", "soft": "#3a4658", "off": "#8792a3", "accent": "#2b5c9e",
        "chosen": "#e4edf8", "bar": "#c6d0dc", "bar_hover": "#9dabbd", "track": "#dfe6ef",
        "bone": "#e5ebf2", "shine": "#f5f8fb", "critical": "#b4323c", "high": "#a8541f",
        "medium": "#86651a", "low": "#2f6f86", "done": "#2f7553", "error": "#a83740", "side": "#17263d",
        "side_ink": "#ffffff", "side_muted": "#c3cfdf", "side_off": "#7f90a8", "side_line": "#364a68",
        "side_edge": "#6d83a3", "side_hover": "#223552", "side_field_off": "#cdd7e4", "button": "#3b76c0",
        "button_hover": "#3069b1", "on_button": "#ffffff", "info": "#566274",
        "failed": "#b4323c", "running": "#2b5c9e", "progress": "#2b5c9e",
    },
    "dark": {
        "page": "#0f1416", "card": "#0b1012", "line": "#2b373a", "edge": "#46575b", "grid": "#182023",
        "ink": "#f1f5f5", "muted": "#a9babc", "soft": "#c8d4d5", "off": "#75868a", "accent": "#ee6674",
        "chosen": "#24363b", "bar": "#354347", "bar_hover": "#5d7277", "track": "#1e282b",
        "bone": "#1a2326", "shine": "#2a373b", "critical": "#ff6b79", "high": "#ff9a78",
        "medium": "#f0c48a", "low": "#8ec7d2", "done": "#8fd0b0", "error": "#ff8a94", "side": "#151c1f",
        "side_ink": "#f1f5f5", "side_muted": "#a9babc", "side_off": "#75868a", "side_line": "#2b373a",
        "side_edge": "#46575b", "side_hover": "#29363a", "side_field_off": "#182023", "button": "#ee6674",
        "button_hover": "#f57f8b", "on_button": "#1a0a0d", "info": "#b6c7c7",
        "failed": "#ff6b79", "running": "#f0c48a", "progress": "#8fd0b0",
    },
}
_C = dict(_THEMES["light"])  # the colours in use, by name. A severity or step status is a name too
_SETTINGS = "settings.ini"  # beside the log: main() moves to that folder first
_STYLE = """
QWidget { font-size: 10pt; color: $ink; }
QMainWindow, QDialog, QStatusBar, #page { background: $page; }
QLabel#title { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 22pt; font-weight: 700; }
QLabel#verdict { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 30pt; font-weight: 700; }
QLabel#heading { font-family: "Cascadia Mono", Consolas; color: $muted; font-size: 8pt; padding-top: 8px; }
QLabel#caption { font-size: 11pt; color: $soft; }
QLabel#count { font-family: "Segoe UI Variable Display", "Segoe UI"; font-size: 26pt; font-weight: 700; }
QLabel#hint { color: $muted; }
QLabel#error { color: $error; }
QLabel#card { background: $card; border: 1px solid $line; border-radius: 12px; padding: 14px 16px; }
QLabel#step, QLabel#stepdone { color: $muted; font-size: 11pt; padding: 11px 16px; }
QLabel#stepnow { background: $accent; color: $on_button; border-radius: 12px;
  font-size: 11pt; font-weight: 600; padding: 11px 16px; }
QLineEdit, QComboBox, QListWidget, QTextBrowser {
  background: $card; border: 1px solid $line; border-radius: 10px; padding: 8px; }
QLineEdit:focus, QListWidget:focus, QTextBrowser:focus { border-color: $accent; }
QListWidget { outline: 0; }
QListWidget::item { padding: 8px; border-radius: 8px; }
QListWidget::item:hover { background: $page; }
QListWidget::item:selected { background: $chosen; color: $ink; }
QPushButton { background: $card; border: 1px solid $edge; border-radius: 10px; padding: 9px 16px; font-weight: 600; }
QPushButton:hover { border-color: $ink; }
QPushButton:pressed { background: $grid; }
QPushButton:focus { border-color: $accent; }
QPushButton:disabled { color: $off; border-color: $line; }

#side, #side #setup { background: $side; }
#side QLabel, #side QCheckBox, #side QGroupBox { color: $side_ink; }
#side QLabel#hint, #side QLabel#heading { color: $side_muted; }
#side QLabel#error { background: $card; color: $error; border-radius: 8px; padding: 4px 8px; }
#side QCheckBox:disabled, #side QLabel:disabled { color: $side_off; }
#side QLineEdit, #side QComboBox { border-color: $card; }
#side QLineEdit:disabled { background: $side_field_off; border-color: $side_field_off; }
#side QLineEdit:focus { border: 2px solid $button; padding: 7px; }
#side QPushButton { background: $side; color: $side_ink; border-color: $side_edge; }
#side QPushButton:hover { background: $side_hover; border-color: $side_ink; }
#side QPushButton:focus { border: 2px solid $side_ink; padding: 8px 15px; }
#side QPushButton:disabled { color: $side_off; border-color: $side_line; }
#side QPushButton#quiet { border-color: $side; color: $side_muted; padding: 5px 9px; font-weight: 400; }
#side QPushButton#quiet:hover { color: $side_ink; }
#side QPushButton#quiet:focus { border: 1px solid $side_ink; }
#side QPushButton#primary { background: $button; border-color: $button; color: $on_button; }
#side QPushButton#primary:hover { background: $button_hover; border-color: $button_hover; }
#side QPushButton#primary:focus { border-color: $side_ink; }
#side QPushButton#primary:disabled { background: $side; border-color: $side_line; color: $side_off; }
#side QGroupBox { border: 1px solid $side_line; border-radius: 10px; margin-top: 10px; padding: 22px 10px 8px 10px; }
#side ::indicator { width: 16px; height: 16px; border: 1px solid $side_muted; border-radius: 5px; }
#side ::indicator:hover { border-color: $side_ink; }
#side ::indicator:checked { background: $button; border-color: $button; image: url("$tick"); }
#side ::indicator:checked:disabled { background: $side_edge; border-color: $side_edge; }
#side QCheckBox { spacing: 9px; padding: 1px; border: 1px solid transparent; border-radius: 5px; }
#side QCheckBox:focus { border-color: $side_ink; }
#side QGroupBox::title { subcontrol-origin: margin; left: 10px; top: 2px; }

QSplitter::handle { background: transparent; }
QScrollBar { background: transparent; border: 0; }
QScrollBar:vertical { width: 10px; }
QScrollBar:horizontal { height: 10px; }
QScrollBar::handle { background: $bar; border-radius: 5px; min-height: 28px; min-width: 28px; }
QScrollBar::handle:hover { background: $bar_hover; }
#side QScrollBar::handle { background: $side_line; }
#side QScrollBar::handle:hover { background: $side_edge; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QProgressBar { background: $track; border: 0; border-radius: 3px; max-height: 6px; }
QProgressBar::chunk { background: $progress; border-radius: 3px; }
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
        painter.fillRect(self.rect(), QColor(_C["page"]))
        painter.setPen(QColor(_C["grid"]))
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
        for colour, top, bottom in ((_C["accent"], 0.0, line), (_C["ink"], line, h + 2)):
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
            painter.fillRect(QRectF(0, line - 1, w + 2, 2), QColor(_C["accent"]))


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
        for at, colour in ((middle - 0.3, _C["bone"]), (middle, _C["shine"]), (middle + 0.3, _C["bone"])):
            shade.setColorAt(min(max(at, 0.0), 1.0), QColor(colour))
        painter.setBrush(shade)
        for row in range(self.height() // 50):
            for top, height, share in ((4, 14, (0.62, 0.48, 0.55)[row % 3]), (26, 10, 0.24)):
                painter.drawRoundedRect(QRectF(0, row * 50 + top, self.width() * share, height), 5, 5)


class _Rows(QStyledItemDelegate):
    """Qt forgets the padding of a row when it wraps the text, and cuts off the last line."""

    def sizeHint(self, option, index) -> QSize:
        size = super().sizeHint(option, index)
        room = self.parent().viewport().width() - 16 - (34 if index.data(Qt.ItemDataRole.DecorationRole) else 6)
        text = option.fontMetrics.boundingRect(0, 0, room, 9999, int(Qt.TextFlag.TextWordWrap), index.data())
        return QSize(size.width(), max(size.height(), text.height() + 18))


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
        f'<p><span style="color:{_C.get(o.status, _C["muted"])}">{GLYPH[o.status]}</span>&nbsp; '
        f"{escape(o.title)}" + (f'<br><span style="color:{_C["muted"]}">{escape(o.result)}</span>' if o.result else "")
        + "</p>" for o in engagement.objectives)


def finding_html(engagement, assessment) -> str:
    """One finding for the details pane. Every part can quote the site, so all is escaped."""
    f = assessment.finding

    def block(text: str) -> str:
        return (f'<p style="font-family:Consolas; white-space:pre-wrap; background:{_C["grid"]}">'
                f"{escape(text)}</p>")

    out = [f'<p style="color:{_C.get(f.severity, _C["ink"])}"><b>{escape(f.severity.capitalize())}</b></p>'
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
        link = f'style="color:{_C["accent"]}; text-decoration:underline"'
        info = QLabel(  # fixed text of ours, so its links may work
            f'Paste a key from <a {link} href="https://platform.claude.com/settings/keys">Claude</a> or '
            f'<a {link} href="https://platform.openai.com/api-keys">OpenAI</a>. '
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
        self._steps = []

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
        self.note.ensurePolished()  # measure with the app's font, not the default one
        self.note.setMinimumHeight(2 * self.note.fontMetrics().lineSpacing() + 12)  # so a message moves nothing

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

        self.theme = QPushButton()
        self.theme.setObjectName("quiet")
        self.theme.clicked.connect(self._switch_theme)
        self._name_theme_button()
        head = QWidget()
        head_row = QHBoxLayout(head)
        head_row.setContentsMargins(0, 0, 0, 0)
        head_row.addWidget(_label("WebScout", "title"), 1)
        head_row.addWidget(self.theme)
        inside = _column(
            head,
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
            number.setProperty("severity", severity)  # the style colours it by this
            self.counts[severity] = (_column(number, _label(severity, "heading")), number)
            self.counts[severity][0].layout().setSpacing(0)
            tiles_row.addWidget(self.counts[severity][0])
        tiles_row.addStretch(1)
        self.warning = _label(name="error")
        self.findings = QListWidget(wordWrap=True)
        self.findings.setAccessibleName("Findings")
        self.findings.setIconSize(QSize(20, 20))
        for box in (self.plan, self.findings):
            box.setItemDelegate(_Rows(box))
            box.setResizeMode(QListWidget.ResizeMode.Adjust)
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
        self._steps = steps
        while self.plan.count() > len(steps):
            self.plan.takeItem(self.plan.count() - 1)
        for row, (status, title, result) in enumerate(steps):
            if row == self.plan.count():
                self.plan.addItem("")
            item = self.plan.item(row)  # changed in place, so the list does not flicker
            item.setText(f"{GLYPH[status]}  {title}" + (f"  ·  {result}" if result else ""))
            item.setForeground(QColor(_C.get(status, _C["muted"])))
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
            self.findings.addItem(f"{a.finding.title}\n{a.finding.severity.capitalize()}")
        for title in (CHECKLIST_TITLE, STEPS_TITLE):  # always after the findings
            self.findings.addItem(title)
        self._colour_results()
        self.findings.setCurrentRow(0)
        self._go(self.results)

    def _colour_results(self) -> None:
        """The parts of the results that carry their own colours, for the theme in use."""
        engagement, headline = self._engagement, self.verdict.text()
        fixes = [f'<tr><td style="color:{_C["accent"]}; padding:5px 14px 5px 0"><b>{n:02}</b></td>'
                 f'<td style="padding:5px 0"><b>{escape(harm, quote=False)}</b><br>{escape(todo, quote=False)} '
                 f'<span style="color:{_C["muted"]}">Send this to {escape(who, quote=False)}.</span></td></tr>'
                 for n, (harm, todo, who) in enumerate(top_fixes(engagement), 1)]
        self.verdict_note.setText(f"<b>{fixes_heading(headline)}</b><table>{''.join(fixes)}</table>")
        self.verdict_note.setVisible(bool(fixes))
        for row in range(self.findings.count()):
            found = engagement.assessments[row].finding.severity if row < len(engagement.assessments) else "edge"
            self.findings.item(row).setIcon(_dot(_C.get(found, _C["ink"])))
        self._show_finding(self.findings.currentRow())

    def _switch_theme(self) -> None:
        _fade_from(self)  # not the splitter: it would take the picture for a third pane
        name = "light" if _C["page"] == _THEMES["dark"]["page"] else "dark"
        _use_theme(name)
        QSettings(_SETTINGS, QSettings.Format.IniFormat).setValue("theme", name)
        self._name_theme_button()
        self._show_plan(self._steps)
        if self._engagement is not None:
            self._colour_results()

    def _name_theme_button(self) -> None:
        dark = _C["page"] == _THEMES["dark"]["page"]
        self.theme.setText("Light mode" if dark else "Dark mode")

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


def _use_theme(name: str) -> None:
    """Colour the whole app. What is drawn or written with a colour reads _C as it is made."""
    _C.update(_THEMES[name])
    app = QApplication.instance()
    app.styleHints().setColorScheme(Qt.ColorScheme.Dark if name == "dark" else Qt.ColorScheme.Light)
    counts = "".join(f'QLabel#count[severity="{s}"] {{ color: {_C[s]}; }}\n' for s in SEVERITIES)
    app.setStyleSheet(Template(_STYLE).substitute(_C, tick=_TICK) + counts)


def make_app() -> QApplication:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("WebScout")
    app.setStyle("Fusion")
    theme = QSettings(_SETTINGS, QSettings.Format.IniFormat).value("theme")
    if theme not in _THEMES:  # nothing chosen yet: do as Windows does
        theme = "dark" if app.styleHints().colorScheme() == Qt.ColorScheme.Dark else "light"
    _use_theme(theme)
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
