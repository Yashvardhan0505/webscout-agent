"""The Windows app: the web app in its own window. The installer's shortcut runs
`pythonw -m webscout.desktop`.

The server runs in this process and the window is Edge (or Chrome) in app mode,
so closing the window ends everything and leaves nothing running.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_BROWSERS = (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe")


def _find_browser() -> str | None:
    roots = [os.environ.get(v) for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    paths = (Path(root, name) for name in _BROWSERS for root in roots if root)
    return next((str(p) for p in paths if p.is_file()), None)


_LOADING = b"""<!doctype html><html lang="en"><meta charset="utf-8"><title>WebScout</title>
<link rel="icon" href="/icon.png">
<body style="margin:0;height:100vh;display:grid;place-content:center;text-align:center;
background:linear-gradient(#070d10,#15444b 60%,#0a1214);color:#f0f5f4;font:16px system-ui">
<h1>WebScout</h1><p role="status">Starting. The first time can take up to a minute.</p>
<script>setInterval(() => fetch("/_stcore/health").then(r => r.ok && location.reload(),
() => {}), 400)</script></body></html>"""


class _Loading(BaseHTTPRequestHandler):
    """Fills the window while the web app loads, then hands over its port."""

    def do_GET(self) -> None:
        icon = Path(__file__).with_name("icon.png")
        kind, body = {"/": ("text/html", _LOADING),
                      "/icon.png": ("image/png", icon.read_bytes())}.get(self.path, ("text/plain", b""))
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


def _wait_until_ready(port: int, seconds: float = 90) -> bool:
    # no proxy: a system proxy must not see, or break, a request to this PC
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with opener.open(f"http://127.0.0.1:{port}/_stcore/health", timeout=2):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _open_window(browser: str, port: int, data: Path) -> subprocess.Popen:
    # its own profile makes the browser a separate process that ends with the window
    return subprocess.Popen([
        browser, f"--app=http://127.0.0.1:{port}", f"--user-data-dir={data / 'window'}",
        "--window-size=1280,860", "--no-first-run", "--no-default-browser-check",
        "--disable-background-mode", "--disable-sync"])


def _fail(message: str, window: subprocess.Popen | None = None) -> None:
    import ctypes
    if window:
        window.terminate()  # or it would say "Starting" forever
    ctypes.windll.user32.MessageBoxW(None, message, "WebScout", 0x10)
    os._exit(1)


def _wait_until_closed(window: subprocess.Popen, data: Path, grace: float = 5) -> None:
    """Wait for the window to close, which is not the same as our process ending.

    Opened by the installer, Edge restarts itself: the process we started ends while
    its window stays. The browser keeps `lockfile` in its profile while it runs.
    """
    window.wait()
    lock = data / "window" / "lockfile"
    last_seen = time.monotonic()
    while time.monotonic() - last_seen < grace:  # the restart leaves a short gap
        if lock.exists():
            last_seen = time.monotonic()
        time.sleep(0.2)


def _end_with(window: subprocess.Popen, port: int, data: Path) -> None:
    """Wait for the window to close, then end the whole app."""
    if not _wait_until_ready(port):
        _fail(f"WebScout could not start. Details are in {data / 'webscout.log'}", window)
    _wait_until_closed(window, data)
    os._exit(0)  # the server has no clean way to stop from another thread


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


def main() -> None:
    data = Path(os.environ["LOCALAPPDATA"], "WebScout")
    data.mkdir(parents=True, exist_ok=True)
    os.chdir(data)  # the scan log goes to ./scans, and the install folder may be read-only
    browser = _find_browser()
    if browser is None:
        _fail("WebScout needs Microsoft Edge or Google Chrome to show its window.")

    port_file = data / "port"
    if _claim() is None:  # already open: add a window to the running app
        port = int(port_file.read_text())
        _end_with(_open_window(browser, port, data), port, data)
    loading = ThreadingHTTPServer(("127.0.0.1", 0), _Loading)  # port 0: any free one
    port = loading.server_port
    threading.Thread(target=loading.serve_forever, daemon=True).start()
    port_file.write_text(str(port))

    # pythonw has no console, so without this the first print would crash
    sys.stdout = sys.stderr = open(data / "webscout.log", "w", encoding="utf-8", buffering=1)
    window = _open_window(browser, port, data)
    threading.Thread(target=_end_with, args=(window, port, data), daemon=True).start()
    try:
        from streamlit.web.cli import main as streamlit

        from .cli import _serve_options
        app = str(Path(__file__).with_name("webapp.py"))
        loading.shutdown()
        loading.server_close()
        streamlit(["run", app, *_serve_options(port), "--server.headless=true"])
    except BaseException:  # whatever ended it, SystemExit included, goes in the log
        traceback.print_exc()
    _fail(f"WebScout stopped unexpectedly. Details are in {data / 'webscout.log'}", window)


if __name__ == "__main__":
    main()
