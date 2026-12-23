import sys

import pytest

from webscout import desktop


def test_find_browser_prefers_edge_and_accepts_chrome(tmp_path, monkeypatch):
    for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(var, str(tmp_path / "none"))
    assert desktop._find_browser() is None
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    for name in ("chrome", "edge"):
        exe = tmp_path / next(b for b in desktop._BROWSERS if name in b.lower())
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.touch()
        assert desktop._find_browser() == str(exe)


def test_the_loading_page_does_not_count_as_ready():
    import threading
    import urllib.request
    server = desktop.ThreadingHTTPServer(("127.0.0.1", 0), desktop._Loading)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/").read()
        assert b"Starting" in page
        assert not desktop._wait_until_ready(server.server_port, seconds=0.3)
    finally:
        server.shutdown()
        server.server_close()


def test_the_app_outlives_a_browser_that_restarts_itself(tmp_path):
    import subprocess
    import threading
    lock = tmp_path / "window" / "lockfile"
    lock.parent.mkdir()
    lock.touch()
    window = subprocess.Popen([sys.executable, "-c", ""])  # ends at once, as Edge's first process does
    waiting = threading.Thread(target=desktop._wait_until_closed, args=(window, tmp_path, 0.5), daemon=True)
    waiting.start()
    window.wait()
    waiting.join(1.5)
    assert waiting.is_alive()  # the window is still open
    lock.unlink()
    waiting.join(5)
    assert not waiting.is_alive()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mutex")
def test_only_one_copy_claims_the_app():
    import ctypes
    import os
    name = f"WebScoutTest{os.getpid()}"  # test runs may overlap
    first = desktop._claim(name)
    assert first and desktop._claim(name) is None
    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(first))
    assert desktop._claim(name)
