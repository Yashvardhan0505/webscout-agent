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


def test_a_request_marks_the_window_connected():
    # the launcher re-opens the window when this never fires (first-run Edge drops the port)
    import threading
    import urllib.request
    desktop._Loading.connected.clear()
    server = desktop.ThreadingHTTPServer(("127.0.0.1", 0), desktop._Loading)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert not desktop._Loading.connected.is_set()
        urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/").read()
        assert desktop._Loading.connected.wait(1), "a GET must mark the window connected"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mutex")
def test_only_one_copy_claims_the_app():
    import ctypes
    import os
    name = f"WebScoutTest{os.getpid()}"  # test runs may overlap
    first = desktop._claim(name)
    assert first and desktop._claim(name) is None
    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(first))
    assert desktop._claim(name)
