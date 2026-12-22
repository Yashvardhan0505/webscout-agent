"""UI smoke tests for the Streamlit app, via Streamlit's own AppTest. Skipped
where the `app` extra is not installed (e.g. CI, which installs only `dev`)."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")  # needs the `app` extra


def _app():
    from streamlit.testing.v1 import AppTest

    import webscout
    return AppTest.from_file(str(Path(webscout.__file__).with_name("webapp.py")))


def test_app_loads_without_error():
    at = _app().run(timeout=30)
    assert at.title and not at.exception


def test_remote_target_is_gated_until_verified():
    at = _app().run(timeout=30)
    at.text_input[0].set_value("https://example.com").run(timeout=30)
    labels = [b.label for b in at.button]
    assert "Verify ownership" in labels and "Scan" not in labels  # locked
    assert not at.exception


def test_local_target_unlocks_the_scan():
    at = _app().run(timeout=30)
    at.text_input[0].set_value("http://127.0.0.1:3000").run(timeout=30)
    assert "Scan" in [b.label for b in at.button] and len(at.checkbox) == 5
    assert not at.exception
