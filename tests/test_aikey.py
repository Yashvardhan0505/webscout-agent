import os

import pytest

from webscout import aikey

KEY = "sk-ant-test-0123456789"


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(tmp_path))
    for name in aikey._NAMES:
        monkeypatch.setenv(name, "")  # recorded, so a key set by the code is undone too
    monkeypatch.chdir(tmp_path)  # no .env from the repo
    return tmp_path


def test_a_key_goes_to_the_right_provider():
    assert aikey.env_name(KEY) == "ANTHROPIC_API_KEY"
    assert aikey.env_name("sk-proj-abc") == "OPENAI_API_KEY"
    for bad in ("", "hello", "sk-ant-a b", "ANTHROPIC_API_KEY=sk-ant-a"):
        assert aikey.env_name(bad) is None


@pytest.mark.skipif(not aikey.CAN_SAVE, reason="Windows encryption")
def test_a_saved_key_is_encrypted_comes_back_and_can_be_removed(clean):
    aikey.remember("ANTHROPIC_API_KEY", KEY)
    files = [p for p in clean.rglob("*") if p.is_file()]
    assert files and all(KEY.encode() not in p.read_bytes() for p in files)
    os.environ["ANTHROPIC_API_KEY"] = ""
    aikey.load_saved()
    assert os.environ["ANTHROPIC_API_KEY"] == KEY
    os.environ["ANTHROPIC_API_KEY"] = "from the shell"
    aikey.load_saved()
    assert os.environ["ANTHROPIC_API_KEY"] == "from the shell"
    aikey.forget()
    assert not aikey.has_saved() and not os.environ.get("ANTHROPIC_API_KEY")


@pytest.mark.skipif(not aikey.CAN_SAVE, reason="Windows encryption")
def test_a_damaged_file_is_ignored():
    aikey.remember("ANTHROPIC_API_KEY", KEY)
    aikey._path("ANTHROPIC_API_KEY").write_bytes(b"junk")
    os.environ["ANTHROPIC_API_KEY"] = ""
    aikey.load_saved()
    assert not os.environ.get("ANTHROPIC_API_KEY")


def test_without_windows_encryption_nothing_is_written(clean, monkeypatch):
    monkeypatch.setattr(aikey, "CAN_SAVE", False)
    aikey.remember("ANTHROPIC_API_KEY", KEY)
    assert os.environ["ANTHROPIC_API_KEY"] == KEY and not list(clean.rglob("*.dpapi"))


def test_the_app_takes_a_key_and_then_offers_ai(monkeypatch):
    pytest.importorskip("streamlit")
    from pathlib import Path

    from streamlit.testing.v1 import AppTest
    answers = ["That key was not accepted.", None]
    monkeypatch.setattr(aikey, "problem_with", lambda name, key: answers.pop(0))
    at = AppTest.from_file(str(Path(aikey.__file__).with_name("webapp.py"))).run(timeout=30)
    at.text_input[0].set_value("http://127.0.0.1:3000").run(timeout=30)

    def paste():
        next(t for t in at.text_input if t.label == "AI key").set_value(KEY)
        next(b for b in at.button if b.label == "Save key").click().run(timeout=30)
        assert not at.exception

    paste()
    assert at.error and not at.checkbox and not aikey.has_saved()
    paste()
    assert at.checkbox and "AI key" not in [t.label for t in at.text_input]
    if aikey.CAN_SAVE:
        next(b for b in at.button if b.label == "Remove saved AI key").click().run(timeout=30)
        assert not at.checkbox and "AI key" in [t.label for t in at.text_input]
