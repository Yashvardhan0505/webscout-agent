import tomllib
from pathlib import Path

import webscout


def test_version_matches_the_package():
    pyproject = Path(__file__).parent.parent / "pyproject.toml"
    assert webscout.__version__ == tomllib.loads(pyproject.read_text("utf-8"))["project"]["version"]
