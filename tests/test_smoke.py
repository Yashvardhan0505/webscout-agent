"""Smoke test: the package imports and exposes a version.

Keeps CI green from the first commit; real tests arrive with the safety core.
"""
import webscout


def test_has_version():
    assert webscout.__version__
