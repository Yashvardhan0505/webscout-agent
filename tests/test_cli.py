from webscout.cli import main


def test_cli_refuses_remote_target_without_token(capsys):
    # no network should happen: the guard returns before any scan
    rc = main(["scan", "http://example.com"])
    assert rc == 2
    assert "prove ownership" in capsys.readouterr().err


def test_severity_order_covers_every_severity():
    # guards the bug where a new severity (e.g. "critical") sorts to the bottom
    from webscout.cli import _ORDER
    from webscout.findings import SEVERITIES

    assert set(_ORDER) == set(SEVERITIES)
    assert _ORDER["critical"] < _ORDER["high"] < _ORDER["info"]


def test_cli_rejects_malformed_target(capsys):
    assert main(["scan", "http://"]) == 2
    assert "invalid target" in capsys.readouterr().err
