from webscout.cli import main


def test_cli_refuses_remote_target_without_token(capsys):
    # no network should happen: the guard returns before any scan
    rc = main(["scan", "http://example.com"])
    assert rc == 2
    assert "prove ownership" in capsys.readouterr().err
