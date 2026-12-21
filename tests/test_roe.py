import pytest

from webscout.roe import RoE, load_roe


def _write(tmp_path, text):
    p = tmp_path / "roe.yaml"
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_load_full_roe(tmp_path):
    path = _write(
        tmp_path,
        "target: https://example.com\n"
        "allowed_ports: [443, 8443]\n"
        "rate_per_second: 2\n"
        "max_cost_usd: 1.0\n"
        "checks: [security-headers, nuclei]\n",
    )
    roe = load_roe(path)
    assert roe == RoE(
        target="https://example.com",
        allowed_ports=(443, 8443),
        rate_per_second=2.0,
        max_cost_usd=1.0,
        checks=("security-headers", "nuclei"),
    )


def test_defaults_when_only_target(tmp_path):
    roe = load_roe(_write(tmp_path, "target: http://127.0.0.1:3000\n"))
    assert roe.allowed_ports == ()
    assert roe.rate_per_second == 5.0
    assert roe.max_cost_usd == 0.50
    assert "nuclei" in roe.checks


def test_target_is_required(tmp_path):
    with pytest.raises(ValueError):
        load_roe(_write(tmp_path, "rate_per_second: 3\n"))


def test_example_file_is_valid():
    # the shipped example must always load
    roe = load_roe("roe.example.yaml")
    assert roe.target and roe.allowed_ports == (3000,)
