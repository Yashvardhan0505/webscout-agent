import pytest

from webscout.errors import ScopeError
from webscout.scope import ScopeGuard, is_local_target


def test_same_host_in_scope():
    g = ScopeGuard("http://example.com")
    assert g.in_scope("http://example.com/path")
    assert g.in_scope("https://example.com/other?x=1")


def test_other_host_blocked():
    g = ScopeGuard("http://example.com")
    assert not g.in_scope("http://evil.com/")
    assert not g.in_scope("http://sub.example.com/")  # subdomains are a different host
    with pytest.raises(ScopeError):
        g.check("http://evil.com/")


def test_userinfo_host_confusion_blocked():
    # http://example.com@evil.com/ really goes to evil.com
    g = ScopeGuard("http://example.com")
    assert not g.in_scope("http://example.com@evil.com/")


def test_non_http_schemes_blocked():
    g = ScopeGuard("http://example.com")
    assert not g.in_scope("file:///etc/passwd")
    assert not g.in_scope("ftp://example.com/")


def test_trailing_dot_and_case_normalized():
    g = ScopeGuard("http://Example.com")
    assert g.in_scope("http://example.com./path")


def test_local_target_detection():
    for host in ["localhost", "127.0.0.1", "app.localhost", "foo.test", "::1"]:
        assert is_local_target(host), host
    for host in ["example.com", "10.0.0.5", "evil.test.evil.com"]:
        assert not is_local_target(host), host
    assert ScopeGuard("http://127.0.0.1:3000").is_local
    assert not ScopeGuard("http://example.com").is_local
