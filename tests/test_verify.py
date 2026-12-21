from webscout.verify import (
    dns_contains_token,
    make_token,
    text_contains_token,
    verify_via_dns,
)


def test_token_is_unique_and_prefixed():
    a, b = make_token(), make_token()
    assert a != b
    assert a.startswith("webscout-verify=")


def test_text_and_dns_contains():
    token = make_token()
    assert text_contains_token(f"line one\n{token}\nline three", token)
    assert not text_contains_token("nothing here", token)
    assert dns_contains_token(["unrelated", token], token)
    assert not dns_contains_token(["unrelated"], token)


class _FakeResolver:
    def __init__(self, records):
        self._records = records

    def resolve(self, host, rtype):
        assert rtype == "TXT"
        return self._records


class _BoomResolver:
    def resolve(self, host, rtype):
        raise RuntimeError("NXDOMAIN")


def test_verify_via_dns_matches_quoted_record():
    token = make_token()
    assert verify_via_dns("example.com", token, _FakeResolver([f'"{token}"']))
    assert not verify_via_dns("example.com", token, _FakeResolver(['"other"']))


def test_verify_via_dns_handles_lookup_failure():
    assert not verify_via_dns("example.com", "any", _BoomResolver())


def test_only_well_formed_tokens_are_valid():
    from webscout.verify import is_valid_token

    assert is_valid_token(make_token())
    for bad in ("", "html", "webscout-verify=", "webscout-verify=short", make_token() + "x"):
        assert not is_valid_token(bad)


def test_dns_requires_exact_record():
    token = make_token()
    assert not dns_contains_token([f"prefix {token}"], token)
    assert not dns_contains_token(["v=spf1 include:x"], "v=spf1")
