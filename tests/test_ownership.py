"""Ownership checks against a pretend site: what proves it, what must not, and what we say."""
import httpx
import pytest

from webscout.verify import (
    WELL_KNOWN_PATH,
    check_ownership,
    make_token,
    meta_tag,
    verify_via_tag,
)

TOKEN, OTHER = make_token(), make_token()
TAG = meta_tag(TOKEN)


def site(pages, seen=None):
    """`pages`: URL -> body, (status, body), or "-> URL" for a redirect."""
    def answer(request):
        if seen is not None:
            seen.append(str(request.url))
        page = pages.get(str(request.url), (404, "nope"))
        if isinstance(page, str) and page.startswith("-> "):
            return httpx.Response(301, headers={"location": page[3:]})
        status, body = page if isinstance(page, tuple) else (200, page)
        return httpx.Response(status, content=body.encode() if isinstance(body, str) else body)
    return httpx.MockTransport(answer)


def check(pages, target="https://a.com", seen=None):
    return check_ownership(target, TOKEN, transport=site(pages, seen))


@pytest.mark.parametrize("page", [
    f"<!doctype html><html><head><title>Hi</title>{TAG}</head><body>x</body></html>",
    f"<head><script>if (1 < 2) {{}}</script><noscript><img src=x></noscript>\n<link rel=icon>{TAG}",
    f"<META content='{TOKEN}' name='webscout-verify' />",
])
def test_a_tag_in_the_home_page_head_proves_it(page):
    assert check({"https://a.com/": page})
    assert check({"https://a.com/": page}, target="https://a.com/blog/")


@pytest.mark.parametrize("page", [
    f"<head></head><body>{TAG}</body>",          # a visitor's comment
    f"<head><title>x</title></head>{TAG}",
    f"<p>hello</p>{TAG}",                         # no head at all
    f"hello {TAG}",
    f"<head><title>{TAG}</title></head>",         # a page title that quotes a visitor
    f"<head><!-- {TAG} --></head>",
    f"<head><script>var s = '{TAG}'</script></head>",
    f"<head><noscript>{TAG}</noscript><template>{TAG}</template></head>",
    f"<head><meta name=description content='{TOKEN}'></head>",
    f"<head><meta name=webscout-verify content='x {TOKEN}'></head>",
    f"<head>{meta_tag(OTHER)}</head>",
    TOKEN,
])
def test_the_line_anywhere_else_proves_nothing(page):
    assert not check({"https://a.com/": page})


def test_a_page_below_the_root_proves_nothing():
    seen = []
    assert not check({"https://a.com/~bob/": f"<head>{TAG}</head>"}, "https://a.com/~bob/", seen)
    assert set(seen) == {"https://a.com" + WELL_KNOWN_PATH, "https://a.com/"}


def test_a_malformed_token_is_never_enough():
    page = {"https://a.com/": '<head><meta name="webscout-verify" content="x"></head>'}
    assert not verify_via_tag("https://a.com", "x", transport=site(page))


def test_an_address_without_https_follows_its_own_redirect():
    file = "https://a.com" + WELL_KNOWN_PATH
    assert check({"http://a.com" + WELL_KNOWN_PATH: f"-> {file}", file: TOKEN}, "a.com")


def test_another_host_never_proves_this_one():
    pages = {}
    for path, body in ((WELL_KNOWN_PATH, TOKEN), ("/", f"<head>{TAG}</head>")):
        pages["https://a.com" + path] = f"-> https://www.a.com{path}"
        pages["https://www.a.com" + path] = body
    seen = []
    result = check(pages, seen=seen)
    assert not result and "forwards to www.a.com" in result.problem
    assert all(url.startswith("https://a.com/") for url in seen)


def test_a_file_saved_by_notepad_counts():
    assert check({"https://a.com" + WELL_KNOWN_PATH: b"\xef\xbb\xbf" + TOKEN.encode() + b"\r\n"})


@pytest.mark.parametrize("pages, words", [
    ({}, "Nothing found yet"),
    ({"https://a.com" + WELL_KNOWN_PATH: OTHER}, "different line"),
    ({"https://a.com" + WELL_KNOWN_PATH: "<html>home</html>"}, "not the file"),
    ({"https://a.com" + WELL_KNOWN_PATH: (403, "")}, "blocked"),
    ({"https://a.com" + WELL_KNOWN_PATH: "-> " + WELL_KNOWN_PATH}, "keeps redirecting"),
    ({"https://a.com/": f"<head>{meta_tag(OTHER)}</head>"}, "different value"),
    ({"https://a.com/": f"<body>{TAG}</body>"}, "inside its <head>"),
    ({"https://a.com" + WELL_KNOWN_PATH: "-> http://[bad"}, "could not be reached"),
])
def test_a_failed_check_says_why(pages, words):
    result = check(pages)
    assert not result and words in result.problem


def test_a_site_that_is_down_says_so():
    def down(request):
        raise httpx.ConnectError("no")
    result = check_ownership("https://a.com", TOKEN, transport=httpx.MockTransport(down))
    assert not result and "could not be reached" in result.problem


def test_a_huge_page_is_not_read_to_the_end():
    assert not check({"https://a.com/": "<head>" + "<link>" * 200_000 + TAG})
