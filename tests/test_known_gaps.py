"""Holes WebScout used to miss: each has a weak page that must be found and a fixed one that must not."""
import html
import json
import random
import re
import secrets
import sqlite3
from urllib.parse import parse_qs

import httpx
import pytest

from webscout import SafeClient
from webscout.checks import proof_verdict
from webscout.idor import idor_check
from webscout.login import _Forms
from webscout.postforms import _placeholder, post_form_check
from webscout.sqli import sqli_check
from webscout.xss import _build, _js_state, path_parts, reflected_xss_check

URL = "http://127.0.0.1:3000/"


def client_for(handler):
    return SafeClient(URL, rate_per_second=1e6, transport=httpx.MockTransport(handler))


def page(address, body=""):
    return [(URL + address, httpx.Response(200, html=body))]


def product(value, weak):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE p (id INTEGER, name TEXT)")
    db.execute("INSERT INTO p VALUES (1, 'Harbour mug')")
    try:
        row = (db.execute(f"SELECT name FROM p WHERE id = {value}") if weak else
               db.execute("SELECT name FROM p WHERE id = ?", (value,))).fetchone()
    except sqlite3.Error:
        row = None  # no database error on the page
    finally:
        db.close()
    return row[0] if row else "Nothing here"


# --- SQL injection on a page that changes on every load

def changing(weak):
    """A token, a visit counter and rotating adverts, around one database lookup."""
    visits = iter(range(10_000))

    def handler(request):
        n = next(visits)
        ads = " ".join(random.sample(["apron", "spoon", "towel", "plate", "bowl", "jug"], 3))
        slogan = ("Fresh today", "Sale on")[n % 2]  # swaps on every load
        return httpx.Response(200, html=(
            f'<input name="token" value="{secrets.token_hex(8)}"><p>visit {n}</p><p>{ads}</p>'
            f"<b>{slogan}</b><h1>{product(request.url.params.get('id', ''), weak)}</h1>"))
    return handler


def test_blind_sql_injection_is_found_and_confirmed_on_a_changing_page():
    client = client_for(changing(weak=True))
    [finding] = sqli_check(client, page("p?id=1"))
    assert "boolean-based" in finding.title and client.untested == 0
    assert proof_verdict(client, finding).startswith("CONFIRMED")


def test_a_safe_changing_page_is_never_reported():
    for _ in range(300):
        assert sqli_check(client_for(changing(weak=False)), page("p?id=1")) == []


def test_a_page_with_nothing_steady_is_counted_as_not_tested():
    client = client_for(lambda r: httpx.Response(200, text=secrets.token_hex(8)))
    assert sqli_check(client, page("p?id=1")) == [] and client.untested == 1


# --- XSS inside JavaScript

def js_page(template, clean):
    def handler(request):
        return httpx.Response(200, html=template.replace("VALUE", clean(request.url.params["q"])))
    return handler


def no_tags(v):  # every case here escapes < and >, or the plain check would find it
    return v.replace("<", "").replace(">", "")


def slashed(v):
    return no_tags(v).replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("`", "\\`")


def quotes_only(v):  # forgets the backslash, so \' becomes \\'
    return no_tags(v).replace("'", "\\'").replace('"', '\\"')


def in_json(v):
    return json.dumps(v)[1:-1].replace("<", "\\u003c")


@pytest.mark.parametrize("template, clean", [
    ("<script>var q = 'VALUE';</script>", no_tags),
    ('<script>var q = "VALUE";</script>', no_tags),
    ("<script>var q = `VALUE`;</script>", no_tags),
    ("<script>var q = 'VALUE';</script>", in_json),  # JSON does not escape a single quote
    ("<script>var q = 'VALUE';</script>", quotes_only),
    ("<script>track(VALUE);</script>", html.escape),  # no quotes to break out of
    ("<script>// it's fine\nvar r = /['\"]/g, q = \"VALUE\";</script>", no_tags),
    ("<script>var a = 'VALUE', b = \"VALUE\";</script>",
     lambda v: no_tags(v).replace("\\", "\\\\").replace("'", "\\'")),  # only the second is open
    # a browser decodes a handler before running it, so HTML escaping does not help there
    ('<a href="#" onclick="show(\'VALUE\')">x</a>', html.escape),
    ('<a href="javascript:show(\'VALUE\')">x</a>', html.escape),
])
def test_input_that_breaks_out_of_javascript_is_found(template, clean):
    client = client_for(js_page(template, clean))
    [finding] = reflected_xss_check(client, page("s?q=x"))
    assert finding.title == "Reflected XSS (inside JavaScript)"


@pytest.mark.parametrize("template, clean", [
    ("<script>var q = 'VALUE';</script>", slashed),
    ('<script>var q = "VALUE";</script>', slashed),
    ("<script>var q = `VALUE`;</script>", slashed),
    ('<script>var q = "VALUE";</script>', in_json),
    ("<script>var q = 'VALUE';</script>", html.escape),  # not decoded inside a script tag
    ('<script>var q = "it\'s VALUE";</script>', in_json),
    ("<script>var r = /[\"]/g, q = \"VALUE\";</script>", in_json),
    ("<script>/* VALUE */</script>", slashed),
    ('<script type="application/json">{"q": VALUE}</script>', html.escape),
    ('<a href="#" onclick="show(\'VALUE\')">x</a>', lambda v: html.escape(slashed(v))),
    ("<p>VALUE</p><script>var q = 'none';</script>", html.escape),
])
def test_input_escaped_for_javascript_is_not_reported(template, clean):
    client = client_for(js_page(template, clean))
    assert reflected_xss_check(client, page("s?q=x")) == [] and client.untested == 0


def test_a_javascript_finding_is_confirmed_by_repeating_it():
    client = client_for(js_page("<script>var q = 'VALUE';</script>", no_tags))
    [finding] = reflected_xss_check(client, page("s?q=x"))
    assert proof_verdict(client, finding).startswith("CONFIRMED")


@pytest.mark.parametrize("code, state", [
    ("var a = 1;", "code"), ("a = 'x\\'y", "'"), ("a = 'x'; b = \"", '"'), ("// don't", "comment"),
    ("// don't\nb", "code"), ("/* it's", "comment"), ("a = b / c; d = 'x", "'"), ("x = /'/; y", "code"),
    ("return /[/']/; z", "code"), ("a = 'x\\", "'"), ("a = `it's", "`"),
])
def test_where_javascript_stands(code, state):
    assert _js_state(code) == state


# --- ids in the path

def by_path(weak):
    def handler(request):
        return httpx.Response(200, html=f"<h1>{product(request.url.path.split('/')[2], weak)}</h1>")
    return handler


def test_sql_injection_through_an_id_in_the_path():
    client = client_for(by_path(weak=True))
    [finding] = sqli_check(client, page("product/1/reviews"))
    assert "id 1 in the address" in finding.detail
    assert proof_verdict(client, finding).startswith("CONFIRMED")
    assert sqli_check(client_for(by_path(weak=False)), page("product/1/reviews")) == []


def test_only_ids_in_the_path_are_inputs_and_similar_pages_count_once():
    sent = set()

    def handler(request):
        sent.add(request.url.raw_path.decode())
        return httpx.Response(200, html="x")
    reflected_xss_check(client_for(handler), page("about/team") + page("item/1") + page("item/2"))
    assert sent and all(re.match(r"/item/ws", p) for p in sent) and len(sent) == 2


def test_a_probe_in_the_path_stays_in_its_place():
    part = next(p for p, v in path_parts(URL + "a/5/b").items() if v == "5")
    assert _build(URL + "a/5/b?x=1", {part: "../?#//evil"}) == URL + "a/..%2F%3F%23%2F%2Fevil/b?x=1"


def orders(account, *, checked, public=False):
    def handler(request):
        number = request.url.path.rsplit("/", 1)[1]
        user = account if "session" in request.headers.get("cookie", "") else None
        if not public and (user is None or (checked and user != {"1": "a"}.get(number, "b"))):
            return httpx.Response(403, html="no")
        return httpx.Response(200, html=f"<p>Order number {number} for customer {number * 9}</p>")
    client = client_for(handler)
    client._client.cookies.set("session", account)
    return client


def test_idor_through_an_id_in_the_path():
    def found(**kwargs):
        a, b = orders("a", **kwargs), orders("b", **kwargs)
        return idor_check(a, b, [(URL + "orders/1", a.get(URL + "orders/1"))])
    [finding] = found(checked=False)
    assert "id in the address" in finding.detail
    assert found(checked=True) == []
    assert found(checked=False, public=True) == []  # /product/1 is meant for everyone


# --- forms with dropdowns and strict formats

def inputs(markup):
    forms = _Forms()
    forms.feed(f"<form>{markup}</form>")
    return forms.forms[0][1]


@pytest.mark.parametrize("options, value", [
    ('<option value="">Choose</option><option value="2">B</option><option value="3">C</option>', "2"),
    ('<option value="1">A</option><option value="2" selected>B</option>', "2"),
    ("<option>Small  size<option>Large", "Small size"),  # no value, and no closing tags
    ('<option value="1" disabled>A</option><option value="2">B</option>', "2"),
    ("", ""),
])
def test_a_dropdown_gets_one_of_its_own_choices(options, value):
    [select] = inputs(f'<select name="s">{options}</select>')
    assert (select["type"], select["value"]) == ("select", value)


@pytest.mark.parametrize("field, rule", [
    ('type="date"', r"\d{4}-\d\d-\d\d"), ('type="date" min="2027-01-01"', "2027-01-01"),
    ('type="time"', r"\d\d:\d\d"), ('type="number" min="5"', "5"), ('type="number" max="0"', "0"),
    ('type="color"', "#[0-9a-f]{6}"), ('type="email"', r"\w+@ws\.test"),
    ('type="tel" pattern="[0-9]{10}"', r"\d{10}"), ('pattern="[A-Z]{3}"', "[A-Z]{3}"),
    ('pattern="[A-Z]{2}-[0-9]{4}"', r"[A-Z]{2}-\d{4}"), ('pattern="INV/[0-9]+" placeholder="INV/77"', "INV/77"),
    ('minlength="12"', ".{12,}"), ('maxlength="3"', ".{1,3}"), ('pattern="(?<bad"', "ws.+"),
    ('name="phoneNumber"', r"\d+"), ('name="birth_date"', r"\d{4}-\d\d-\d\d"), ('name="update"', "ws.+"),
    ('name="contact_email"', r"\w+@ws\.test"), ('minlength="-1" maxlength="x"', "ws.+"),
])
def test_a_field_gets_a_value_in_the_format_it_asks_for(field, rule):
    assert re.fullmatch(rule, _placeholder(inputs(f"<input {field}>")[0]))


def test_stored_xss_is_found_behind_a_dropdown_and_strict_formats():
    form = ('<form method="post" action="/book"><select name="room"><option value="">Pick</option>'
            '<option value="blue">Blue</option></select><input type="date" name="day">'
            '<input name="code" pattern="[A-Z]{3}[0-9]{3}"><input name="phone">'
            '<textarea name="note"></textarea></form>')

    def site(weak):
        saved = []

        def handler(request):
            if request.method == "POST":
                sent = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
                if (sent.get("room") != "blue" or not re.fullmatch(r"\d{4}-\d\d-\d\d", sent.get("day", ""))
                        or not re.fullmatch("[A-Z]{3}[0-9]{3}", sent.get("code", ""))
                        or not re.fullmatch(r"\d{7,}", sent.get("phone", ""))):
                    return httpx.Response(422, html="check the form")
                saved.append(sent.get("note", ""))
            notes = "".join(saved if weak else map(html.escape, saved))
            return httpx.Response(200, html=form + ("" if request.method == "POST" else notes))
        return handler

    assert [f.title for f in post_form_check(client_for(site(True)), page("book", form))] == [
        "Stored cross-site scripting (XSS)"]
    assert post_form_check(client_for(site(False)), page("book", form)) == []


def test_a_dropdown_itself_is_tested():
    form = '<form action="/list"><select name="sort"><option>price</option></select></form>'

    def handler(request):
        return httpx.Response(200, html=f"<p>by {request.url.params.get('sort')}</p>")
    [finding] = reflected_xss_check(client_for(handler), page("list", form))
    assert "form field sort" in finding.detail
