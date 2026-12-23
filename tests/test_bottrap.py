import json
import sqlite3
from html import escape

import httpx
import pytest

from webscout import SafeClient, cli
from webscout.bottrap import (
    CONFIRMED,
    MAX_PLACES,
    NONE_FOUND,
    NOT_TESTED,
    check_caught,
    describe,
    load_caught,
)
from webscout.roe import RoE

SITE = "http://127.0.0.1:8200"
DB, CODE = "Tried to reach the database", "Tried to plant code in a page"
FILES, ROBOTS = "Looked for secret files", "Read robots.txt for private addresses"
GUESS = "Guessed at addresses"


def tried(what=DB, path="/product", params=("id",), method="GET", example="REPLAYED"):
    return {"what": what, "method": method, "path": path, "params": list(params), "example": example}


def export(*items, level="caught", **top):
    return {"format": 1, "source": "ai-bot-trap",
            "visitors": [{"visitor": "bot", "level": level, "tried": list(items)}], **top}


def write(tmp_path, data):
    file = tmp_path / "caught.json"
    file.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(file)


def shop(weak=False, sent=None):
    def handler(request):
        if sent is not None:
            sent.append(request)
        path, params = request.url.path, request.url.params
        if path == "/product":
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE p (id TEXT, name TEXT)")
            db.execute("INSERT INTO p VALUES ('1', 'Mug')")
            value = params.get("id", "")
            try:
                row = (db.execute(f"SELECT name FROM p WHERE id = '{value}'") if weak else
                       db.execute("SELECT name FROM p WHERE id = ?", (value,))).fetchone()
            except sqlite3.Error as exc:
                return httpx.Response(500, html=f"sqlite3.{type(exc).__name__}: {exc}")
            finally:
                db.close()
            return httpx.Response(200 if row else 404, html=str(row))
        if path == "/search":
            q = params.get("q", "")
            return httpx.Response(200, html=f"<p>results for {q if weak else escape(q)}</p>")
        if path == "/.env" and weak:
            return httpx.Response(200, text="SECRET_KEY=made-up")
        if path == "/":
            return httpx.Response(200, html="home")
        return httpx.Response(404, html="no such page")
    return handler


def run(tmp_path, data, handler, checks=RoE.checks, **kwargs):
    with SafeClient(SITE, rate_per_second=100_000, transport=httpx.MockTransport(handler),
                    **kwargs) as client:
        return list(check_caught(client, SITE, load_caught(write(tmp_path, data)), checks))


def test_the_attacked_places_are_confirmed_when_weak_and_not_when_fixed(tmp_path):
    data = export(tried(), tried(CODE, "/search", ["q"]), tried(FILES, "/.env", []),
                  tried(GUESS, "/staff", []))
    weak = run(tmp_path, data, shop(weak=True))
    assert [outcome for _, outcome, _ in weak] == [CONFIRMED] * 3  # the guess needs no check
    assert "SQL injection" in weak[0][2]
    assert [outcome for _, outcome, _ in run(tmp_path, data, shop())] == [NONE_FOUND] * 3


def test_visitors_are_counted_per_place_and_never_called_definite(tmp_path):
    data = export(tried(), tried(example="another try"))
    data["visitors"].append({"visitor": "b2", "level": "attacker", "tried": [tried()]})
    [place] = load_caught(write(tmp_path, data))
    text = describe(place, NONE_FOUND, "")
    assert "1 likely an AI bot, 1 likely attack bot" in text


@pytest.mark.parametrize("item, handler", [
    (tried(CODE, "/contact", ["message"], method="POST"), shop()),
    (tried(path="/gone"), shop()),  # no such page: nothing was learned
    (tried(params=[]), shop()),
    (tried(FILES, "/backup.sql", []), shop()),  # no check covers this file
    (tried(), lambda r: httpx.Response(403 if "'" in r.url.params.get('id', '') else 200, html="x")),
    (tried(path="/delete-account"), shop()),
])
def test_what_could_not_be_tested_says_so(tmp_path, item, handler):
    [(_, outcome, _)] = run(tmp_path, export(item), handler)
    assert outcome == NOT_TESTED


def test_a_page_with_nothing_steady_to_compare_is_not_called_clean(tmp_path):
    count = iter(range(1000))
    [(_, outcome, _)] = run(tmp_path, export(tried()),
                            lambda r: httpx.Response(200, html=f"{next(count)}x"))
    assert outcome == NOT_TESTED


def test_an_outage_mid_check_is_not_called_clean(tmp_path):
    def handler(request):
        if request.url.path != "/":
            raise httpx.ConnectError("down")
        return httpx.Response(200, html="home")

    results = run(tmp_path, export(tried(), tried(FILES, "/.env", []), tried(ROBOTS, "/robots.txt", [])),
                  handler)
    assert {outcome for _, outcome, _ in results} == {NOT_TESTED}


def test_a_robots_folder_listing_is_found(tmp_path):
    def handler(request):
        page = {"/robots.txt": "User-agent: *\nDisallow: /private/",
                "/private/": "<title>Index of /private</title>"}.get(request.url.path)
        return httpx.Response(200 if page else 404, html=page or "")

    [(_, outcome, why)] = run(tmp_path, export(tried(ROBOTS, "/robots.txt", [])), handler)
    assert outcome == CONFIRMED and "/private/" in why


def test_the_rules_of_engagement_still_apply(tmp_path):
    sent = []
    data = export(tried(), tried(FILES, "/.env", []))
    avoided = run(tmp_path, data, shop(True, sent), avoid=("/product", "/.env"))
    left_out = run(tmp_path, data, shop(True, sent), checks=("xss",))
    assert {outcome for _, outcome, _ in avoided + left_out} == {NOT_TESTED}
    assert {r.url.path for r in sent} == {"/"}


HOSTILE_PATHS = ["http://evil.example/product", "//evil.example/product", "/%2Fevil.example/product",
                 "/\\evil.example/product", "@evil.example/", "", "product", "/../product",
                 "/a/%2e%2e/product", "/product?id=1' OR 1=1", "/product%27%20OR%201=1", "/x#y",
                 "/<script>alert(1)</script>", "/\x1b[2J", "/a\r\nHost: evil.example"]


def test_a_hostile_file_cannot_leave_the_target_or_get_replayed(tmp_path):
    sent = []
    data = export(*[tried(path=p) for p in HOSTILE_PATHS],
                  tried(params=["id", "<img src=x onerror=alert(1)>"]), tried(params=["\x1b[2J"]))
    data |= {"target": "http://evil.example", "host": "evil.example"}
    results = run(tmp_path, data, shop(True, sent))
    assert len(results) == len(HOSTILE_PATHS) + 2
    assert {outcome for _, outcome, _ in results} == {NOT_TESTED}
    assert {str(r.url) for r in sent} == {SITE + "/"}  # only the first look at the target
    printed = "".join(describe(*r) for r in results)
    assert printed.isascii() and "\x1b" not in printed and "\r" not in printed


def test_only_our_own_probes_are_sent_to_an_accepted_place(tmp_path):
    sent = []
    run(tmp_path, export(tried(), tried(CODE, "/search", ["q"], example="/search?q=REPLAYED")),
        shop(True, sent))
    assert {(r.method, r.url.host, r.url.port) for r in sent} == {("GET", "127.0.0.1", 8200)}
    assert not any("REPLAYED" in str(r.url) for r in sent)


def test_a_flood_of_places_is_cut_and_reported(tmp_path):
    data = export(*[tried(path=f"/p{n}") for n in range(MAX_PLACES + 5)])
    results = run(tmp_path, data, lambda r: httpx.Response(200, html="same"))
    assert [o for _, o, _ in results] == [NONE_FOUND] * MAX_PLACES + [NOT_TESTED] * 5


@pytest.mark.parametrize("bad", [
    "not json", "[]", "[" * 100_000, " " * 1_000_001,
    export(format=2), export(format=True), export(format="1"), export(source="other"),
    export(visitors={}), export(visitors=["x"]), export(level="definitely"), export(level=[]),
    export("x"), export(*[tried()] * 101),
    export(tried(what="<b>new</b>")), export(tried(what={})), export(tried(method="DELETE")),
    export(tried(path=7)), export(tried(path="/" + "a" * 200)),
    export(tried(params=[1])), export(tried(params=["a" * 201])), export(tried(params=["a"] * 11)),
    export({**tried(), "params": "id"}),
])
def test_a_bad_file_fails_with_a_clear_message(tmp_path, capsys, bad):
    file = write(tmp_path, bad)
    assert cli.main(["bots", SITE, "--caught", file, "--audit", str(tmp_path / "a")]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"cannot use {file}: ") and "<b>" not in err and len(err) < 500


def test_command_needs_ownership_and_prints_each_place(tmp_path, capsys, monkeypatch):
    file = write(tmp_path, export(tried(), tried(CODE, "/contact", ["message"], method="POST"),
                                  tried(GUESS, "/staff", [])))
    audit = ["--audit", str(tmp_path / "audit.jsonl")]
    assert cli.main(["bots", "http://example.com", "--caught", file, *audit]) == 2
    assert "prove ownership" in capsys.readouterr().err

    monkeypatch.setattr(cli, "SafeClient", lambda *a, **k: SafeClient(
        *a, **k, transport=httpx.MockTransport(shop(weak=True))))
    assert cli.main(["bots", SITE, "--caught", file, "--rate", "1000", *audit]) == 0
    out = capsys.readouterr().out
    assert "WEAKNESS CONFIRMED: SQL injection" in out
    assert "1 weakness confirmed, 1 not tested" in out and "does not mean safe" in out
    assert "1 guessed address(es)" in out
