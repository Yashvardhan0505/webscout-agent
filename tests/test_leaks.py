"""Leaked keys, open AI endpoints and targeted frameworks. The keys are made up here, at run
time, so that no key-shaped text sits in the repo."""
import base64
import json
import random
import string

import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import StubBrain
from webscout.engagement import Engagement
from webscout.exposure import exposure_check
from webscout.fixes import GUIDANCE
from webscout.leaks import _FRAMEWORKS, FRAMEWORK_TITLE, KEY_TITLE, find_keys

URL = "http://127.0.0.1:3000/"
_random = random.Random(7)


def made_up(prefix, length):
    return prefix + "".join(_random.choices(string.ascii_letters + string.digits, k=length))


def token(role):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256'})}.{part({'iss': 'supabase', 'role': role})}.{made_up('', 43)}"


def scan(site, sent=None):
    """Run the whole new step, confirmations included. `site`: path -> body, or a function."""
    def handler(request):
        if sent is not None:
            sent.append((request.method, request.url.path))
        body = site.get(request.url.path)
        if callable(body):
            return body(request)
        return httpx.Response(200, html=body) if body is not None else httpx.Response(404)
    client = SafeClient(URL, rate_per_second=10_000, transport=httpx.MockTransport(handler))
    e = Engagement(URL, client, StubBrain(), test_leaks=True)
    while step := e.next_objective():
        e.run(step)
        assert step.status == "done", step.result
    return {a.finding.title: a for a in e.assessments if a.finding.check in ("leaks", "framework")}


@pytest.mark.parametrize("kind, key", [
    ("Anthropic (Claude)", made_up("sk-ant-api03-", 95)),
    ("OpenAI", made_up("sk-proj-", 80)),
    ("Stripe", made_up("sk_live_", 24)),
    ("GitHub", made_up("ghp_", 36)),
    ("Supabase admin", made_up("sb_secret_", 31)),
    ("Supabase admin", token("service_role")),
])
def test_a_secret_key_in_a_script_is_found_confirmed_and_never_repeated(kind, key):
    found = scan({"/": '<script src="/app.js"></script>', "/app.js": f'const k="{key}";'})
    hit = found[KEY_TITLE]
    assert hit.finding.url == URL + "app.js" and hit.finding.severity == "critical"
    assert hit.finding.evidence.startswith(kind) and hit.verdict.startswith("CONFIRMED")
    assert key[:20] not in repr(hit) and key[-12:] not in repr(hit)


@pytest.mark.parametrize("text", [
    token("anon"),                                 # public by design
    made_up("pk_live_", 24), made_up("sk_test_", 24),
    "sk-ant-api03-" + "x" * 95,                    # documentation
    "sk-proj-" + "your-key-here" * 5,
    made_up("task-ant-api03-", 95),                # part of a longer word
    made_up("AIza", 35),                           # may be a public Maps key
    "eyJhbGciOi.eyJub3QganNvbg.abcdefghijklmnopqrstuvwx",
])
def test_public_keys_and_examples_are_not_reported(text):
    assert find_keys(f'"{text}"') == {}


def test_a_key_only_the_logged_in_owner_sees_is_not_confirmed():
    page = f"<p>Your key: {made_up('sk_live_', 24)}</p>"

    def home(request):
        logged_in = "session=1" in request.headers.get("cookie", "")
        return httpx.Response(200, html=page if logged_in else "<p>Log in</p>",
                              headers={"set-cookie": "session=1"})
    assert scan({"/": home})[KEY_TITLE].verdict.startswith("INCONCLUSIVE")


def test_open_ai_services_are_found():
    def mcp(request):
        assert json.loads(request.content)["method"] == "initialize"
        return httpx.Response(200, text='event: message\ndata: {"result":{"serverInfo": {"name":"x"}}}')
    sent = []
    found = scan({"/": "<p>hi</p>", "/mcp": mcp,
                  "/v1/models": '{"object":"list","data":[{"id":"m","object":"model"}]}',
                  "/api/tags": '{"models":[{"name":"llama3","digest":"abc"}]}'}, sent)
    assert set(found) == {"AI model endpoint open to anyone", "MCP server answers without a login"}
    assert all(a.verdict.startswith("CONFIRMED") for a in found.values())
    assert {path for method, path in sent if method == "POST"} == {"/mcp", "/api/mcp"}


@pytest.mark.parametrize("status, body", [
    (401, '{"object":"list","data":[{"object":"model"}],"serverInfo":{}}'),
    (200, "<html>the home page, for every address</html>"),
    (200, '{"models":[]}'),
])
def test_protected_or_unrelated_answers_are_not_reported(status, body):
    def answer(request):
        return httpx.Response(status, text=body)
    assert scan({"/": "<p>hi</p>", "/mcp": answer, "/api/mcp": answer, "/v1/models": answer,
                 "/api/tags": answer}) == {}


def test_frameworks_are_named_once_and_only_from_the_sites_own_files():
    found = scan({"/": '<a href="/b">b</a><script src="/_next/static/chunks/main.js"></script>'
                       '<img src="https://other.com/wp-content/a.png"><img src="//cdn.com/wp-includes/b">'
                       "<p>We moved from /wp-content/ last year</p>",
                  "/b": '<script src="/_next/static/chunks/main.js"></script>'})
    assert list(found) == [f"{FRAMEWORK_TITLE}: Next.js"]
    hit = found[f"{FRAMEWORK_TITLE}: Next.js"]
    assert hit.finding.severity == "info" and hit.verdict.startswith("CONFIRMED")
    assert "Development server open to the public" in scan(
        {"/": '<script type="module" src="/@vite/client"></script>'})


def test_every_new_finding_has_a_fix():
    for title in (KEY_TITLE, *(f"{FRAMEWORK_TITLE}: {name}" for name in _FRAMEWORKS)):
        assert title in GUIDANCE


def test_ai_tool_configs_and_actuator_are_exposed_files():
    files = {"/.cursor/mcp.json": '{"mcpServers": {"db": {"env": {"KEY": "hunter2"}}}}',
             "/actuator": '{"_links":{"heapdump":{"href":"http://x/actuator/heapdump"}}}'}
    sent = []

    def handler(request):
        sent.append(request.url.path)
        return httpx.Response(200, text=files.get(request.url.path, "<html>home</html>"))
    client = SafeClient(URL, rate_per_second=10_000, transport=httpx.MockTransport(handler))
    found = exposure_check(client, URL)
    assert {f.title for f in found} == {"Exposed AI tool config", "Exposed Spring Boot admin pages"}
    assert all(f.title in GUIDANCE for f in found)
    assert "hunter2" not in repr(found) and "/actuator/heapdump" not in sent
