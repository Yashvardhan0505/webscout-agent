"""ClaudeBrain against a fake client: no network, no key, no cost."""
from types import SimpleNamespace as NS

import httpx
import pytest

import webscout.cli as cli
from webscout import SafeClient
from webscout.agentloop import BudgetExceeded, fetch_tool, run_agent
from webscout.claude import MODEL, BrainError, ClaudeBrain
from webscout.findings import Finding

URL = "http://127.0.0.1:3000/"
THINKING = NS(type="thinking", thinking="", signature="sig")


def _reply(stop_reason, *blocks):
    return NS(stop_reason=stop_reason, content=list(blocks),
              usage=NS(input_tokens=1000, output_tokens=200))


def _fetch(url, id="toolu_1"):
    return _reply("tool_use", THINKING, NS(type="tool_use", id=id, name="fetch", input={"url": url}))


def _say(text):
    return _reply("end_turn", NS(type="text", text=text))


class FakeClient:
    def __init__(self, *replies):
        self.messages = self
        self._replies = list(replies)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        reply = self._replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def _site(requested):
    def handler(request):
        requested.append(request.url.host)
        return httpx.Response(200, headers={"X-Frame-Options": "DENY"}, text="PAGE")

    return SafeClient(URL, transport=httpx.MockTransport(handler), rate_per_second=1000)


def test_full_loop_returns_thinking_and_evidence_to_the_model():
    fake = FakeClient(_fetch(URL), _say("CONFIRMED: no CSP header."))
    brain = ClaudeBrain(fake)
    with _site([]) as site:
        assert run_agent(brain, {"fetch": fetch_tool(site)}, "goal") == "CONFIRMED: no CSP header."

    first, second = fake.calls
    assert first["model"] == MODEL == "claude-haiku-5-5"
    assert first["messages"] == [{"role": "user", "content": "goal"}]
    assert second["messages"][1]["content"][0] is THINKING  # sent back unchanged
    result = second["messages"][2]["content"][0]
    assert result["tool_use_id"] == "toolu_1"
    assert "x-frame-options: DENY" in result["content"] and "PAGE" in result["content"]
    # 2 calls x (1000 in at $0.10/M + 200 out at $0.50/M)
    assert brain.cost_usd == pytest.approx(0.0004)


def test_each_finding_starts_a_fresh_conversation_but_cost_adds_up():
    fake = FakeClient(_say("a"), _say("b"))
    brain = ClaudeBrain(fake)
    brain.decide("first", [])
    brain.decide("second", [])
    assert fake.calls[1]["messages"] == [{"role": "user", "content": "second"}]
    assert brain.cost_usd == pytest.approx(0.0004)


def test_model_cannot_leave_scope():
    requested = []
    fake = FakeClient(_fetch("http://admin.evil.com/"), _say("INCONCLUSIVE: blocked."))
    with _site(requested) as site:
        run_agent(ClaudeBrain(fake), {"fetch": fetch_tool(site)}, "goal")
    assert requested == []
    assert "error" in fake.calls[1]["messages"][2]["content"][0]["content"]


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_unusable_answer_is_never_a_verdict(stop_reason):
    fake = FakeClient(_reply(stop_reason, NS(type="text", text="CONFIRMED: par")))
    assert ClaudeBrain(fake).decide("goal", []).result.startswith("INCONCLUSIVE")


def test_real_usage_counts_against_the_budget():
    brain = ClaudeBrain(FakeClient(*[_fetch(URL)] * 5))
    with pytest.raises(BudgetExceeded):
        run_agent(brain, {"fetch": lambda url: "ok"}, "goal", max_cost_usd=0.0003)
    assert brain.cost_usd == pytest.approx(0.0004)  # stopped after the call that crossed it


def _live(monkeypatch, tmp_path, *replies):
    monkeypatch.chdir(tmp_path)  # no real .env, audit log stays out of the repo
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: [Finding("c", "low", "No CSP", URL)])
    monkeypatch.setattr(cli, "ClaudeBrain", lambda: ClaudeBrain(FakeClient(*replies)))
    return cli.main(["scan", URL, "--live"])


def test_cli_live_prints_verdict_and_cost(monkeypatch, tmp_path, capsys):
    assert _live(monkeypatch, tmp_path, _say("CONFIRMED: add a CSP.")) == 0
    out = capsys.readouterr().out
    assert "CONFIRMED: add a CSP." in out and "AI cost: $0.0002" in out


def test_cli_live_reports_api_failure_cleanly(monkeypatch, tmp_path, capsys):
    assert _live(monkeypatch, tmp_path, RuntimeError("no credit")) == 4
    assert "agent stopped: Claude call failed: no credit" in capsys.readouterr().err


def test_cli_agent_alone_never_builds_the_paid_brain(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(cli, "ClaudeBrain", lambda: pytest.fail("paid brain without --live"))
    assert cli.main(["scan", URL, "--agent"]) == 0


def test_load_env(monkeypatch, tmp_path):
    # setenv first so monkeypatch restores both afterwards
    monkeypatch.setenv("WS_NEW", "x")
    monkeypatch.delenv("WS_NEW")
    monkeypatch.setenv("WS_SET", "keep")
    env = tmp_path / ".env"
    env.write_text('\ufeffWS_NEW="abc=1"\n# WS_NO=1\n\nWS_SET=changed\n', encoding="utf-8")
    cli._load_env(str(env))
    assert cli.os.environ["WS_NEW"] == "abc=1"
    assert cli.os.environ["WS_SET"] == "keep"
