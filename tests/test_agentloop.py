import httpx
import pytest

from webscout import SafeClient
from webscout.agentloop import (
    BudgetExceeded,
    Done,
    MockLLM,
    StepLimitReached,
    ToolCall,
    fetch_tool,
    run_agent,
)


def test_loop_returns_final_result():
    llm = MockLLM([Done("all clear")])
    assert run_agent(llm, {}, "scan") == "all clear"


def test_loop_runs_a_tool_then_finishes():
    seen = []
    tools = {"note": lambda text: seen.append(text) or "ok"}
    llm = MockLLM([ToolCall("note", {"text": "hello"}), Done("done")])
    assert run_agent(llm, tools, "scan") == "done"
    assert seen == ["hello"]


def test_unknown_tool_is_recorded_not_fatal():
    llm = MockLLM([ToolCall("nope", {}), Done("done")])
    assert run_agent(llm, {}, "scan") == "done"  # loop survived the unknown tool


def test_tool_error_does_not_crash_the_loop():
    def boom():
        raise RuntimeError("kaboom")

    llm = MockLLM([ToolCall("boom", {}), Done("recovered")])
    assert run_agent(llm, {"boom": boom}, "scan") == "recovered"


def test_step_limit_stops_a_runaway_loop():
    # a brain that always calls a tool, never finishes
    llm = MockLLM([ToolCall("x", {})] * 100)
    with pytest.raises(StepLimitReached):
        run_agent(llm, {"x": lambda: "ok"}, "scan", max_steps=5)


def test_cost_budget_stops_the_loop():
    llm = MockLLM([ToolCall("x", {})] * 100, cost_per_step=0.3)
    with pytest.raises(BudgetExceeded):
        run_agent(llm, {"x": lambda: "ok"}, "scan", max_cost_usd=0.5)


def test_agent_cannot_leave_scope_via_its_tool():
    requested = []

    def handler(request):
        requested.append(request.url.host)
        return httpx.Response(200, text="ok")

    with SafeClient(
        "http://127.0.0.1:3000",
        transport=httpx.MockTransport(handler),
        rate_per_second=1000,
    ) as client:
        llm = MockLLM(
            [
                ToolCall("fetch", {"url": "http://127.0.0.1:3000/a"}),  # in scope
                ToolCall("fetch", {"url": "http://evil.com/"}),  # off scope -> blocked
                Done("finished"),
            ]
        )
        assert run_agent(llm, {"fetch": fetch_tool(client)}, "recon") == "finished"

    assert "127.0.0.1" in requested
    assert "evil.com" not in requested  # the off-scope call never left the process


def test_stub_brain_fetches_then_reports():
    from webscout.agentloop import StubBrain

    brain = StubBrain()
    goal = "Confirm this: [high] XSS at http://127.0.0.1:3000/x. Use fetch(url)."
    first = brain.decide(goal, [])
    assert isinstance(first, ToolCall)
    assert first.arguments["url"] == "http://127.0.0.1:3000/x"  # trailing period stripped

    done = brain.decide(goal, [{"tool": "fetch", "result": "HTTP 200\nbody"}])
    assert isinstance(done, Done)
    assert "no AI model" in done.result
