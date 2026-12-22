"""A minimal, provider-agnostic tool-use loop -- the engine the specialist
agents (recon, confirm, report) will run on.

The "brain" is any object with a `decide()` method and a `cost_usd` counter, so
it can be a mock (free, deterministic, used in tests) now and a real LLM later
with no change to the loop. The agent's tools are its only way to act; in
WebScout the one network tool is `fetch` backed by SafeClient, so a brain that
tries to go off-scope gets an error, never an escape.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

# characters of a tool's result that the brain gets to see
# shortcut: longer pages are cut. 8000 fits, but missed its pass mark with qwen3:8b
# (lab/dvwa/ai-judgement/NOTES.md); try it again with a stronger model
RESULT_LIMIT = 2000


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict


@dataclass(frozen=True)
class Done:
    result: str


class LLM(Protocol):
    cost_usd: float

    def decide(self, goal: str, transcript: list[dict]) -> ToolCall | Done: ...


class BudgetExceeded(Exception):
    """The per-scan cost ceiling was reached; the loop stops."""


class StepLimitReached(Exception):
    """The loop made max_steps tool calls without a final result."""


class MockLLM:
    """A scripted brain for tests and free demos: returns the next decision in
    its script, counting an optional fake cost per step."""

    def __init__(self, script, *, cost_per_step: float = 0.0) -> None:
        self._script = list(script)
        self._cost_per_step = cost_per_step
        self.cost_usd = 0.0

    def decide(self, goal: str, transcript: list[dict]) -> ToolCall | Done:
        self.cost_usd += self._cost_per_step
        return self._script.pop(0) if self._script else Done("(script exhausted)")


class StubBrain:
    """A free, model-free brain for `--agent` without an API key: fetch the
    finding's URL once for scope-locked evidence, then return a placeholder
    verdict. Swap for a real LLM to get an actual judgement."""

    cost_usd = 0.0

    def decide(self, goal: str, transcript: list[dict]) -> ToolCall | Done:
        if not transcript:
            m = re.search(r"URL: (\S+)", goal)
            if m:
                return ToolCall("fetch", {"url": m.group(1)})
        saw = " ".join(transcript[-1].get("result", "").split())[:80] if transcript else ""
        return Done(f"unconfirmed - no AI model set (evidence only). saw: {saw}")


def run_agent(
    llm: LLM,
    tools: dict[str, Callable],
    goal: str,
    *,
    max_steps: int = 20,
    max_cost_usd: float = 0.50,
) -> str:
    """Run the brain in a loop: it picks a tool or finishes. Tool errors are fed
    back (not raised), so the agent can recover; the step and cost ceilings stop
    a runaway loop. Returns the brain's final result string."""
    transcript: list[dict] = []
    for _ in range(max_steps):
        if llm.cost_usd > max_cost_usd:
            raise BudgetExceeded(f"cost ${llm.cost_usd:.4f} over budget ${max_cost_usd}")
        decision = llm.decide(goal, transcript)
        if isinstance(decision, Done):
            return decision.result
        tool = tools.get(decision.name)
        if tool is None:
            transcript.append({"tool": decision.name, "error": "unknown tool"})
            continue
        try:
            result = tool(**decision.arguments)
        except Exception as exc:  # a tool failing (e.g. off-scope) must not crash the loop
            result = f"error: {exc}"
        transcript.append(
            {"tool": decision.name, "args": decision.arguments, "result": str(result)[:RESULT_LIMIT]}
        )
    raise StepLimitReached(f"no result after {max_steps} steps")


def fetch_tool(
    client, allowed: set[str] | None = None, finding_url: str = ""
) -> Callable[[str], str]:
    """The agent's only network tool: a scoped GET through SafeClient. Returns
    the status, headers and a slice of the body as text evidence. With `allowed`,
    only those URLs: a page that tricks the brain cannot make it act on the site."""

    def fetch(url: str) -> str:
        # models tend to drop a dot at the end of a URL
        if url.rstrip(".") == finding_url.rstrip("."):
            url = finding_url
        if allowed is not None and url not in allowed:
            raise ValueError("only pages the scan already found can be fetched")
        resp = client.get(url)
        headers = "\n".join(
            # a brain needs a cookie's flags, never its value: that is a live session
            f"{k}: {re.sub(r'=[^;]*', '=(hidden)', v, count=1) if k == 'set-cookie' else v}"
            for k, v in resp.headers.multi_items()
        )
        return f"HTTP {resp.status_code}\n{headers}\n\n{resp.text[:RESULT_LIMIT]}"

    return fetch
