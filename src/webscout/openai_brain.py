"""An OpenAI brain behind the same `decide()` / `narrate()` / `rank_inputs()` interface
as the Claude and Ollama brains, so the provider is a user's choice, not baked in.

Only `--openai` (or the app's provider picker) uses it, and every call costs money and
sends findings and fetched pages to the OpenAI API. The module is named `openai_brain`
on purpose: a module called `openai` would shadow the SDK it imports.
"""
from __future__ import annotations

import json

from .agentloop import Done, ToolCall
from .claude import _SUMMARY_SYSTEM, FETCH, SYSTEM, BrainError, _rank

MODEL = "gpt-4o-mini"
# approximate USD per million tokens (input, output); prices change, so treat the cost
# figure as a guide, not a bill. Only models a scan may pick need a row.
_PRICES = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
}
_INPUT_USD, _OUTPUT_USD = _PRICES[MODEL]

_TOOL = {"type": "function", "function": {
    "name": FETCH["name"],
    "description": FETCH["description"],
    "parameters": FETCH["input_schema"],
}}


class OpenAIBrain:
    def __init__(self, model: str = MODEL, *, client=None) -> None:
        if client is None:
            import openai  # optional dependency: only live OpenAI runs need it

            client = openai.OpenAI()
        self._client = client
        self.model = model
        self._in_usd, self._out_usd = _PRICES.get(model, (_INPUT_USD, _OUTPUT_USD))
        self._messages: list[dict] = []
        self._tool_call_id = ""
        self.cost_usd = 0.0

    def _create(self, messages: list[dict], **kw):
        try:
            response = self._client.chat.completions.create(
                model=self.model, messages=messages, **kw)
        except Exception as exc:
            raise BrainError(f"OpenAI call failed: {exc}") from exc
        usage = response.usage
        self.cost_usd += (usage.prompt_tokens * self._in_usd
                          + usage.completion_tokens * self._out_usd) / 1_000_000
        return response.choices[0].message

    def decide(self, goal: str, transcript: list[dict]) -> ToolCall | Done:
        if not transcript:  # a new finding starts a new conversation
            self._messages = [{"role": "system", "content": SYSTEM},
                              {"role": "user", "content": goal}]
        else:
            last = transcript[-1]
            self._messages.append({"role": "tool", "tool_call_id": self._tool_call_id,
                                   "content": last.get("result") or last.get("error", "")})
        message = self._create(self._messages, tools=[_TOOL], tool_choice="auto")
        calls = (message.tool_calls or [])[:1]  # run_agent runs one tool per step
        if calls:
            self._messages.append({"role": "assistant", "content": message.content, "tool_calls": [
                {"id": c.id, "type": "function",
                 "function": {"name": c.function.name, "arguments": c.function.arguments}}
                for c in calls]})
            self._tool_call_id = calls[0].id
            return ToolCall(calls[0].function.name, json.loads(calls[0].function.arguments or "{}"))
        self._messages.append({"role": "assistant", "content": message.content})
        return Done((message.content or "").strip() or "INCONCLUSIVE: the model gave no answer")

    def narrate(self, prompt: str, *, system: str = _SUMMARY_SYSTEM, max_tokens: int = 1500) -> str:
        """One free-form completion (no tools) for the report's summary or page ranking."""
        message = self._create(
            [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            max_tokens=max_tokens)
        text = (message.content or "").strip()
        if not text:
            raise BrainError("the model gave no answer")
        return text

    def rank_inputs(self, target: str, labels: list[str]) -> list[int]:
        return _rank(self.narrate, target, labels)
