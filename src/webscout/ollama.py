"""A free brain: a model running on this computer through Ollama. Nothing leaves
the machine and nothing is billed."""
from __future__ import annotations

import httpx

from .agentloop import Done, ToolCall
from .claude import _SUMMARY_SYSTEM, FETCH, SYSTEM, BrainError, _rank

_TOOL = {"type": "function", "function": {
    "name": FETCH["name"],
    "description": FETCH["description"],
    "parameters": FETCH["input_schema"],
}}


class OllamaBrain:
    cost_usd = 0.0

    def __init__(self, model: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self.model = model
        # the first call also loads the model, which can take minutes
        self._http = httpx.Client(
            base_url="http://127.0.0.1:11434", timeout=300, transport=transport
        )
        self._messages: list[dict] = []

    def decide(self, goal: str, transcript: list[dict]) -> ToolCall | Done:
        if not transcript:  # a new finding starts a new conversation
            self._messages = [
                {"role": "system", "content": SYSTEM}, {"role": "user", "content": goal}
            ]
        else:
            last = transcript[-1]
            self._messages.append({
                "role": "tool",
                "tool_name": last["tool"],
                "content": last.get("result") or last.get("error", ""),
            })
        try:
            response = self._http.post("/api/chat", json={
                "model": self.model,
                "messages": self._messages,
                "tools": [_TOOL],
                "stream": False,
                # by default Ollama silently drops the oldest text past num_ctx, and the
                # model then judges a page it never saw
                "truncate": False,
                "shift": False,
                # 16384 makes an 8B model spill out of an 8 GB graphics card and crawl
                "options": {"num_ctx": 8192, "temperature": 0},
            })
            if response.status_code == 400 and "context" in response.json().get("error", ""):
                return Done("INCONCLUSIVE: the page does not fit in the model's memory")
            if response.is_error:
                raise BrainError(f"Ollama: {response.json().get('error', response.status_code)}")
            message = response.json()["message"]
            if response.json().get("done_reason") == "length":
                return Done("INCONCLUSIVE: the model ran out of memory before it finished")
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise BrainError(f"Ollama call failed: {exc}") from exc
        calls = (message.get("tool_calls") or [])[:1]  # run_agent runs one tool per step
        if calls:
            message["tool_calls"] = calls
        self._messages.append(message)
        if calls:
            function = calls[0]["function"]
            return ToolCall(function["name"], function.get("arguments") or {})
        text = (message.get("content") or "").strip()
        return Done(text or "INCONCLUSIVE: the model gave no answer")

    def narrate(self, prompt: str, *, system: str = _SUMMARY_SYSTEM, max_tokens: int = 0) -> str:
        """One free-form completion (no tools) for prose the report needs: the executive
        summary, or a page ranking. max_tokens is accepted for a common interface; Ollama
        is capped by num_ctx instead."""
        try:
            response = self._http.post("/api/chat", json={
                "model": self.model,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": prompt}],
                "stream": False,
                "options": {"num_ctx": 8192, "temperature": 0},
            })
            if response.is_error:
                raise BrainError(f"Ollama: {response.json().get('error', response.status_code)}")
            text = (response.json()["message"].get("content") or "").strip()
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise BrainError(f"Ollama call failed: {exc}") from exc
        if not text:
            raise BrainError("the model gave no answer")
        return text

    def rank_inputs(self, target: str, labels: list[str]) -> list[int]:
        return _rank(self.narrate, target, labels)
