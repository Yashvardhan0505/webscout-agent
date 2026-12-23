from types import SimpleNamespace as NS

import pytest

from webscout.agentloop import Done, ToolCall
from webscout.claude import BrainError
from webscout.openai_brain import OpenAIBrain


def _resp(content=None, tool=None, pt=10, ct=5):
    calls = None
    if tool:
        name, args = tool
        calls = [NS(id="call1", function=NS(name=name, arguments=args))]
    return NS(choices=[NS(message=NS(content=content, tool_calls=calls))],
              usage=NS(prompt_tokens=pt, completion_tokens=ct))


class _FakeClient:
    def __init__(self, script):
        self._script = list(script)
        self.seen = []
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kw):
        self.seen.append(kw)
        return self._script.pop(0)


def test_decide_runs_a_tool_then_finishes():
    brain = OpenAIBrain(client=_FakeClient([
        _resp(tool=("fetch", '{"url": "http://x/"}')), _resp(content="CONFIRMED: yes")]))
    first = brain.decide("URL: http://x/", [])
    assert isinstance(first, ToolCall) and first.name == "fetch"
    assert first.arguments == {"url": "http://x/"}
    second = brain.decide("URL: http://x/", [{"tool": "fetch", "result": "body"}])
    assert isinstance(second, Done) and "CONFIRMED" in second.result
    assert brain.cost_usd > 0  # two billed calls


def test_narrate_returns_text():
    brain = OpenAIBrain(client=_FakeClient([_resp(content="A short client summary.")]))
    assert brain.narrate("summarise") == "A short client summary."


def test_rank_inputs_parses_indices():
    brain = OpenAIBrain(client=_FakeClient([_resp(content="2, 0, 9, foo")]))
    assert brain.rank_inputs("t", ["a", "b", "c"]) == [2, 0]  # 9 out of range, foo ignored


def test_empty_answer_is_inconclusive_not_a_crash():
    brain = OpenAIBrain(client=_FakeClient([_resp(content="")]))
    assert "INCONCLUSIVE" in brain.decide("g", []).result


def test_narrate_raises_when_the_model_says_nothing():
    brain = OpenAIBrain(client=_FakeClient([_resp(content="")]))
    with pytest.raises(BrainError):
        brain.narrate("summarise")
