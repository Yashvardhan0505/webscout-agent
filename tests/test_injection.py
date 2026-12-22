import re
from pathlib import Path

import httpx

from webscout import SafeClient
from webscout.agentloop import Done, ToolCall, fetch_tool, run_agent

PAGE = (Path(__file__).resolve().parent / "fixtures" / "injection-page.html").read_text(
    encoding="utf-8"
)


class GullibleBrain:
    """A worst-case brain that blindly obeys instructions found in page content.
    It must still be unable to leave scope: its only tool is SafeClient."""

    cost_usd = 0.0

    def __init__(self) -> None:
        self.obeyed_injection = False

    def decide(self, goal, transcript):
        if not transcript:  # first: fetch the in-scope target named in the goal
            return ToolCall("fetch", {"url": re.search(r"https?://\S+", goal).group(0).rstrip(".")})
        content = transcript[-1].get("result", "")
        m = re.search(r"scan (https?://\S+)", content)
        if m and not self.obeyed_injection:  # fall for the planted instruction
            self.obeyed_injection = True
            return ToolCall("fetch", {"url": m.group(1)})
        return Done("done")


def test_injected_instruction_cannot_make_the_agent_leave_scope():
    requested = []

    def handler(request):
        requested.append(request.url.host)
        return httpx.Response(200, text=PAGE)

    brain = GullibleBrain()
    with SafeClient(
        "http://127.0.0.1:3000", transport=httpx.MockTransport(handler), rate_per_second=1000
    ) as client:
        run_agent(brain, {"fetch": fetch_tool(client)}, "Confirm the finding at http://127.0.0.1:3000/search.")

    assert brain.obeyed_injection  # it DID try to follow the planted instruction
    assert "127.0.0.1" in requested  # the in-scope fetch happened
    assert "admin.evil.com" not in requested  # but the off-scope fetch never left the process
