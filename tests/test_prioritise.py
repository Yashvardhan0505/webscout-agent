import httpx

from webscout.claude import _rank
from webscout.xss import prioritise


def _pages(n):
    return [(f"http://127.0.0.1:3000/p{i}", httpx.Response(200, text="<p>x</p>")) for i in range(n)]


class _Ranker:
    def __init__(self, order):
        self._order = order
        self.seen = None

    def rank_inputs(self, target, labels):
        self.seen = labels
        return self._order


def test_prioritise_reorders_and_keeps_every_page():
    pages = _pages(3)
    out = prioritise(_Ranker([2, 0]), "t", pages)       # model drops index 1
    assert out == [pages[2], pages[0], pages[1]]          # dropped page kept, just last


def test_prioritise_ignores_out_of_range_or_duplicate_indices():
    pages = _pages(3)
    out = prioritise(_Ranker([99, 1, 1, -1]), "t", pages)
    assert out == [pages[1], pages[0], pages[2]]


def test_prioritise_is_a_noop_without_a_ranking_brain():
    pages = _pages(3)
    assert prioritise(object(), "t", pages) == pages     # object() has no rank_inputs


def test_prioritise_survives_a_failing_brain():
    class _Boom:
        def rank_inputs(self, target, labels):
            raise RuntimeError("model down")
    pages = _pages(2)
    assert prioritise(_Boom(), "t", pages) == pages       # original order on failure


def test_rank_parses_indices_and_drops_junk():
    def narrate(prompt, *, system, max_tokens):
        return "2, 0, 9, foo, 2"      # 9 out of range, foo not a number, 2 repeated
    assert _rank(narrate, "t", ["a", "b", "c"]) == [2, 0]
