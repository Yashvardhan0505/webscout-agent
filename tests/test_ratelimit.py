import time

import pytest

from webscout.ratelimit import RateLimiter


def test_spacing_between_calls():
    rl = RateLimiter(20)  # 50 ms apart
    rl.wait()
    start = time.monotonic()
    rl.wait()
    assert time.monotonic() - start >= 0.04  # ~0.05 s, with tolerance


def test_rejects_non_positive_rate():
    with pytest.raises(ValueError):
        RateLimiter(0)
