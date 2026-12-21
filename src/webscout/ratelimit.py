"""A minimal rate limiter so a target is never hit faster than allowed."""
from __future__ import annotations

import threading
import time


class RateLimiter:
    """Blocks in wait() so calls are spaced at least 1/rate seconds apart."""

    def __init__(self, rate_per_second: float) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be > 0")
        self._min_interval = 1.0 / rate_per_second
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            wait_for = self._next - time.monotonic()
            if wait_for > 0:
                time.sleep(wait_for)
            self._next = time.monotonic() + self._min_interval
