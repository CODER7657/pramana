"""How often one client may ask."""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable


class RateLimit:
    """A token bucket per client: a minute's worth at once, then a steady refill.

    Counted in this process only. Two server processes allow twice as much.
    """

    def __init__(
        self, per_minute: int, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if isinstance(per_minute, bool) or per_minute < 1:
            raise ValueError("the rate limit must be at least 1 request a minute")
        self._size = float(per_minute)
        self._per_second = per_minute / 60
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def wait_s(self, client: str) -> int:
        """0 if the client may go on, else the seconds until it may."""
        with self._lock:
            now = self._clock()
            left, since = self._buckets.get(client, (self._size, now))
            left = min(self._size, left + (now - since) * self._per_second)
            if left < 1:
                self._buckets[client] = (left, now)
                return max(1, math.ceil((1 - left) / self._per_second))
            self._buckets[client] = (left - 1, now)
            return 0
