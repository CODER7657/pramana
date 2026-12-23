"""The brake on one client: exact, separate per client, and thread-safe."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from pramana.gateway.limits import RateLimit


class Clock:
    now = 100.0

    def __call__(self) -> float:
        return self.now


def test_allows_a_minutes_worth_then_refills_steadily() -> None:
    clock = Clock()
    rate = RateLimit(6, clock=clock)
    assert [rate.wait_s("a") for _ in range(7)] == [0] * 6 + [10]
    clock.now += 9.5
    assert rate.wait_s("a") == 1
    clock.now += 0.6
    assert rate.wait_s("a") == 0
    assert rate.wait_s("a") > 0


def test_waiting_long_does_not_save_up_more_than_a_minute() -> None:
    clock = Clock()
    rate = RateLimit(3, clock=clock)
    rate.wait_s("a")
    clock.now += 1e6
    assert [rate.wait_s("a") == 0 for _ in range(4)] == [True] * 3 + [False]


def test_one_client_does_not_slow_another() -> None:
    rate = RateLimit(1, clock=Clock())
    assert [rate.wait_s(c) == 0 for c in "aab"] == [True, False, True]


def test_threads_cannot_get_more() -> None:
    rate = RateLimit(50, clock=Clock())
    with ThreadPoolExecutor(8) as pool:
        waits = list(pool.map(lambda _: rate.wait_s("a"), range(200)))
    assert waits.count(0) == 50


@pytest.mark.parametrize("bad", [0, -1, True, False])
def test_a_limit_that_makes_no_sense_is_refused(bad: int) -> None:
    with pytest.raises(ValueError, match="at least 1"):
        RateLimit(bad)
