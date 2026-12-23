"""Calibrated time bounds for the view tests."""
from __future__ import annotations

import time


LOAD_FACTOR_MAX = 3.0  # a bound that grows with the load must not grow past the point where a 3-6x regression would hide in it
REFERENCE_QUIET_SECONDS = 0.017  # `sum(i * i for i in range(300_000))` on an idle machine


def load_scaled(seconds: float) -> float:
    """A wall-clock bound for work that is fast when the machine is idle: `seconds` times how much slower a fixed reference loop runs right now, never less than `seconds` and never more than LOAD_FACTOR_MAX times it.
    The bound of an idle machine is the same; one that is loaded gets the slowdown it is under, so the case still fails for work that grew and not for work that waited for a CPU."""
    samples = []
    for _ in range(3):
        started = time.monotonic()
        sum(i * i for i in range(300_000))
        samples.append(time.monotonic() - started)
    factor = min(LOAD_FACTOR_MAX, max(1.0, sum(samples) / len(samples) / REFERENCE_QUIET_SECONDS))
    if factor > 1:
        print(f"    load_scaled: the machine is {factor:.1f}x slower than idle: bound {seconds * factor:.1f} s instead of {seconds} s")
    return seconds * factor
