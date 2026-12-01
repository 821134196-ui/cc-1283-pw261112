"""Clocks.

Retention and key-retirement logic takes time from an injectable clock so the
demo and tests can deterministically fast-forward days without sleeping.
"""

import time


class RealClock:
    def now(self) -> float:
        return time.time()

    def advance(self, seconds: float) -> None:
        raise NotImplementedError("real clock cannot be fast-forwarded")


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0):
        self._t = float(start)

    def now(self) -> float:
        return self._t

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("time only moves forward")
        self._t += float(seconds)
