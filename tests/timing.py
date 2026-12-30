"""Steadier stopwatch for the speed tests. The limits stay in the tests themselves.

A speed test should not fail because the machine was busy, so three sources of noise
are taken out of each measurement:

- time the thread spent ready to run but waiting for a CPU (Linux reports it in
  schedstat). Sleeping, I/O and waiting on threads or child processes still count,
  so code that is really slower is still measured as slower. Other systems report
  plain wall time.
- collections of whatever the test session had already allocated (gc.freeze). The
  collector stays on for the objects the measured code allocates itself.
- one-off stalls: the fastest of several runs counts.
"""

from __future__ import annotations

import gc
import time

REPS = 3


def _waited_for_cpu() -> float:
    try:
        with open("/proc/thread-self/schedstat", "rb") as handle:
            return int(handle.read().split()[1]) / 1e9
    except (OSError, IndexError, ValueError):
        return 0.0


def once(fn) -> float:
    """Seconds one call of fn takes."""
    gc.collect()
    gc.freeze()
    try:
        # Both readings sit inside the timed span, so no wait that happened outside
        # it can be taken off.
        start = time.perf_counter()
        before = _waited_for_cpu()
        fn()
        waited = _waited_for_cpu() - before
        return time.perf_counter() - start - waited
    finally:
        gc.unfreeze()


def best(fn, limit: float, reps: int = REPS) -> float:
    """The fastest of up to reps calls, stopping at the first one under limit."""
    fastest = once(fn)
    for _ in range(reps - 1):
        if fastest < limit:
            break
        fastest = min(fastest, once(fn))
    return fastest


def best_pair(small, big, passes, reps: int = 5) -> tuple[float, float]:
    """Fastest (small, big) over up to reps rounds, for a growth check.

    The two sizes take turns, so a slow spell hits both. At least two rounds run;
    it stops once passes(small, big) is true.
    """
    fast_small = fast_big = float("inf")
    for round_number in range(reps):
        fast_small = min(fast_small, once(small))
        fast_big = min(fast_big, once(big))
        if round_number and passes(fast_small, fast_big):
            break
    return fast_small, fast_big
