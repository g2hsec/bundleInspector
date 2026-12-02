"""WP-BF (D6): wait for an observable condition instead of sleeping for a fixed time.

A fixed sleep encodes how fast the machine is; a condition wait encodes what the test needs to
have happened. The upper bound is generous because it only separates "eventually" from "never": a
passing run returns as soon as the condition holds, and only a broken implementation waits for
the whole bound before failing. (With every logical core saturated, the slowest observed wait for
a complete native process sample was about 100 s.)
"""

from __future__ import annotations

import time
from collections.abc import Callable

GENEROUS_WAIT_SECONDS = 300.0


def wait_until(
    condition: Callable[[], bool],
    message: str,
    *,
    timeout: float = GENEROUS_WAIT_SECONDS,
    interval: float = 0.02,
) -> None:
    """Return once ``condition()`` holds; fail with ``message`` if it never does within ``timeout``."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise AssertionError(f"{message} (not observed within {timeout:.0f} s)")
        time.sleep(interval)
