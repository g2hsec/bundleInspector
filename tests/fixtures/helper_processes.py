"""Python's own helper processes, which tests that count processes must expect."""

from __future__ import annotations

import sys
from contextlib import suppress
from pathlib import Path

_HELPERS = (b"multiprocessing.resource_tracker", b"multiprocessing.forkserver")


def running_helper_processes() -> int:
    """How many helper processes of ``multiprocessing`` are children of this process (0, 1 or 2).

    On Linux the first test that starts a worker starts the resource tracker, and from Python 3.14 on, where it is
    the default start method, the fork server too. Both stay until pytest ends.
    """
    if sys.platform != "linux":
        return 0
    found = 0
    for listing in Path("/proc/self/task").glob("*/children"):
        with suppress(OSError):  # a thread or process that ended meanwhile
            for pid in listing.read_text().split():
                command = Path(f"/proc/{pid}/cmdline").read_bytes()
                found += any(helper in command for helper in _HELPERS)
    return found
