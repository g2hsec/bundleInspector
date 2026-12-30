"""Python's own helper processes, which tests that count processes must expect."""

from __future__ import annotations

import sys
from contextlib import suppress
from pathlib import Path


def running_resource_trackers() -> int:
    """How many ``multiprocessing`` resource trackers are children of this process (0 or 1).

    On Linux the first test that starts a worker starts the tracker, and it stays until pytest ends.
    """
    if sys.platform != "linux":
        return 0
    found = 0
    for listing in Path("/proc/self/task").glob("*/children"):
        with suppress(OSError):  # a thread or process that ended meanwhile
            for pid in listing.read_text().split():
                found += b"multiprocessing.resource_tracker" in Path(f"/proc/{pid}/cmdline").read_bytes()
    return found
