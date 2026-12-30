"""Garbage collector settings of the processes this package starts.

Python looks for reference cycles each time a few hundred containers more were made than freed, and
now and then through everything alive. An analysis keeps a syntax tree of a million containers
alive, without a cycle in it, so those passes took a tenth of its time and found next to nothing.
"""

from __future__ import annotations

import gc
from typing import Final

_YOUNG_THRESHOLD: Final = 100_000


def tune_garbage_collection() -> None:
    """Collect young containers less often; a process that chose its own, larger value keeps it.

    Called where a process of this package starts (a command, a server, a worker), not on import:
    a program that uses the package as a library keeps its settings.
    """
    if not gc.isenabled():
        return
    young, *older = gc.get_threshold()
    if 0 < young < _YOUNG_THRESHOLD:
        gc.set_threshold(_YOUNG_THRESHOLD, *older)


__all__ = ["tune_garbage_collection"]
