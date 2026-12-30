"""Interpreter build traits that some tests have to read before they pin exact values.

``INCREMENTAL_GC``: CPython 3.14.0-3.14.4 shipped an incremental cycle collector with one young
and one old generation; 3.14.5 restored the 3.13 generational collector. That collector accepts a
third ``gc.set_threshold`` value but ignores it, and ``gc.get_threshold`` reports 0 in its place,
which is how the probe detects it in the running interpreter instead of trusting a version number.
It also reclaims young cyclic garbage only after collection work proportional to the whole heap,
where a generational young collection reclaims it at once.

``ZLIB_NG``: CPython 3.14's Windows builds link zlib-ng (``zlib.ZLIBNG_VERSION`` is set). Its
DEFLATE streams decode to the same bytes as stock zlib's but are encoded differently, so a test
that pins stock-zlib compressed bytes can only reproduce them when this is false.

``originally_raised``: asyncio of Python 3.10 delivers the ``CancelledError`` of a task as a new
object without the message and keeps the one the task raised as its context. From 3.11 on the
awaiter receives the object itself.

``at_the_usual_recursion_limit``: until Python 3.13 C code such as the pickler stops at a fixed depth. From 3.14 on
it stops when the stack of the thread is nearly used up, so ``ulimit -s`` (16 MB on GitHub's Linux machines, 8 MB
elsewhere) decides which depth is refused.
"""

from __future__ import annotations

import asyncio
import gc
import sys
import threading
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TypeVar

_Result = TypeVar("_Result")


def _threshold2_is_reported() -> bool:
    saved = gc.get_threshold()
    probe = 7 if saved[2] != 7 else 11
    try:
        gc.set_threshold(saved[0], saved[1], probe)
        return gc.get_threshold()[2] == probe
    finally:
        gc.set_threshold(*saved)


INCREMENTAL_GC = not _threshold2_is_reported()
ZLIB_NG = hasattr(zlib, "ZLIBNG_VERSION")


def reported_thresholds(thresholds: tuple[int, int, int]) -> tuple[int, int, int]:
    """The tuple ``gc.get_threshold()`` reports after ``gc.set_threshold(*thresholds)``."""
    if INCREMENTAL_GC:
        return (thresholds[0], thresholds[1], 0)
    return thresholds


def originally_raised(delivered: BaseException) -> BaseException:
    """The exception a task raised, given the one its awaiter received."""
    error = delivered
    if sys.version_info < (3, 11):
        while (
            type(error) is asyncio.CancelledError and not error.args
            and type(error.__context__) is asyncio.CancelledError
        ):
            error = error.__context__
    return error


def at_the_usual_recursion_limit(call: Callable[[], _Result]) -> _Result:
    """The result of ``call``, whose recursion is refused at some 10,000 levels on every machine and version."""
    if sys.version_info < (3, 14):
        return call()
    saved = threading.stack_size(1024 * 1024)
    try:
        with ThreadPoolExecutor(max_workers=1) as thread:
            return thread.submit(call).result()
    finally:
        threading.stack_size(saved)
