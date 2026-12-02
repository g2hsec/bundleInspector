"""Light worker stand-ins for the serial analysis and parse timeout tests (WP-Z Z-5).

`test_completeness_pipeline.py::test_serial_analysis_timeout_is_retryable_and_later_asset_continues`
gives every asset a short analysis deadline that also covers starting a fresh worker process. With
the task defined in the test module and the product initializer, a spawned worker first imported
the whole product (the test module's imports and the full rule engine) -- several seconds without a
byte-code cache (`PYTHONDONTWRITEBYTECODE=1` in the sharded suite) -- so the asset that should
complete ran into the deadline as well; the parse timeout test next to it has the same shape. This
module imports nothing from the product at import time: a worker started for these tests needs
only what unpickling its payload requires (and, for a parse result, the parser module).
"""

from __future__ import annotations

import multiprocessing
import time
from typing import Any

# Longer than any deadline the test uses: the hanging analysis can only end by termination.
HANG_SECONDS = 300.0


def init_stub_worker(*_initargs: Any) -> None:
    """Worker initializer that builds nothing (the stub task below needs no analyzer)."""


def hang_first_analysis_only_in_child(payload: tuple[Any, ...]) -> tuple[Any, ...]:
    """Block the first asset's analysis inside a worker; finish every other asset at once."""
    if multiprocessing.current_process().name != "MainProcess" and payload[0] == 0:
        time.sleep(HANG_SECONDS)
    return payload[0], True, [], None, "test", [], [], {}, ()


def hang_first_parse_only_in_child(payload: tuple[Any, ...]) -> tuple[Any, Any]:
    """Block the first asset's parse inside a worker; return an empty program for the others.

    The result type is imported here, inside the worker and only when a result is returned, so
    the cost belongs to the same work the parse-timeout test calibrates its deadline with.
    """
    if multiprocessing.current_process().name != "MainProcess" and payload[0] == 0:
        time.sleep(HANG_SECONDS)
    from bundleInspector.parser.js_parser import ParseResult

    return (
        payload[0],
        ParseResult(
            success=True,
            ast={"type": "Program", "body": [], "sourceType": "script"},
            errors=[],
            partial=False,
            parser_used="test",
        ),
    )
