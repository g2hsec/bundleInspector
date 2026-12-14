"""F02 §6.3: the IR name tables grow linearly once the unique-name cap is gone.

Without a unique-name cap the identifier table is bounded only by the AST, so its cost must
grow in proportion to the number of names, and building the IR must stay cheaper than parsing
the same input. The inputs declare 10,000 and 100,000 fixed-width names (``var qaaaa,...``) in
50-name functions, so the source size grows exactly tenfold too.

Measured on the development host (Windows 11, CPython 3.12; best of three IR builds):

    10,000 names (64,377 bytes):  parse 1.11 s, IR 0.028 s, IR peak 5.92 MiB
    100,000 names (645,777 bytes): parse 12.92 s, IR 0.307 s, IR peak 60.62 MiB
    growth: time 11.0x, peak memory 10.2x for 10x names

The bound is proportional growth -- tenfold for tenfold names -- with the 1.5x measurement
allowance of F02 §19 (15x), and an IR build faster than the parse of the same input.
Identifier occurrences stay `Identifier` objects (capped at 100 per name); the peak above
includes them.
"""

from __future__ import annotations

import gc
import time
import tracemalloc

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js

_NAMES_PER_FUNCTION = 50
_PROPORTIONAL_GROWTH = 10
_MEASUREMENT_ALLOWANCE = 1.5  # F02 §19


def _name(index: int) -> str:
    digits = "abcdefghijklmnopqrstuvwxyz"
    text = ""
    for _ in range(4):
        text = digits[index % 26] + text
        index //= 26
    return "q" + text


def _declarations(start: int, unique_names: int) -> str:
    return ",".join(_name(index) for index in range(start, min(unique_names, start + _NAMES_PER_FUNCTION)))


def _source(unique_names: int) -> str:
    return "".join(
        f"function m{start}(){{var {_declarations(start, unique_names)}}}\n"
        for start in range(0, unique_names, _NAMES_PER_FUNCTION)
    )


def _measure(unique_names: int) -> tuple[float, float, int, int]:
    source = _source(unique_names)
    started = time.perf_counter()
    parsed = parse_js(source)
    parse_seconds = time.perf_counter() - started
    assert parsed.success and not parsed.partial
    builds: list[float] = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        build_ir(parsed.ast, "names.js", "h")
        builds.append(time.perf_counter() - started)
    gc.collect()
    tracemalloc.start()
    try:
        ir = build_ir(parsed.ast, "names.js", "h")
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert ir.partial is False
    assert ir.errors == []
    return parse_seconds, min(builds), peak, len(ir.identifiers)


def test_identifier_table_cost_grows_in_proportion_to_unique_names() -> None:
    small_parse, small_ir, small_peak, small_names = _measure(10_000)
    large_parse, large_ir, large_peak, large_names = _measure(100_000)

    # Every declared name is kept: 50 names plus the function name per function.
    assert small_names == 10_000 + 10_000 // _NAMES_PER_FUNCTION
    assert large_names == 100_000 + 100_000 // _NAMES_PER_FUNCTION
    bound = _PROPORTIONAL_GROWTH * _MEASUREMENT_ALLOWANCE
    assert large_ir / small_ir <= bound, (small_ir, large_ir)
    assert large_peak / small_peak <= bound, (small_peak, large_peak)
    assert small_ir < small_parse
    assert large_ir < large_parse
