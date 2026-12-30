"""Analysis of a script's text alone, without a syntax tree (F10-f).

A full analysis takes up to about 1,500 bytes of memory per byte of minified code. A script that does
not fit the memory or the time of its worker process still holds secrets, URLs and paths in its
string literals. While `text_only_analysis` is active, or for a source that `exceeds_process_memory`
names, the parser returns those literals only, and the report names the script as analyzed as text
(`asset_analyzed_as_text`).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Final

# Key of `parse_completeness` in the tree of a text-only analysis; its value is one of the reasons.
TEXT_ANALYSIS_KEY: Final = "text_analysis"
MEMORY_LIMIT: Final = "memory_limit"
TIME_LIMIT: Final = "time_limit"
WORKER_LOST: Final = "worker_lost"
INPUT_SIZE: Final = "input_size"
TEXT_ANALYSIS_REASONS: Final = frozenset({MEMORY_LIMIT, TIME_LIMIT, WORKER_LOST, INPUT_SIZE})

# Memory follows the number of tokens, not the size: long strings cost little. Four measured bundles
# (0.2 to 3.4 MB, 2026-12) took 4.9 to 5.7 KB per punctuator outside of string literals. The estimate
# stays below that: it only decides the cases that are certain.
_BYTES_PER_PUNCTUATOR: Final = 4_500
_BASE_BYTES: Final = 64 * 1024 * 1024
_PUNCTUATORS: Final = "(){}[],;:.="

_active_reason: ContextVar[str | None] = ContextVar("bundleinspector_text_analysis", default=None)
# The memory this process may use: set once in a worker process, unknown everywhere else.
_process_memory_limit: int | None = None
# The last answer of `exceeds_process_memory`, by length and hash: a source is parsed more than once.
_last_answer: tuple[int, int, bool] | None = None


@contextmanager
def text_only_analysis(reason: str) -> Iterator[None]:
    """Every source parsed in this block is read as text."""
    if reason not in TEXT_ANALYSIS_REASONS:
        raise ValueError("text_analysis_reason_invalid")
    token = _active_reason.set(reason)
    try:
        yield
    finally:
        _active_reason.reset(token)


def active_text_analysis() -> str | None:
    """The reason of the enclosing `text_only_analysis` block, if there is one."""
    return _active_reason.get()


def recorded_text_analysis(ast: object) -> str | None:
    """The reason a tree records for being the result of a text-only analysis."""
    completeness = ast.get("parse_completeness") if isinstance(ast, dict) else None
    reason = completeness.get(TEXT_ANALYSIS_KEY) if isinstance(completeness, dict) else None
    return reason if isinstance(reason, str) and reason in TEXT_ANALYSIS_REASONS else None


def set_process_memory_limit(limit_bytes: int | None) -> None:
    global _process_memory_limit, _last_answer
    _process_memory_limit, _last_answer = limit_bytes, None


def _punctuators(text: str) -> int:
    return sum(map(text.count, _PUNCTUATORS))


def exceeds_process_memory(
    source: str, literals: Callable[[str], Iterable[tuple[int, int, Any]]],
) -> bool:
    """Whether a full analysis of ``source`` certainly needs more than this process may use.

    ``literals`` yields the ``(start, end, …)`` of the source's string literals; it only runs for a
    source whose punctuators, those in strings included, would not fit.
    """
    global _last_answer
    if _process_memory_limit is None:
        return False
    allowed = max(0, _process_memory_limit - _BASE_BYTES) // _BYTES_PER_PUNCTUATOR
    if len(source) <= allowed:
        return False
    key = len(source), hash(source)
    if _last_answer is None or _last_answer[:2] != key:
        count = _punctuators(source)
        if count > allowed:
            count -= sum(_punctuators(source[start:end]) for start, end, *_ in literals(source))
        _last_answer = (*key, count > allowed)
    return _last_answer[2]
