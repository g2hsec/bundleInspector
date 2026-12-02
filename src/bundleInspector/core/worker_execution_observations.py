"""Bounded child work and phase subtotals, independent of parent wall attribution."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Literal, NoReturn, ParamSpec, TypeVar, cast, overload

from bundleInspector.core.performance_metrics import (
    FIXED_CODES,
    PHASES,
    STATUSES,
    PerformanceCollector,
    activate_collector,
)
from bundleInspector.core.performance_types import (
    ExecutionSnapshot,
    PhaseAggregate,
    WorkCount,
    WorkScope,
)

_P = ParamSpec("_P")
_T = TypeVar("_T")

EXECUTION_KINDS = ("pass", "virtual_source")
SCOPE_FIELDS = ("active", "closed", "incomplete", "unscoped")
PHASE_FIELDS = ("count", "wall_ns", "cpu_ns", "completed", "failed", "cancelled")
SNAPSHOT_FIELDS = (
    "schema_revision", "work", "work_scopes", "phases", "active_span_count",
    "invalid_codes", "incomplete_codes",
)
MAX_VALUE = 2**63 - 1


def _invalid() -> NoReturn:
    raise ValueError("invalid_worker_execution_observation")


def _mapping(value: object, names: Sequence[str]) -> dict[str, object]:
    if (
        type(value) is not dict
        or len(value) != len(names)
        or any(type(name) is not str for name in value)
        or value.keys() != set(names)
    ):
        _invalid()
    return cast(dict[str, object], value)


@overload
def _number(value: object, *, nullable: Literal[False] = False) -> int: ...


@overload
def _number(value: object, *, nullable: Literal[True]) -> int | None: ...


def _number(value: object, *, nullable: bool = False) -> int | None:
    if value is None and nullable:
        return None
    if type(value) is not int or not 0 <= value <= MAX_VALUE:
        _invalid()
    return value


def _codes(value: object) -> list[str]:
    if (
        type(value) is not list or len(value) > len(FIXED_CODES)
        or any(type(code) is not str or code not in FIXED_CODES for code in value)
        or len(value) != len(set(value))
    ):
        _invalid()
    return sorted(value)


def validate_worker_execution_observation(payload: object) -> ExecutionSnapshot:
    """Validate every fixed-size row before returning an independent native copy."""
    source = _mapping(payload, SNAPSHOT_FIELDS)
    if type(source["schema_revision"]) is not int or source["schema_revision"] != 1:
        _invalid()
    work: dict[str, dict[str, WorkCount]] = {}
    for kind, group in _mapping(source["work"], EXECUTION_KINDS).items():
        work[kind] = {}
        for status, row in _mapping(group, STATUSES).items():
            source_row = _mapping(row, ("count", "bytes"))
            count = _number(source_row["count"], nullable=True)
            size = _number(source_row["bytes"], nullable=True)
            if count is None and size is not None:
                _invalid()
            work[kind][status] = {"count": count, "bytes": size}
    scopes: dict[str, WorkScope] = {}
    for kind, scope in _mapping(source["work_scopes"], EXECUTION_KINDS).items():
        source_scope = _mapping(scope, SCOPE_FIELDS)
        active = _number(source_scope["active"])
        if any(type(source_scope[name]) is not bool for name in SCOPE_FIELDS[1:]):
            _invalid()
        scopes[kind] = {
            "active": active,
            "closed": cast(bool, source_scope["closed"]),
            "incomplete": cast(bool, source_scope["incomplete"]),
            "unscoped": cast(bool, source_scope["unscoped"]),
        }
    phases: dict[str, PhaseAggregate | None] = {}
    unfinished = 0
    for phase, row in _mapping(source["phases"], PHASES).items():
        if row is None:
            phases[phase] = None
            continue
        phase_row = _mapping(row, PHASE_FIELDS)
        copied: PhaseAggregate = {
            "count": _number(phase_row["count"]),
            "wall_ns": _number(phase_row["wall_ns"]),
            "cpu_ns": _number(phase_row["cpu_ns"], nullable=True),
            "completed": _number(phase_row["completed"]),
            "failed": _number(phase_row["failed"]),
            "cancelled": _number(phase_row["cancelled"]),
        }
        terminals = sum(copied[name] for name in ("completed", "failed", "cancelled"))
        if copied["count"] == 0 or terminals > copied["count"]:
            _invalid()
        unfinished += copied["count"] - terminals
        phases[phase] = copied
    active = _number(source["active_span_count"])
    if unfinished != active:
        _invalid()
    return {
        "schema_revision": 1,
        "work": work,
        "work_scopes": scopes,
        "phases": phases,
        "active_span_count": active,
        "invalid_codes": _codes(source["invalid_codes"]),
        "incomplete_codes": _codes(source["incomplete_codes"]),
    }


class _WorkerExecutionCapture:
    __slots__ = ("_collector",)

    def __init__(self, collector: _ChildExecutionCollector) -> None:
        self._collector = collector

    def snapshot(self) -> ExecutionSnapshot:
        if self._collector.observation_failed:
            _invalid()
        return validate_worker_execution_observation(self._collector._worker_execution_snapshot())


class _ChildExecutionCollector(PerformanceCollector):
    """Observer faults cannot replace a native callable's result or exception."""

    def __init__(self) -> None:
        super().__init__(mode="summary", details=False)
        self.observation_failed = False

    def _observe(self, method: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs) -> _T | None:
        try:
            return method(*args, **kwargs)
        except BaseException:
            self.observation_failed = True
            return None

    def start_span(self, phase: str, *, component: object = None) -> object | None:
        return self._observe(super().start_span, phase, component=component)

    def end_span(self, token: object, status: str = "completed") -> None:
        self._observe(super().end_span, token, status=status)

    def work(self, kind: str, status: str, count: int = 1, bytes_count: int | None = 0) -> None:
        self._observe(super().work, kind, status, count=count, bytes_count=bytes_count)

    def incomplete(self, code: str) -> None:
        self._observe(super().incomplete, code)

    def invalidate(self, code: str) -> None:
        self._observe(super().invalidate, code)

    @contextmanager
    def _work_scope(self, kind: str) -> Iterator[Callable[[], None]]:
        manager = None
        mark = None
        try:
            candidate = super()._work_scope(kind)
            mark = candidate.__enter__()
            manager = candidate
        except BaseException:
            self.observation_failed = True

        def mark_complete() -> None:
            if mark is not None:
                self._observe(mark)

        try:
            yield mark_complete
        except BaseException as error:
            if manager is not None:
                self._observe(manager.__exit__, type(error), error, error.__traceback__)
            raise
        else:
            if manager is not None:
                self._observe(manager.__exit__, None, None, None)


@contextmanager
def capture_worker_execution() -> Iterator[_WorkerExecutionCapture]:
    """Activate a fresh child collector; callers decide how telemetry failure is handled."""
    collector = _ChildExecutionCollector()
    capture = _WorkerExecutionCapture(collector)
    with activate_collector(collector):
        yield capture
