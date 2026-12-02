"""Opt-in, source-free performance receipts for CLI commands."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.metadata
import json
import platform
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterator
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING, Any, Generic, ParamSpec, Protocol, TypedDict, TypeVar

import click

from bundleInspector.core.performance_metrics import (
    PerformanceCollector,
    activate_collector,
    current_collector,
    measured_span,
)

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.storage.models import JSAsset, Report

_P = ParamSpec("_P")
_T = TypeVar("_T")


class _LifetimeObserver(Protocol):
    def start(self) -> object: ...

    def stop(self) -> object: ...


_ObserverFactory = Callable[[PerformanceCollector | None], _LifetimeObserver]


class _PendingLocalAsset(TypedDict):
    size: int
    started: bool
    degraded: bool


_cli_terminals: ContextVar[dict[str, str] | None] = ContextVar(
    "performance_cli_terminals",
    default=None,
)
_receipt_observer_factory: ContextVar[_ObserverFactory | None] = ContextVar(
    "performance_cli_receipt_observer_factory", default=None,
)
_command_observer_factory: ContextVar[_ObserverFactory | None] = ContextVar(
    "performance_cli_command_observer_factory", default=None,
)
_ANALYSIS_STATUS = {
    "complete": "completed",
    "completed": "completed",
    "partial": "partial",
    "failed": "failed",
    "cancelled": "cancelled",
    "not_started": "not_started",
}
_LOCAL_STAGES = {
    "Normalize": "normalize",
    "Analyze": "analyze",
    "Correlate": "correlate",
    "Classify": "classify",
    "Report": "report",
}
_ASSET_STATUSES = ("admitted", "completed", "partial", "failed", "cancelled", "not_started")
_MAX_LOCAL_ASSETS = 100_000


class _LocalObservation:
    def __init__(self, collector: PerformanceCollector) -> None:
        self.collector = collector
        self.pending: dict[int, _PendingLocalAsset] = {}
        self.seen: set[int] = set()
        self.stages: dict[str, object] = {}
        self.digest_rows: list[str] = []
        self.manifest_finalized = False
        self.axis_outcomes: dict[str, str] = {}


_local_observation: ContextVar[_LocalObservation | None] = ContextVar(
    "performance_local_observation",
    default=None,
)


def _instrumentation_failed(collector: PerformanceCollector | None) -> None:
    try:
        if collector is not None:
            collector.invalidate("incomplete_instrumentation")
    except BaseException:
        pass


def _active_local_observation() -> _LocalObservation | None:
    """A failed optional context lookup must not escape into native work."""
    collector = None
    try:
        collector = current_collector()
        return _local_observation.get() if collector is not None else None
    except BaseException:
        _instrumentation_failed(collector)
        return None


def record_local_terminal(axis: str, status: str, *, only_if_unset: bool = False) -> None:
    """Defer observed collection/publication outcomes until the local call closes."""
    state = _active_local_observation()
    if state is None:
        return
    try:
        if type(axis) is not str or axis not in {"collection", "publication"}:
            _instrumentation_failed(state.collector)
            return
        if only_if_unset and axis in state.axis_outcomes:
            return
        if type(status) is not str or (status != "started" and status not in _ANALYSIS_STATUS):
            _instrumentation_failed(state.collector)
            return
        state.axis_outcomes[axis] = _ANALYSIS_STATUS.get(status, status)
    except BaseException:
        _instrumentation_failed(state.collector)


@contextmanager
def _observed_local_span(phase: str, *, component: object) -> Iterator[None]:
    """Keep optional span failures from replacing a native result or exception."""
    collector = current_collector()
    span = None
    try:
        span = measured_span(phase, component=component)
        span.__enter__()
    except BaseException:
        span = None
        if collector is not None:
            _instrumentation_failed(collector)
    try:
        yield
    except BaseException as error:
        if span is not None:
            try:
                span.__exit__(type(error), error, error.__traceback__)
            except BaseException:
                if collector is not None:
                    _instrumentation_failed(collector)
        raise
    else:
        if span is not None:
            try:
                span.__exit__(None, None, None)
            except BaseException:
                if collector is not None:
                    _instrumentation_failed(collector)


def _exception_status(error: BaseException) -> str:
    return (
        "cancelled" if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)) else "failed"
    )


def record_local_checkpoint(generation: int | None) -> None:
    """Observe a known durable generation; legacy/absent state stays unknown."""
    collector = current_collector()
    if collector is None or generation is None:
        return
    try:
        collector.checkpoint(generation)
    except BaseException:
        _instrumentation_failed(collector)


@contextmanager
def observe_local_checkpoint(generation: int | None) -> Iterator[None]:
    """Time the native durable write and publish its generation only on success."""
    if current_collector() is None:
        yield
        return
    with _observed_local_span("checkpoint", component="checkpoint"):
        yield
    record_local_checkpoint(generation)


class _ObservedLocalCollection(Generic[_T]):
    """Observe iterator advancement only; the native caller still owns aclose."""

    def __init__(self, iterator: AsyncIterator[_T], degraded_callback: Callable[[], object], state: _LocalObservation) -> None:
        self._iterator = iterator
        self._degraded_callback = degraded_callback
        self._state = state
        self._begun = False

    def _begin(self) -> None:
        if not self._begun:
            record_local_terminal("collection", "started")
            self._begun = True

    def __aiter__(self) -> _ObservedLocalCollection[_T]:
        self._begin()
        try:
            self._iterator = self._iterator.__aiter__()
        except BaseException as error:
            record_local_terminal("collection", _exception_status(error))
            raise
        return self

    async def __anext__(self) -> _T:
        self._begin()
        exhaustion = None
        try:
            with _observed_local_span("collect", component="local_collection"):
                try:
                    value = await self._iterator.__anext__()
                except StopAsyncIteration as error:
                    exhaustion = error
        except BaseException as error:
            record_local_terminal("collection", _exception_status(error))
            raise
        if exhaustion is None:
            return value
        try:
            degraded = bool(self._degraded_callback())
        except BaseException:
            _instrumentation_failed(self._state.collector)
            degraded = True
        record_local_terminal("collection", "partial" if degraded else "completed")
        raise exhaustion


def observe_local_collection(iterator: AsyncIterator[_T], degraded_callback: Callable[[], object]) -> AsyncIterator[_T]:
    """Return the original iterator unchanged unless local observation is active."""
    state = _active_local_observation()
    if state is not None:
        try:
            return _ObservedLocalCollection(iterator, degraded_callback, state)
        except BaseException:
            _instrumentation_failed(state.collector)
    # Native iteration occurs after leaving the observer's exception handler.
    return iterator


@contextmanager
def observe_local_publication(*, start: bool = True) -> Iterator[None]:
    """Observe an attempt, never infer successful publication from normal return."""
    state = _active_local_observation()
    if state is None:
        yield
        return
    if start:
        record_local_terminal("publication", "started")
    try:
        # Resume checks can be timed without claiming that a repair was attempted.
        with _observed_local_span("report", component="local_publication"):
            yield
    except BaseException as error:
        try:
            if state.axis_outcomes.get("publication") == "started":
                record_local_terminal("publication", _exception_status(error))
        except BaseException:
            _instrumentation_failed(state.collector)
        raise


def record_local_publication_result(report: Report, *, stored: bool, canonical_eligible: bool) -> None:
    """Classify an observed native store result only on the enabled local path."""
    state = _active_local_observation()
    if state is None:
        return
    if not stored:
        record_local_terminal("publication", "failed")
        return
    try:
        canonical = False
        if canonical_eligible:
            from bundleInspector.core.report_finalizer import is_canonical_report

            canonical = is_canonical_report(report)
        record_local_terminal("publication", "completed" if canonical else "partial")
    except BaseException:
        _instrumentation_failed(state.collector)
        record_local_terminal("publication", "failed")


def record_local_asset(asset: JSAsset, status: str) -> None:
    """Retain admitted-buffer size/identity, not mutable normalized asset data."""
    state = _active_local_observation()
    if state is None:
        return
    try:
        identity = id(asset)
        if status == "admitted":
            if identity in state.seen:
                return
            if len(state.seen) >= _MAX_LOCAL_ASSETS:
                _instrumentation_failed(state.collector)
                return
            content = asset.content
            if type(content) is not bytes:
                _instrumentation_failed(state.collector)
                return
            size = len(content)
            state.seen.add(identity)
            state.pending[identity] = {"size": size, "started": False, "degraded": False}
            state.collector.work("asset", "admitted", bytes_count=size)
            # Only per-asset hashes are retained. URLs/hints/buffers stay transient.
            row = [
                hashlib.sha256(content).hexdigest(),
                size,
                asset.url,
                asset.language_hint,
            ]
            encoded = json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
            state.digest_rows.append(hashlib.sha256(encoded).hexdigest())
            if state.manifest_finalized:
                _instrumentation_failed(state.collector)
            return
        pending = state.pending.get(identity)
        if pending is None:
            if identity not in state.seen:
                _instrumentation_failed(state.collector)
            return
        if status == "started":
            pending["started"] = True
        elif status == "degraded":
            pending["started"] = pending["degraded"] = True
        elif status in _ASSET_STATUSES[1:]:
            if status == "completed" and pending["degraded"]:
                status = "partial"
            state.collector.work("asset", status, bytes_count=pending["size"])
            del state.pending[identity]
        else:
            _instrumentation_failed(state.collector)
    except BaseException:
        _instrumentation_failed(state.collector)


def record_local_stage(label: str, completed: bool = False) -> None:
    """Track fixed native stage boundaries; parser calls have separate spans."""
    state = _active_local_observation()
    if state is None or label == "Parse":
        return
    try:
        phase = _LOCAL_STAGES.get(label)
        if phase is None:
            _instrumentation_failed(state.collector)
            return
        if completed:
            token = state.stages.pop(label, None)
            if token is not None:
                state.collector.end_span(token)
        elif label not in state.stages:
            state.stages[label] = state.collector.start_span(phase)
    except BaseException:
        _instrumentation_failed(state.collector)


def bind_local_identity(config: Config, resume_signature: str, *, mode: str = "local") -> None:
    """Bind observed identity digests only on the explicitly enabled path."""
    collector = current_collector()
    if collector is None:
        return
    try:
        from bundleInspector.core.resume_policy import (
            _analysis_engine_fingerprint,
            _hash_resume_payload,
        )

        distributions = sorted(
            (distribution.metadata["Name"], distribution.version)
            for distribution in importlib.metadata.distributions()
        )
        package_digest = hashlib.sha256(
            json.dumps(distributions, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        environment = json.dumps(
            {
                "implementation": platform.python_implementation(),
                "python": platform.python_version(),
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        engine_digest: str | None = _analysis_engine_fingerprint()
        if (
            type(engine_digest) is not str
            or len(engine_digest) != 64
            or any(character not in "0123456789abcdef" for character in engine_digest)
        ):
            _instrumentation_failed(collector)
            engine_digest = None
        metadata = {
            "run_id": config.job_id,
            "engine_revision": engine_digest,
            "config_fingerprint": _hash_resume_payload(config.to_dict()),
            "package_fingerprint": package_digest,
            "environment_profile": environment,
            "worker_policy": (
                f"{mode}-isolated-slots"
                if getattr(getattr(config, "performance", None), "execution", "legacy") == "isolated"
                else f"{mode}-in-process"
            ),
            "workload_id": resume_signature,
        }
        # A fresh invocation does not establish application or OS cache warmth.
        metadata["cache_mode"] = "resume" if config.resume else "non-resume"
        collector.bind_metadata(metadata)
    except Exception:
        _instrumentation_failed(collector)


def finalize_local_assets() -> None:
    """Bind a digest of actual admitted buffers; no inputs are reopened."""
    state = _active_local_observation()
    if state is None:
        return
    try:
        if state.manifest_finalized or not state.digest_rows:
            return
        encoded = json.dumps(sorted(state.digest_rows), separators=(",", ":")).encode("ascii")
        state.collector.bind_metadata(
            {
                "workload_manifest_digest": hashlib.sha256(encoded).hexdigest(),
            }
        )
        state.manifest_finalized = True
    except BaseException:
        _instrumentation_failed(state.collector)
    finally:
        try:
            state.digest_rows.clear()
        except BaseException:
            _instrumentation_failed(state.collector)


def _close_local_observation(state: _LocalObservation, status: str) -> None:
    for axis, outcome in tuple(state.axis_outcomes.items()):
        if outcome == "started":
            outcome = (
                "cancelled"
                if status == "cancelled"
                else "partial"
                if axis == "collection"
                else "failed"
            )
            if status == "completed":
                _instrumentation_failed(state.collector)
        try:
            state.collector.terminal(axis, outcome)
            terminals = _cli_terminals.get()
            if terminals is not None:
                terminals[axis] = outcome
        except BaseException:
            _instrumentation_failed(state.collector)
    state.axis_outcomes.clear()
    if status == "completed" and state.pending:
        _instrumentation_failed(state.collector)
    for identity, pending in tuple(state.pending.items()):
        size, started = pending["size"], pending["started"]
        outcome = status if started else "not_started"
        if started and status == "completed":
            outcome = "partial"
        try:
            state.collector.work("asset", outcome, bytes_count=size)
        except Exception:
            _instrumentation_failed(state.collector)
        state.pending.pop(identity, None)
    for token in tuple(state.stages.values()):
        try:
            state.collector.end_span(token, status=status)
        except Exception:
            _instrumentation_failed(state.collector)
    state.stages.clear()
    finalize_local_assets()
    state.digest_rows.clear()
    state.seen.clear()


def observe_local_analysis(
    function: Callable[_P, Awaitable[_T]],
) -> Callable[_P, Coroutine[Any, Any, _T]]:
    """Observe one native async local-analysis call without changing its outcome."""

    @wraps(function)
    async def observed(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        collector = current_collector()
        if collector is None:
            return await function(*args, **kwargs)
        token = None
        previous_known = False
        try:
            previous = _local_observation.get()
            previous_known = True
            state = _LocalObservation(collector)
            token = _local_observation.set(state)
        except BaseException:
            _instrumentation_failed(collector)
            # A failed context hook may have installed the observation before
            # raising. Restore the enclosing call before invoking native work.
            if previous_known:
                try:
                    _local_observation.set(previous)
                except BaseException:
                    pass
        if token is None:
            # Leave the observer's exception handler before calling native work
            # so an unrelated native error does not inherit its exception context.
            return await function(*args, **kwargs)
        try:
            try:
                for status in _ASSET_STATUSES:
                    collector.work("asset", status, count=0, bytes_count=0)
            except BaseException:
                _instrumentation_failed(collector)
            status = "completed"
            try:
                return await function(*args, **kwargs)
            except BaseException as error:
                status = (
                    "cancelled"
                    if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt))
                    else "failed"
                )
                raise
            finally:
                try:
                    _close_local_observation(state, status)
                except BaseException:
                    _instrumentation_failed(collector)
        finally:
            try:
                _local_observation.reset(token)
            except BaseException:
                _instrumentation_failed(collector)
                try:
                    _local_observation.set(previous)
                except BaseException:
                    pass

    return observed


def set_cli_terminal(axis: str, status: str, *, only_if_unset: bool = False) -> None:
    """Record an observed terminal without changing the native CLI outcome."""
    terminals = _cli_terminals.get()
    collector = current_collector()
    if terminals is None or collector is None or (only_if_unset and axis in terminals):
        return
    try:
        collector.terminal(axis, status)
        terminals[axis] = status
    except Exception:
        pass


def observed_analysis_status(report: object) -> str | None:
    """Snapshot explicit native analysis completeness before publication mutates it."""
    if current_collector() is None:
        return None
    try:
        status = getattr(getattr(report, "completeness", None), "status", None)
        status = getattr(status, "value", status)
        if isinstance(status, str) and status in _ANALYSIS_STATUS:
            return _ANALYSIS_STATUS[status]
    except BaseException:
        pass
    return None


def record_analysis_status(status: str | None) -> None:
    """Preserve the first authoritative analysis outcome, including on later failure."""
    if type(status) is str and status in _ANALYSIS_STATUS:
        set_cli_terminal("analysis", _ANALYSIS_STATUS[status], only_if_unset=True)


def record_analysis_terminal(report: object) -> None:
    """Record a returned Report without replacing an earlier native analysis outcome."""
    if _cli_terminals.get() is not None:
        record_analysis_status(observed_analysis_status(report))


def _mark_command_failure(collector: PerformanceCollector, status: str) -> None:
    terminals = _cli_terminals.get()
    if terminals is None:
        return
    if terminals.get("_command") == "cancelled":
        status = "cancelled"
    terminals["_command"] = status
    set_cli_terminal("analysis", status, only_if_unset=True)
    try:
        collector.incomplete("command_cancelled" if status == "cancelled" else "command_failed")
    except Exception:
        pass


def record_cli_failure(status: str) -> None:
    """Retain cancellation even when the native CLI translates it to SystemExit."""
    collector = current_collector()
    if collector is not None and status in {"failed", "cancelled"}:
        _mark_command_failure(collector, status)


@contextmanager
def observe_cli_output() -> Iterator[None]:
    """Separate requested-output failure from already completed analysis/storage."""
    try:
        yield
    except BaseException as error:
        set_cli_terminal("output", _exception_status(error))
        raise
    else:
        set_cli_terminal("output", "completed")


def _write_receipt(path: Path, collector: PerformanceCollector) -> None:
    """Exclusive creation also prevents overwriting inputs or a primary report."""
    payload = json.dumps(collector.finish(), ensure_ascii=False, indent=2, allow_nan=False)
    with path.open("x", encoding="utf-8", newline="\n") as receipt:
        receipt.write(payload + "\n")


def _finish_receipt(path: Path, collector: PerformanceCollector) -> None:
    try:
        _write_receipt(path, collector)
    except Exception:
        # Never disclose paths/exception strings or mask an existing CLI failure.
        try:
            click.echo("Performance receipt was not written.", err=True)
        except Exception:
            pass


@contextmanager
def observe_cli_receipt(factory: _ObserverFactory) -> Iterator[None]:
    """Install a trusted, bounded in-process observer for receipts in this scope.

    The factory receives the actual command collector and returns an object with
    start/stop methods. No observer runs without an explicitly requested receipt.
    Benchmark helpers supply the implementation; production never imports scripts.
    """
    token = _receipt_observer_factory.set(factory)
    try:
        yield
    finally:
        _receipt_observer_factory.reset(token)


@contextmanager
def observe_cli_command(factory: _ObserverFactory) -> Iterator[None]:
    """Trusted benchmark boundary shared by instrumentation off/on commands.

    A factory receives the actual receipt collector, or None when receipts are
    disabled. Installing this observer does not activate a collector or fabricate
    a receipt. Normal CLI calls have no command observer.
    """
    token = _command_observer_factory.set(factory)
    try:
        yield
    finally:
        _command_observer_factory.reset(token)


@contextmanager
def _observe_lifetime(factory: _ObserverFactory | None, collector: PerformanceCollector | None) -> Iterator[None]:
    observer = None
    if factory is not None:
        try:
            observer = factory(collector)
            observer.start()
        except BaseException:
            if collector is not None:
                _instrumentation_failed(collector)
    try:
        yield
    finally:
        if observer is not None:
            try:
                # Stop even after partial startup, and before the receipt freezes.
                observer.stop()
            except BaseException:
                if collector is not None:
                    _instrumentation_failed(collector)


def _observe_receipt_lifetime(collector: PerformanceCollector) -> AbstractContextManager[None]:
    factory = _receipt_observer_factory.get()
    if factory is None and _command_observer_factory.get() is None:
        factory = _native_receipt_observer
    return _observe_lifetime(factory, collector)


def _native_receipt_observer(collector: PerformanceCollector | None) -> _LifetimeObserver:
    # Optional imports fail inside the same guard as observer startup.
    from bundleInspector.core.process_tree_observer import ProcessTreeSampler

    if collector is None:
        raise ValueError("receipt collector is unavailable")
    return ProcessTreeSampler(collector)


def performance_receipt_options(command: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap the entire command; an absent receipt path is a strict no-op."""

    @wraps(command)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        receipt_path = kwargs.pop("performance_receipt", None)
        mode = kwargs.pop("performance_telemetry", "summary")
        if receipt_path is None:
            factory = _command_observer_factory.get()
            if factory is None:
                return command(*args, **kwargs)
            with _observe_lifetime(factory, None):
                return command(*args, **kwargs)
        try:
            collector = PerformanceCollector(mode=mode, metadata={})
        except Exception:
            return command(*args, **kwargs)
        token = _cli_terminals.set({})
        try:
            with activate_collector(collector):
                try:
                    with (
                        _observe_lifetime(_command_observer_factory.get(), collector),
                        _observe_receipt_lifetime(collector),
                    ):
                        return command(*args, **kwargs)
                except (asyncio.CancelledError, KeyboardInterrupt):
                    _mark_command_failure(collector, "cancelled")
                    raise
                except SystemExit as error:
                    if error.code not in (None, 0):
                        _mark_command_failure(collector, "failed")
                    raise
                except BaseException:
                    _mark_command_failure(collector, "failed")
                    raise
                finally:
                    _finish_receipt(Path(receipt_path), collector)
        finally:
            _cli_terminals.reset(token)

    wrapped = click.option(
        "--performance-telemetry",
        type=click.Choice(["summary", "diagnostic"]),
        default="summary",
        show_default=True,
        help="Performance receipt detail; inactive without --performance-receipt.",
    )(wrapped)
    return click.option(
        "--performance-receipt",
        type=click.Path(path_type=Path, dir_okay=False),
        default=None,
        help="Write a separate source-free performance JSON receipt (new file only).",
    )(wrapped)
