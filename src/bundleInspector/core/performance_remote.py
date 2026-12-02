"""Optional remote pipeline observations; native outcomes remain authoritative."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from typing import TYPE_CHECKING, Concatenate, ParamSpec, TypeVar

from bundleInspector.core.informational_events import is_informational_event
from bundleInspector.core.performance_cli import (
    _cli_terminals,
    _exception_status,
    _instrumentation_failed,
    _observed_local_span,
    bind_local_identity,
    observed_analysis_status,
    record_local_checkpoint,
)
from bundleInspector.core.performance_metrics import PerformanceCollector, current_collector

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.core.orchestrator import Orchestrator
    from bundleInspector.storage.models import JSAsset, Report

_P = ParamSpec("_P")
_T = TypeVar("_T")
_Owner = TypeVar("_Owner")


class _RemoteObservation:
    def __init__(self, collector: PerformanceCollector) -> None:
        self.collector = collector
        self.terminals = {"collection": "not_started", "publication": "not_started"}
        self.pending: dict[int, int | None] = {}


_remote_observation: ContextVar[_RemoteObservation | None] = ContextVar("performance_remote_observation", default=None)


def remote_terminal(axis: str, status: str) -> None:
    state = _remote_observation.get()
    if state is not None:
        state.terminals[axis] = status


def remote_asset(asset: JSAsset, status: str, *, incomplete_events: Iterable[object] = ()) -> None:
    """Count parent analysis results once; child receipts exclude asset counters."""
    state = _remote_observation.get()
    if state is None:
        return
    try:
        if status == "completed" and any(
            isinstance(batch, list)
            and any(isinstance(event, dict) and not is_informational_event(event) for event in batch)
            for batch in incomplete_events
        ):
            status = "partial"
        identity = id(asset)
        if status == "admitted":
            if identity in state.pending:
                return
            if len(state.pending) >= 100_000:
                _instrumentation_failed(state.collector)
                return
            size = asset.size if type(asset.size) is int and asset.size >= 0 else None
            state.pending[identity] = size
        elif identity in state.pending:
            size = state.pending.pop(identity)
        else:
            return
        state.collector.work("asset", status, bytes_count=size)
    except BaseException:
        _instrumentation_failed(state.collector)


def remote_analysis(report: object) -> None:
    status = observed_analysis_status(report)
    state = _remote_observation.get()
    if state is not None and status is not None:
        state.terminals.setdefault("analysis", status)


def remote_collection_complete(owner: Orchestrator, assets: Iterable[JSAsset]) -> None:
    state = _remote_observation.get()
    if state is None:
        return
    try:
        completeness = owner._build_completeness()
        incomplete = any(issue.stage in {"crawl", "download"} for issue in completeness.issues)
        if state.terminals["collection"] == "started":
            remote_terminal("collection", "partial" if incomplete else "completed")
        rows = sorted(hashlib.sha256(json.dumps(
            [asset.content_hash, asset.size, asset.url, asset.language_hint, asset.sourcemap_hash],
            ensure_ascii=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest() for asset in assets)
        state.collector.bind_metadata({
            "workload_manifest_digest": hashlib.sha256(
                json.dumps(rows, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
        })
    except BaseException:
        _instrumentation_failed(state.collector)


@contextmanager
def remote_checkpoint(generation: int | None) -> Iterator[None]:
    """A failed or cancelled durable write never advances the observed generation."""
    if current_collector() is None:
        yield
        return
    with _observed_local_span("checkpoint", component="checkpoint"):
        yield
    record_local_checkpoint(generation)


def observe_remote_publication(
    function: Callable[Concatenate[_Owner, Report, _P], Awaitable[_T]],
) -> Callable[Concatenate[_Owner, Report, _P], Awaitable[_T]]:
    @wraps(function)
    async def observed(self: _Owner, report: Report, *args: _P.args, **kwargs: _P.kwargs) -> _T:
        state = _remote_observation.get()
        if state is None:
            return await function(self, report, *args, **kwargs)
        remote_terminal("publication", "started")
        try:
            result = await function(self, report, *args, **kwargs)
        except BaseException as error:
            remote_terminal("publication", _exception_status(error))
            raise
        remote_publication_result(report, result)
        return result

    return observed


def remote_publication_result(report: Report, stored: object) -> None:
    state = _remote_observation.get()
    if state is None:
        return
    try:
        from bundleInspector.core.report_finalizer import is_canonical_report

        status = "failed" if not stored else "completed" if is_canonical_report(report) else "partial"
        remote_terminal("publication", status)
    except BaseException:
        _instrumentation_failed(state.collector)


def observe_remote_run(function: Callable[_P, Awaitable[_T]]) -> Callable[_P, Awaitable[_T]]:
    """Share one observation across the public scan wrapper and its orchestrator."""
    @wraps(function)
    async def observed(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        collector = current_collector()
        if collector is None:
            return await function(*args, **kwargs)
        if _remote_observation.get() is not None:
            return await function(*args, **kwargs)
        state = _RemoteObservation(collector)
        token = _remote_observation.set(state)
        status = "completed"
        try:
            result = await function(*args, **kwargs)
            remote_analysis(result)
            return result
        except BaseException as error:
            status = _exception_status(error)
            raise
        finally:
            state.terminals.setdefault("analysis", status)
            try:
                for size in state.pending.values():
                    try:
                        state.collector.work(
                            "asset", status if status != "completed" else "partial", bytes_count=size,
                        )
                    except BaseException:
                        _instrumentation_failed(collector)
                state.pending.clear()
                for axis, outcome in state.terminals.items():
                    if outcome == "started":
                        outcome = (
                            "partial" if axis == "collection" and status != "cancelled"
                            else status if status != "completed" else "partial"
                        )
                    try:
                        collector.terminal(axis, outcome)
                        terminals = _cli_terminals.get()
                        if terminals is not None:
                            terminals[axis] = outcome
                    except BaseException:
                        _instrumentation_failed(collector)
            finally:
                _remote_observation.reset(token)

    return observed


def bind_remote_identity(config: Config, urls: Sequence[str]) -> None:
    collector = current_collector()
    if collector is None:
        return
    try:
        from bundleInspector.core.resume_policy import build_remote_resume_signature

        identity = hashlib.sha256(json.dumps(
            [build_remote_resume_signature(config), urls], separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        bind_local_identity(config, identity, mode="remote")
    except BaseException:
        _instrumentation_failed(collector)
