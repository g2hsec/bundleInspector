"""Inner optional consumers preserve native iteration, publication and failures."""
from __future__ import annotations

import asyncio

import pytest

from bundleInspector.core import performance_cli as hooks
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from tests.fixtures.runtime_traits import originally_raised


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("outcome", ["value", "error", "cancelled"])
def test_collection_wrapper_allocation_failure_preserves_native_lifetime(monkeypatch, enabled, outcome):
    collector = PerformanceCollector()
    value = object()
    native_error = (
        ValueError("native") if outcome == "error"
        else asyncio.CancelledError("native") if outcome == "cancelled" else None
    )
    calls = []

    def failed_wrapper(*args, **kwargs):
        calls.append("observer")
        raise MemoryError("optional allocation")

    monkeypatch.setattr(hooks, "_ObservedLocalCollection", failed_wrapper)

    async def values():
        try:
            calls.append("iterate")
            if native_error is not None:
                raise native_error
            yield value
        finally:
            calls.append("close")

    async def native():
        iterator = values()
        try:
            rows = [item async for item in hooks.observe_local_collection(iterator, lambda: False)]
            assert rows == [value]
            return value
        finally:
            await iterator.aclose()

    with activate_collector(collector if enabled else None):
        if native_error is None:
            assert asyncio.run(hooks.observe_local_analysis(native)()) is value
        else:
            with pytest.raises(type(native_error)) as caught:
                asyncio.run(hooks.observe_local_analysis(native)())
            assert originally_raised(caught.value) is native_error
            assert native_error.__context__ is None
    assert calls == (["observer"] if enabled else []) + ["iterate", "close"]
    assert ("incomplete_instrumentation" in collector.finish()["invalid_reasons"]) is enabled


@pytest.mark.parametrize("axis, fault", [
    ("collection", "started"), ("collection", "terminal"),
    ("publication", "terminal"), ("publication", "read"),
])
@pytest.mark.parametrize("cancelled", [False, True])
def test_terminal_bookkeeping_failure_preserves_exact_native_exception(
    monkeypatch, axis, fault, cancelled,
):
    collector = PerformanceCollector()
    error = asyncio.CancelledError("native") if cancelled else ValueError("native")
    original_state = hooks._LocalObservation
    observer_faults = []
    calls = []

    class BrokenTerminals(dict):
        def __setitem__(self, name, status):
            if (fault == "started" and status == "started") or (
                fault == "terminal" and status in {"failed", "cancelled"}
            ):
                observer_faults.append("write")
                raise MemoryError("optional terminal")
            super().__setitem__(name, status)

        def get(self, *args):
            if fault == "read":
                observer_faults.append("read")
                raise MemoryError("optional terminal read")
            return super().get(*args)

    def state(collector):
        result = original_state(collector)
        result.axis_outcomes = BrokenTerminals()
        return result

    monkeypatch.setattr(hooks, "_LocalObservation", state)

    async def values():
        calls.append("native")
        raise error
        yield

    async def native():
        if axis == "collection":
            iterator = values()
            try:
                async for _ in hooks.observe_local_collection(iterator, lambda: False):
                    pass
            finally:
                await iterator.aclose()
        else:
            with hooks.observe_local_publication():
                calls.append("native")
                raise error

    with activate_collector(collector), pytest.raises(type(error)) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error and error.__context__ is None
    assert calls == ["native"] and observer_faults
    assert "incomplete_instrumentation" in collector.finish()["invalid_reasons"]


def test_exhaustion_identity_survives_terminal_write_failure(monkeypatch):
    collector = PerformanceCollector()
    exhausted = StopAsyncIteration("native exhaustion")
    original_state = hooks._LocalObservation

    class BrokenTerminals(dict):
        def __setitem__(self, name, status):
            if status == "completed":
                raise MemoryError("optional terminal")
            super().__setitem__(name, status)

    def state(collector):
        result = original_state(collector)
        result.axis_outcomes = BrokenTerminals()
        return result

    class Iterator:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise exhausted

    monkeypatch.setattr(hooks, "_LocalObservation", state)

    async def native():
        iterator = hooks.observe_local_collection(Iterator(), lambda: False).__aiter__()
        with pytest.raises(StopAsyncIteration) as caught:
            await iterator.__anext__()
        assert caught.value is exhausted and exhausted.__context__ is None

    with activate_collector(collector):
        asyncio.run(hooks.observe_local_analysis(native)())
    assert "incomplete_instrumentation" in collector.finish()["invalid_reasons"]


def test_inner_context_lookup_failure_returns_original_iterator(monkeypatch):
    collector = PerformanceCollector()
    context = hooks._local_observation
    sentinel = object()

    class Context:
        def get(self):
            raise MemoryError("optional context")

    with activate_collector(collector):
        token = context.set(hooks._LocalObservation(collector))
        try:
            monkeypatch.setattr(hooks, "_local_observation", Context())
            assert hooks.observe_local_collection(sentinel, lambda: False) is sentinel
            with hooks.observe_local_publication():
                pass
        finally:
            context.reset(token)
    assert "incomplete_instrumentation" in collector.finish()["invalid_reasons"]
