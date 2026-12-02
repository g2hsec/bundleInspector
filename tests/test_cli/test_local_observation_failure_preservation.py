"""Optional observer failures preserve one native call and its exact outcome."""

from __future__ import annotations

import asyncio

import pytest

from bundleInspector.core import performance_cli as hooks
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector


class _ObserverFault(BaseException):
    pass


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("native_fails", [False, True])
@pytest.mark.parametrize("fault", [
    "none", "state_allocation", "context_get", "context_set", "context_set_after",
    "initial_counter", "close_snapshot", "close_hook", "context_reset",
])
def test_local_observer_fault_preserves_native_outcome_and_context(
    monkeypatch, enabled, native_fails, fault,
):
    _exercise(monkeypatch, enabled, ValueError("native-failure") if native_fails else None, fault)


@pytest.mark.parametrize("fault", ["state_allocation", "close_snapshot", "context_reset"])
def test_cancellation_identity_survives_observer_fault(monkeypatch, fault):
    _exercise(monkeypatch, True, asyncio.CancelledError("native-cancellation"), fault)


def _exercise(monkeypatch, enabled, native_error, fault):
    collector = PerformanceCollector()
    context = hooks._local_observation
    native_value = object()
    prior_state = object()
    calls = []
    faults = []

    def fail(*args, **kwargs):
        faults.append(fault)
        if fault == "initial_counter":
            raise _ObserverFault("observer-only-base-exception")
        raise MemoryError("observer-only-allocation-failure")

    class ContextProxy:
        def get(self):
            if fault == "context_get":
                fail()
            return context.get()

        def set(self, value):
            if fault == "context_set" and value is not prior_state:
                fail()
            if fault == "context_set_after" and value is not prior_state:
                context.set(value)
                fail()
            return context.set(value)

        def reset(self, token):
            if fault == "context_reset":
                fail()
            return context.reset(token)

    if fault == "state_allocation":
        monkeypatch.setattr(hooks, "_LocalObservation", fail)
    elif fault in {"context_get", "context_set", "context_set_after", "context_reset"}:
        monkeypatch.setattr(hooks, "_local_observation", ContextProxy())
    elif fault == "initial_counter":
        monkeypatch.setattr(collector, "work", fail)
    elif fault == "close_snapshot":
        monkeypatch.setattr(hooks, "tuple", fail, raising=False)
    elif fault == "close_hook":
        monkeypatch.setattr(hooks, "_close_local_observation", fail)

    async def native():
        calls.append("native")
        if native_error is not None:
            raise native_error
        return native_value

    async def exercise_in_same_context():
        outer_token = context.set(prior_state)
        try:
            observed = hooks.observe_local_analysis(native)
            returned = caught = None
            with activate_collector(collector if enabled else None):
                try:
                    returned = await observed()
                except BaseException as error:
                    caught = error
                # Check inside this task: asyncio.run restoring its caller's context
                # alone would hide a decorator that leaks the temporary state.
                assert context.get() is prior_state
            assert calls == ["native"]
            if native_error is None:
                assert caught is None
                assert returned is native_value
            else:
                assert caught is native_error
                assert caught.__context__ is None
        finally:
            context.reset(outer_token)

    asyncio.run(exercise_in_same_context())
    receipt = collector.finish()
    if enabled and fault != "none":
        assert faults == [fault]
        assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    else:
        assert faults == []
        assert "incomplete_instrumentation" not in receipt["invalid_reasons"]
