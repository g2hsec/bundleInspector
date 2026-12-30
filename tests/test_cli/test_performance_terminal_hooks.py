"""Native collection/publication outcomes stay distinct from caller failures."""

from __future__ import annotations

import asyncio
import builtins
import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from bundleInspector.core import performance_cli as hooks
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from tests.fixtures.runtime_traits import originally_raised


class _Iterator:
    def __init__(self, values=(), error=None):
        self.values = iter(values)
        self.error = error
        self.iter_calls = self.next_calls = self.close_calls = 0

    def __aiter__(self):
        self.iter_calls += 1
        return self

    async def __anext__(self):
        self.next_calls += 1
        try:
            return next(self.values)
        except StopIteration:
            if self.error is not None:
                raise self.error from None
            raise StopAsyncIteration from None

    async def aclose(self):
        self.close_calls += 1


def _run(flow, collector=None):
    collector = collector or PerformanceCollector()
    with activate_collector(collector):
        result = asyncio.run(hooks.observe_local_analysis(flow)())
    return result, collector.finish()


def _failure(flow, error):
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(type(error)) as caught:
        asyncio.run(hooks.observe_local_analysis(flow)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert "private-native-error" not in json.dumps(receipt)
    return receipt


@pytest.mark.parametrize("degraded", [False, True])
def test_collection_exhaustion_has_completed_spans_and_observed_terminal(degraded):
    iterator = _Iterator([object(), object()])

    async def native():
        observed = hooks.observe_local_collection(iterator, lambda: degraded)
        values = [value async for value in observed]
        assert len(values) == 2
        assert not hasattr(observed, "aclose")
        assert iterator.close_calls == 0
        await iterator.aclose()  # Only the native caller owns cleanup.

    _, receipt = _run(native)
    assert receipt["terminal"]["collection"] == ("partial" if degraded else "completed")
    assert receipt["phases"]["collect"]["count"] == 3
    assert receipt["phases"]["collect"]["completed"] == 3
    assert receipt["phases"]["collect"]["failed"] == 0
    assert iterator.iter_calls == 1
    assert iterator.close_calls == 1


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("private-native-error"), "failed"),
        (asyncio.CancelledError("private-native-error"), "cancelled"),
        (KeyboardInterrupt("private-native-error"), "cancelled"),
    ],
)
def test_native_iterator_error_preserves_exact_exception(error, status):
    iterator = _Iterator(error=error)

    async def native():
        async for _value in hooks.observe_local_collection(iterator, lambda: False):
            pytest.fail("unexpected value")

    receipt = _failure(native, error)
    assert receipt["terminal"]["collection"] == status
    assert receipt["phases"]["collect"][status] == 1
    assert iterator.close_calls == 0


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("private-native-error"), "partial"),
        (asyncio.CancelledError("private-native-error"), "cancelled"),
    ],
)
def test_consumer_abort_is_not_a_native_iterator_failure(error, status):
    iterator = _Iterator([object(), object()])

    async def native():
        async for _value in hooks.observe_local_collection(iterator, lambda: False):
            raise error

    receipt = _failure(native, error)
    assert receipt["terminal"]["collection"] == status
    assert receipt["phases"]["collect"]["completed"] == 1
    assert receipt["phases"]["collect"]["failed"] == 0
    assert iterator.close_calls == 0


def test_collection_span_excludes_consumer_and_diagnostic_callback(monkeypatch):
    active = []
    spans = []

    @contextmanager
    def span(phase, *, component):
        assert not active
        active.append((phase, component))
        spans.append((phase, component))
        try:
            yield
        finally:
            active.clear()

    class CheckedIterator(_Iterator):
        async def __anext__(self):
            assert active == [("collect", "local_collection")]
            return await super().__anext__()

    def diagnostics():
        assert not active
        return False

    monkeypatch.setattr(hooks, "measured_span", span)

    async def native():
        async for _value in hooks.observe_local_collection(CheckedIterator([1, 2]), diagnostics):
            assert not active

    _run(native)
    assert spans == [("collect", "local_collection")] * 3


def test_diagnostic_callback_failure_is_incomplete_not_a_native_error():
    def diagnostics():
        raise RuntimeError("private-diagnostic-error")

    async def native():
        async for _value in hooks.observe_local_collection(_Iterator(), diagnostics):
            pytest.fail("unexpected value")
        return "native-result"

    result, receipt = _run(native)
    assert result == "native-result"
    assert receipt["terminal"]["collection"] == "partial"
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-diagnostic-error" not in json.dumps(receipt)


def test_disabled_collection_is_original_and_publication_does_not_measure(monkeypatch):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("disabled instrumentation was called")

    monkeypatch.setattr(hooks, "measured_span", unexpected)
    iterator = object()
    assert hooks.observe_local_collection(iterator, unexpected) is iterator
    with hooks.observe_local_publication():
        hooks.record_local_terminal("publication", "completed")
    with activate_collector(PerformanceCollector()):
        assert hooks.observe_local_collection(iterator, unexpected) is iterator
        with hooks.observe_local_publication():
            pass


def test_disabled_publication_result_does_not_inspect_or_import(monkeypatch):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "bundleInspector.core.report_finalizer":
            raise AssertionError("disabled validator import")
        return original_import(name, *args, **kwargs)

    class PoisonReport:
        def __getattribute__(self, name):
            raise AssertionError("disabled report inspection")

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    report = PoisonReport()
    hooks.record_local_publication_result(report, stored=True, canonical_eligible=True)
    with activate_collector(PerformanceCollector()):
        hooks.record_local_publication_result(report, stored=True, canonical_eligible=True)


@pytest.mark.parametrize(
    ("stored", "eligible", "canonical", "expected", "validator_calls"),
    [
        (True, True, True, "completed", 1),
        (True, True, False, "partial", 1),
        (True, False, True, "partial", 0),
        (False, True, True, "failed", 0),
    ],
)
def test_publication_result_uses_native_canonical_check_only_when_needed(
    monkeypatch, stored, eligible, canonical, expected, validator_calls
):
    from bundleInspector.core import report_finalizer

    report = object()
    inspected = []

    def is_canonical(candidate):
        assert candidate is report
        inspected.append(candidate)
        return canonical

    monkeypatch.setattr(report_finalizer, "is_canonical_report", is_canonical)

    async def native():
        with hooks.observe_local_publication():
            hooks.record_local_publication_result(
                report, stored=stored, canonical_eligible=eligible
            )
        return report

    result, receipt = _run(native)
    assert result is report
    assert receipt["terminal"]["publication"] == expected
    assert len(inspected) == validator_calls


def test_publication_result_validation_failure_preserves_native_result(monkeypatch):
    from bundleInspector.core import report_finalizer

    def fail(_report):
        raise RuntimeError("private-validation-error")

    monkeypatch.setattr(report_finalizer, "is_canonical_report", fail)
    report = object()

    async def native():
        with hooks.observe_local_publication():
            hooks.record_local_publication_result(report, stored=True, canonical_eligible=True)
        return report

    result, receipt = _run(native)
    assert result is report
    assert receipt["terminal"]["publication"] == "failed"
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-validation-error" not in json.dumps(receipt)


def test_pending_repair_failure_can_be_replaced_before_single_flush(monkeypatch):
    collector = PerformanceCollector()
    emitted = []
    terminal = collector.terminal

    def observe_terminal(axis, status):
        emitted.append((axis, status))
        terminal(axis, status)

    monkeypatch.setattr(collector, "terminal", observe_terminal)
    terminals = {}
    token = hooks._cli_terminals.set(terminals)

    async def native():
        error = ValueError("discarded resume repair")
        with pytest.raises(ValueError) as caught, hooks.observe_local_publication(start=False):
            hooks.record_local_terminal("publication", "started")
            raise error
        assert originally_raised(caught.value) is error
        assert hooks._local_observation.get().axis_outcomes["publication"] == "failed"
        assert emitted == []
        with hooks.observe_local_publication():
            hooks.record_local_terminal("publication", "completed")
        assert emitted == []

    try:
        _, receipt = _run(native, collector)
    finally:
        hooks._cli_terminals.reset(token)
    assert emitted == [("publication", "completed")]
    assert terminals == {"publication": "completed"}
    assert receipt["terminal"]["publication"] == "completed"
    assert "conflicting_terminal" not in receipt["invalid_reasons"]


@pytest.mark.parametrize(
    ("start", "explicit", "expected"),
    [(False, None, None), (False, "not_started", "not_started"), (True, None, "failed")],
)
def test_publication_never_infers_success_from_normal_return(start, explicit, expected):
    async def native():
        with hooks.observe_local_publication(start=start):
            if explicit is not None:
                hooks.record_local_terminal("publication", explicit, only_if_unset=True)

    _, receipt = _run(native)
    assert receipt["terminal"]["publication"] == expected
    if start:
        assert "incomplete_instrumentation" in receipt["invalid_reasons"]


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("private-native-error"), "failed"),
        (asyncio.CancelledError("private-native-error"), "cancelled"),
        (KeyboardInterrupt("private-native-error"), "cancelled"),
    ],
)
def test_publication_exception_preserves_exact_native_outcome(error, status):
    async def native():
        with hooks.observe_local_publication():
            raise error

    receipt = _failure(native, error)
    assert receipt["terminal"]["publication"] == status


def test_unattempted_resume_exception_does_not_invent_publication_failure():
    error = ValueError("private-native-error")

    async def native():
        with hooks.observe_local_publication(start=False):
            raise error

    receipt = _failure(native, error)
    assert receipt["terminal"]["publication"] is None


def test_only_if_unset_does_not_overwrite_an_attempt():
    async def native():
        hooks.record_local_terminal("collection", "started")
        hooks.record_local_terminal("collection", "not_started", only_if_unset=True)
        assert hooks._local_observation.get().axis_outcomes["collection"] == "started"
        hooks.record_local_terminal("collection", "completed")
        hooks.record_local_terminal("collection", "not_started", only_if_unset=True)

    _, receipt = _run(native)
    assert receipt["terminal"]["collection"] == "completed"


def test_explicit_collection_and_publication_success_survive_later_failure():
    error = ValueError("private-native-error")

    async def native():
        async for _value in hooks.observe_local_collection(_Iterator(), lambda: False):
            pass
        with hooks.observe_local_publication():
            hooks.record_local_terminal("publication", "completed")
            raise error

    receipt = _failure(native, error)
    assert receipt["terminal"]["collection"] == "completed"
    assert receipt["terminal"]["publication"] == "completed"


def test_analysis_snapshot_is_not_rewritten_by_postpublication_marker():
    report = SimpleNamespace(completeness=SimpleNamespace(status="complete"))
    token = hooks._cli_terminals.set({})

    async def native():
        captured = hooks.observed_analysis_status(report)
        assert captured == "completed"
        hooks.record_analysis_status(captured)
        report.completeness.status = "partial"
        hooks.record_analysis_terminal(report)

    try:
        _, receipt = _run(native)
    finally:
        hooks._cli_terminals.reset(token)
    assert receipt["terminal"]["analysis"] == "completed"
    assert "conflicting_terminal" not in receipt["invalid_reasons"]


def test_disabled_analysis_snapshot_does_not_inspect_report():
    class Unreadable:
        @property
        def completeness(self):
            raise AssertionError("disabled report inspection")

    assert hooks.observed_analysis_status(Unreadable()) is None


def test_span_failure_does_not_replace_native_exception(monkeypatch):
    collector = PerformanceCollector()
    error = ValueError("private-native-error")

    def fail_end(*_args, **_kwargs):
        raise RuntimeError("private-telemetry-error")

    monkeypatch.setattr(collector, "end_span", fail_end)

    async def native():
        with hooks.observe_local_publication():
            raise error

    with activate_collector(collector), pytest.raises(ValueError) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert receipt["terminal"]["publication"] == "failed"
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-telemetry-error" not in json.dumps(receipt)
