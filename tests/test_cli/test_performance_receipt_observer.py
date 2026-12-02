"""Benchmark observers must share the actual CLI receipt lifetime."""

from __future__ import annotations

import asyncio
import json

import pytest

from bundleInspector.core import performance_cli
from bundleInspector.core.performance_metrics import current_collector


class _Observer:
    def __init__(self, collector, events):
        self.collector = collector
        self.events = events

    def start(self):
        assert current_collector() is self.collector
        self.events.append("start")
        self.collector.memory_sample(101, process_count=1)

    def stop(self):
        assert current_collector() is self.collector
        self.events.append("stop")
        self.collector.memory_sample(202, process_count=2)


def test_observer_wraps_command_and_stops_before_receipt_freezes(tmp_path):
    events = []
    receipt_path = tmp_path / "receipt.json"
    sentinel = object()

    @performance_cli.performance_receipt_options
    def command():
        events.append("command")
        assert not receipt_path.exists()
        return sentinel

    with performance_cli.observe_cli_receipt(lambda c: _Observer(c, events)):
        assert command(performance_receipt=receipt_path) is sentinel

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert events == ["start", "command", "stop"]
    memory = receipt["memory"]
    assert memory["sample_count"] == 2
    assert memory["peak_process_tree_rss_bytes"] == 202
    assert receipt["started_monotonic_ns"] <= memory["first_sample_ns"]
    assert memory["last_sample_ns"] <= receipt["ended_monotonic_ns"]
    assert "memory_unobserved" not in receipt["invalid_reasons"]
    assert memory["cap_bytes"] is None
    assert "memory_cap_unobserved" in receipt["invalid_reasons"]
    assert receipt["valid"] is False
    assert current_collector() is None


@pytest.mark.parametrize(
    "error",
    (RuntimeError("PRIVATE_NATIVE"), KeyboardInterrupt(), asyncio.CancelledError(), SystemExit(7)),
)
def test_observer_cleanup_preserves_native_exception_identity(tmp_path, error):
    events = []
    receipt_path = tmp_path / "receipt.json"

    @performance_cli.performance_receipt_options
    def command():
        events.append("command")
        raise error

    with performance_cli.observe_cli_receipt(lambda c: _Observer(c, events)):
        with pytest.raises(type(error)) as caught:
            command(performance_receipt=receipt_path)
    assert caught.value is error
    assert events == ["start", "command", "stop"]
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["memory"]["sample_count"] == 2
    expected = "cancelled" if isinstance(error, (KeyboardInterrupt, asyncio.CancelledError)) else "failed"
    assert receipt["terminal"]["analysis"] == expected
    assert "PRIVATE_NATIVE" not in receipt_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("stage", ("factory", "start", "stop"))
@pytest.mark.parametrize("native_fails", (False, True))
def test_observer_fault_is_incomplete_without_changing_native_result(
    tmp_path, stage, native_fails,
):
    events = []
    native_error = RuntimeError("PRIVATE_NATIVE")
    receipt_path = tmp_path / "receipt.json"
    sentinel = object()

    class FailingObserver(_Observer):
        def start(self):
            if stage == "start":
                events.append("start")
                raise KeyboardInterrupt("PRIVATE_START")
            return super().start()

        def stop(self):
            events.append("stop")
            if stage == "stop":
                raise RuntimeError("PRIVATE_STOP")

    def factory(collector):
        if stage == "factory":
            raise RuntimeError("PRIVATE_FACTORY")
        return FailingObserver(collector, events)

    @performance_cli.performance_receipt_options
    def command():
        events.append("command")
        if native_fails:
            raise native_error
        return sentinel

    with performance_cli.observe_cli_receipt(factory):
        if native_fails:
            with pytest.raises(RuntimeError) as caught:
                command(performance_receipt=receipt_path)
            assert caught.value is native_error
        else:
            assert command(performance_receipt=receipt_path) is sentinel
    assert events.count("command") == 1
    assert events.count("stop") == (0 if stage == "factory" else 1)
    payload = receipt_path.read_text(encoding="utf-8")
    receipt = json.loads(payload)
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert receipt["valid"] is False
    assert "PRIVATE_" not in payload


def test_absent_receipt_does_not_construct_observer_and_context_does_not_leak(tmp_path):
    events = []

    @performance_cli.performance_receipt_options
    def command():
        return "native"

    with performance_cli.observe_cli_receipt(lambda c: _Observer(c, events)):
        assert command() == "native"
    assert events == []
    path = tmp_path / "plain.json"
    assert command(performance_receipt=path) == "native"
    assert events == []
    receipt = json.loads(path.read_text(encoding="utf-8"))
    assert receipt["memory"]["sample_count"] > 0
    assert "memory_unobserved" not in receipt["invalid_reasons"]


def test_nested_observer_scopes_restore_the_previous_factory(tmp_path):
    outer = []
    inner = []
    command = performance_cli.performance_receipt_options(lambda: None)
    with performance_cli.observe_cli_receipt(lambda c: _Observer(c, outer)):
        command(performance_receipt=tmp_path / "first.json")
        with performance_cli.observe_cli_receipt(lambda c: _Observer(c, inner)):
            command(performance_receipt=tmp_path / "second.json")
        command(performance_receipt=tmp_path / "third.json")
    assert outer == ["start", "stop", "start", "stop"]
    assert inner == ["start", "stop"]


def test_observer_stops_even_when_receipt_cannot_be_written(tmp_path):
    path = tmp_path / "existing.json"
    path.write_bytes(b"original")
    events = []
    command = performance_cli.performance_receipt_options(lambda: None)
    with performance_cli.observe_cli_receipt(lambda c: _Observer(c, events)):
        command(performance_receipt=path)
    assert events == ["start", "stop"]
    assert path.read_bytes() == b"original"
