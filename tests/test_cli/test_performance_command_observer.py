"""An off/on benchmark observer must not turn application telemetry on."""

import asyncio
import json

import pytest

from bundleInspector.core import performance_cli
from bundleInspector.core.performance_metrics import current_collector


@pytest.mark.parametrize("receipt_enabled", [False, True])
def test_command_observer_uses_same_boundary_without_activating_off_telemetry(tmp_path, receipt_enabled):
    events, collectors = [], []
    path = tmp_path / "receipt.json"
    expected_active = receipt_enabled

    class Observer:
        def start(self):
            events.append("start")

        def stop(self):
            assert not path.exists()
            events.append("stop")

    def factory(collector):
        assert collector is current_collector()
        collectors.append(collector)
        return Observer()

    @performance_cli.performance_receipt_options
    def command():
        events.append("command")
        assert (current_collector() is not None) is expected_active
        return "native"

    with performance_cli.observe_cli_command(factory):
        assert command(performance_receipt=path if receipt_enabled else None) == "native"
    assert events == ["start", "command", "stop"]
    assert (collectors[0] is not None) is receipt_enabled
    assert path.exists() is receipt_enabled
    assert current_collector() is None
    expected_active = False
    assert command() == "native"
    assert events == ["start", "command", "stop", "command"]


@pytest.mark.parametrize("receipt_enabled", [False, True])
@pytest.mark.parametrize("stage", ["factory", "start", "stop"])
@pytest.mark.parametrize("native_fails", [False, True])
def test_command_observer_failure_preserves_native_result(tmp_path, receipt_enabled, stage, native_fails):
    path = tmp_path / "receipt.json"
    error = asyncio.CancelledError("PRIVATE_NATIVE")
    calls = []

    class Observer:
        def start(self):
            if stage == "start":
                raise RuntimeError("PRIVATE_START")

        def stop(self):
            calls.append("stop")
            if stage == "stop":
                raise KeyboardInterrupt("PRIVATE_STOP")

    def factory(_collector):
        if stage == "factory":
            raise RuntimeError("PRIVATE_FACTORY")
        return Observer()

    @performance_cli.performance_receipt_options
    def command():
        calls.append("command")
        if native_fails:
            raise error
        return "native"

    with performance_cli.observe_cli_command(factory):
        if native_fails:
            with pytest.raises(asyncio.CancelledError) as caught:
                command(performance_receipt=path if receipt_enabled else None)
            assert caught.value is error
        else:
            assert command(performance_receipt=path if receipt_enabled else None) == "native"
    assert calls.count("command") == 1
    assert calls.count("stop") == (0 if stage == "factory" else 1)
    if receipt_enabled:
        payload = path.read_text(encoding="utf-8")
        assert "incomplete_instrumentation" in json.loads(payload)["invalid_reasons"]
        assert "PRIVATE_" not in payload
    else:
        assert not path.exists()


def test_nested_command_observer_restores_outer_scope():
    events = []

    class Observer:
        def __init__(self, label):
            self.label = label

        def start(self):
            events.append(self.label)

        def stop(self):
            pass

    command = performance_cli.performance_receipt_options(lambda: None)
    with performance_cli.observe_cli_command(lambda _: Observer("outer")):
        command()
        with performance_cli.observe_cli_command(lambda _: Observer("inner")):
            command()
        command()
    command()
    assert events == ["outer", "inner", "outer"]
