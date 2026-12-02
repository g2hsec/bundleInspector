"""Optional slot observations never consume native payload/bootstrap budgets."""

from __future__ import annotations

import builtins
import json
import pickle
from contextlib import nullcontext
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_executor as executor
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core import performance_worker as worker
from bundleInspector.core.asset_executor import run_configured_asset_slots
from bundleInspector.core.resource_admission import ResourceCall, initialize_bounded_worker
from bundleInspector.storage.worker_transport import (
    Transport,
    TransportPolicy,
    WorkerResourceError,
    bounded_dumps,
    bounded_size,
)


def _initialize(_padding=b""):
    pass


def _bytes_result(size):
    return b"x" * size


def _small_result(value):
    return value + 1


async def _run(tmp_path, enabled, *, task, payload, ipc_kib=2048, initargs=(), initializer=_initialize):
    config = Config(
        performance={
            "execution": "isolated", "workers": 1,
            "serialized_payload_max_mib": 1, "ipc_message_kib": ipc_kib,
        },
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
    )
    collector = metrics.PerformanceCollector() if enabled else None
    with metrics.activate_collector(collector) if enabled else nullcontext():
        results = await run_configured_asset_slots(
            task, [payload], config=config, initializer=initializer, initargs=initargs,
        )
    return results[0], collector.finish() if collector else None


@pytest.mark.parametrize("over_limit", [False, True])
async def test_near_native_result_limit_is_identical_with_telemetry_off_and_on(tmp_path, over_limit):
    limit = 1024 * 1024
    size = limit + 128 if over_limit else limit - 128
    for enabled in (False, True):
        result, receipt = await _run(
            tmp_path / str(enabled), enabled, task=_bytes_result, payload=size,
        )
        if over_limit:
            assert type(result) is WorkerResourceError
            assert result.code == "asset_result_limit"
        else:
            assert type(result) is bytes
            assert len(result) == size and result == b"x" * size
        if receipt is not None:
            assert receipt["worker_observations"]["received"] == 1
            assert receipt["worker_observations"]["missing"] == 0
            assert receipt["worker_observations"]["initializer"]["count"] == 1


@pytest.mark.parametrize("over_limit", [False, True])
async def test_near_native_initializer_limit_is_identical_with_telemetry_off_and_on(tmp_path, over_limit):
    limit = 32 * 1024 - 16 * 1024
    padding = b"x" * (limit - 512)
    initial_size = bounded_size((_initialize, (padding,)), limit)
    padding += b"x" * (limit - initial_size + (16 if over_limit else -16))
    for enabled in (False, True):
        result, receipt = await _run(
            tmp_path / str(enabled), enabled, task=_small_result, payload=1,
            ipc_kib=32, initargs=(padding,),
        )
        if over_limit:
            assert type(result) is WorkerResourceError
            assert result.code == "asset_payload_limit"
        else:
            assert type(result) is int and result == 2
        if receipt is not None:
            assert receipt["worker_observations"]["received"] == int(not over_limit)
            assert receipt["worker_observations"]["missing"] == int(over_limit)


class _CountReduction:
    def __init__(self, path, label):
        self.path, self.label = path, label

    def __reduce__(self):
        with Path(self.path).open("a", encoding="utf-8") as output:
            output.write(self.label + "\n")
        return str, (self.label,)


def _counted_result(path):
    return _CountReduction(path, "result")


async def test_native_initializer_and_result_reducers_run_once_off_and_on(tmp_path):
    for enabled in (False, True):
        log = tmp_path / f"reductions-{enabled}.txt"
        result, _ = await _run(
            tmp_path / str(enabled), enabled, task=_counted_result, payload=log,
            initargs=(_CountReduction(log, "initializer"),),
        )
        assert result == "result"
        assert log.read_text(encoding="utf-8").splitlines() == ["initializer", "result"]


def _observer_fault(mode):
    def fail(*_args, **_kwargs):
        raise MemoryError("PRIVATE_OBSERVER")

    if mode == "capture":
        worker._observation_fields = fail
    elif mode == "control":
        executor._bounded_worker_observation = fail
    else:
        original = worker._observation_fields

        def oversized(*args):
            timings, incomplete, counters, execution = original(*args)
            if mode == "oversized_timings":
                timings = {"PRIVATE_PADDING": "x" * 20000}
            else:
                counters = {"PRIVATE_PADDING": {"x": "x" * 20000}}
            return timings, incomplete, counters, execution

        worker._observation_fields = oversized


def _opaque_native_result(_value):
    return worker._WorkerResult("native-value", "native-reference", {})


@pytest.mark.parametrize("mode", ["capture", "control", "oversized_details", "oversized_timings"])
async def test_missing_or_oversized_observation_preserves_opaque_native_result(tmp_path, mode):
    result, receipt = await _run(
        tmp_path, True, task=_opaque_native_result, payload=0,
        initializer=_observer_fault, initargs=(mode,), ipc_kib=32,
    )
    assert type(result) is worker._WorkerResult
    assert (result.value, result.reference, result.timings) == ("native-value", "native-reference", {})
    kept_timing = mode == "oversized_details"
    assert receipt["worker_observations"]["received"] == int(kept_timing)
    assert receipt["worker_observations"]["missing"] == int(not kept_timing)
    assert receipt["worker_execution_observations"]["missing"] == 1
    assert "incomplete_instrumentation" in receipt["invalid_reasons"] or not kept_timing
    assert "PRIVATE" not in json.dumps(receipt)


class _Signal:
    def send_bytes(self, _value):
        pass


def _direct_call(tmp_path, monkeypatch, task, payload, *, observed=True):
    policy = TransportPolicy(ipc_bytes=32 * 1024)
    transport = Transport.create(tmp_path, policy)
    owner = "a" * 32
    try:
        native = bounded_dumps((task, payload), policy.payload_bytes)
        transfer = transport.pack(native, owner, "input")
        call = ResourceCall(
            transport, owner, transfer, observe_transport=observed,
            worker_reference="hmac:" + "b" * 64 if observed else None,
        )
        monkeypatch.setattr(executor, "_child_signal", _Signal())
        reply = executor._call_in_slot(executor._invoke_prepared, call, 1)
        value = None if reply.failed else transport.unpack(reply.value, owner, "output")
        return reply, value, policy
    finally:
        transport.cleanup()


def test_output_bytes_and_inline_control_bound_are_separate(tmp_path, monkeypatch):
    original_fields = worker._observation_fields

    def large_control(*args):
        timings, incomplete, counters, _execution = original_fields(*args)
        return timings, incomplete, counters, {"test_control_padding": "x" * 7000}

    monkeypatch.setattr(worker, "_observation_fields", large_control)
    monkeypatch.setattr(executor, "_child_initializer_observation_missing", False)
    replies = []
    # The native pickle fills the existing inline allowance exactly.
    size = 16384 - len(pickle.dumps(b"x" * 512, protocol=5)) + 512
    for enabled in (False, True):
        reply, value, policy = _direct_call(
            tmp_path / str(enabled), monkeypatch, _bytes_result, size, observed=enabled,
        )
        assert not reply.failed and value == b"x" * size
        assert reply.value.size == policy.inline_bytes
        assert reply.value.inline is not None
        # Includes native inline bytes, telemetry, transport facts, and headers;
        # the existing 4 KiB ProcessPool reserve remains available.
        assert bounded_size(reply, policy.ipc_bytes - 4096) < policy.ipc_bytes - 4096
        replies.append(reply)
    assert replies[0].value.digest == replies[1].value.digest
    assert replies[0].worker_observation is None
    assert replies[1].worker_observation.execution["test_control_padding"] == "x" * 7000
    assert bounded_size(replies[1].worker_observation, 8192) <= 8192


_INITIALIZER_CALLS = []


def _count_initializer(fail=False):
    _INITIALIZER_CALLS.append("called")
    if fail:
        raise ValueError("native-initializer-failure")


def _fail_observer_import(monkeypatch):
    original = builtins.__import__

    def import_hook(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "bundleInspector.core.performance_worker" and fromlist == ("_initialize_worker",):
            raise ImportError("optional initializer observer unavailable")
        return original(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", import_hook)


def test_skipped_initializer_observation_marks_success_incomplete_without_reexecution(tmp_path, monkeypatch):
    _INITIALIZER_CALLS.clear()
    monkeypatch.setattr(executor.os, "dup2", lambda *_args: None)
    monkeypatch.setattr(worker, "_initializer_pending", False)
    monkeypatch.setattr(executor, "_child_initializer_observation_missing", False)
    with monkeypatch.context() as imports:
        _fail_observer_import(imports)
        executor._initialize_slot(
            _Signal(), initialize_bounded_worker,
            (pickle.dumps((_count_initializer, ()), protocol=5), True),
        )
    assert _INITIALIZER_CALLS == ["called"] and executor._child_ready is True
    reply, value, _policy = _direct_call(tmp_path, monkeypatch, _small_result, 1)
    assert value == 2 and reply.worker_observation.incomplete is True
    collector = metrics.PerformanceCollector()
    worker.WorkerObserver(collector).native_result(value, reply.worker_observation, "hmac:" + "b" * 64)
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert receipt["worker_observations"]["initializer"] is None
    assert _INITIALIZER_CALLS == ["called"]


def test_skipped_initializer_observation_never_retries_or_masks_native_error(monkeypatch):
    _INITIALIZER_CALLS.clear()
    _fail_observer_import(monkeypatch)
    with pytest.raises(ValueError, match="native-initializer-failure"):
        initialize_bounded_worker(pickle.dumps((_count_initializer, (True,)), protocol=5), True)
    assert _INITIALIZER_CALLS == ["called"]
