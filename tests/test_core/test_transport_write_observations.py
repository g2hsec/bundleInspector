"""Actual local transport writes and failure accounting; no performance measurements."""

import asyncio
import json
import threading
from dataclasses import replace

import pytest

from bundleInspector.core import asset_executor as executor
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core.resource_admission import AdmissionPolicy, ResourceCall, SlotResources
from bundleInspector.storage import worker_transport as transport
from bundleInspector.storage.atomic import AtomicCommitError

OWNER = "a" * 32


def channel(tmp_path):
    return transport.Transport.create(tmp_path, transport.TransportPolicy(
        ipc_bytes=32768, payload_bytes=65536, chunk_bytes=8192,
        free_reserve_bytes=0, free_reserve_fraction=0,
    ))


def write_row(summary, direction="input"):
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        metrics.record_transport_write_observation(direction, summary)
    return collector.finish()


@pytest.mark.parametrize("size", [100, 20000])
def test_published_bytes_are_observed_ciphertext_lengths_and_inline_is_separate(tmp_path, size):
    pipe = channel(tmp_path)
    raw = transport.bounded_dumps(b"PRIVATE_INPUT" * size, 65536) if size == 100 else (
        transport.bounded_dumps(b"x" * size, 65536)
    )
    with transport.capture_transport_writes(OWNER, "input", enabled=True) as capture:
        reference = pipe.pack(raw, OWNER, "input")
    receipt = write_row(capture.snapshot())
    (row,) = receipt["transport_write_observations"]
    assert row["complete"] is True
    assert row["attempts"] == row["observed_attempts"] == row["packs_completed"] == 1
    assert row["serialized_payload_bytes"] == len(raw)
    assert row["encrypted_published_bytes"] == sum(path.stat().st_size for path in pipe.root.iterdir())
    assert row["inline_prepared_bytes"] == (len(raw) if reference.inline is not None else 0)
    assert row["encrypted_published_chunks"] == reference.count
    assert all(value is None for value in receipt["resources"].values())
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None
    assert "PRIVATE_INPUT" not in json.dumps(receipt)
    assert OWNER not in json.dumps(receipt) and str(tmp_path) not in json.dumps(receipt)
    pipe.cleanup()


@pytest.mark.parametrize("failure", ["before_commit", "after_commit"])
def test_failed_or_uncertain_atomic_publication_is_not_counted_as_success(tmp_path, monkeypatch, failure):
    pipe = channel(tmp_path)
    original = transport.atomic_publish_bytes
    calls = 0

    def fail_second(path, sealed):
        nonlocal calls
        calls += 1
        if calls == 2:
            if failure == "after_commit":
                original(path, sealed)
                raise AtomicCommitError(path, operation="replace", cause=OSError("uncertain durability"))
            raise OSError("disk full")
        return original(path, sealed)

    monkeypatch.setattr(transport, "atomic_publish_bytes", fail_second)
    with transport.capture_transport_writes(OWNER, "input", enabled=True) as capture:
        with pytest.raises(transport.WorkerResourceError, match="asset_transport_unavailable"):
            pipe.pack(transport.bounded_dumps(b"x" * 20000, 65536), OWNER, "input")
    receipt = write_row(capture.snapshot())
    (row,) = receipt["transport_write_observations"]
    assert row["packs_started"] == 1 and row["packs_completed"] == 0
    assert row["publication_attempts"] == 2 and row["encrypted_published_chunks"] == 1
    assert row["encrypted_published_bytes"] == 8192 + 28
    assert row["uncertain_publications"] == int(failure == "after_commit")
    assert row["failed_publications"] == int(failure == "before_commit")
    assert row["complete"] is False
    assert "transport_write_incomplete" in receipt["incomplete_codes"]
    pipe.cleanup()


async def test_cancelled_input_pack_preserves_observed_writes_after_io_settles(tmp_path, monkeypatch):
    pipe = channel(tmp_path)
    resources = SlotResources(
        workers=1, policy=AdmissionPolicy(), transport_policy=pipe.policy, parent=tmp_path,
    )
    resources.transport = pipe
    packed, release = threading.Event(), threading.Event()
    original = transport.Transport.pack

    def pause_after_pack(self, *args):
        value = original(self, *args)
        packed.set()
        assert release.wait(5)
        return value

    monkeypatch.setattr(transport.Transport, "pack", pause_after_pack)
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        task = asyncio.create_task(resources.acquire(b"x" * 20000))
        assert await asyncio.to_thread(packed.wait, 5)
        actual_written = sum(path.stat().st_size for path in pipe.root.iterdir())
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    receipt = collector.finish()
    (row,) = receipt["transport_write_observations"]
    assert row["complete"] is True and row["packs_completed"] == 1
    assert row["encrypted_published_bytes"] == actual_written > 0
    assert receipt["transport_observations"] == []  # Cancellation discarded the successful return.
    assert resources.active == 0 and list(pipe.root.iterdir()) == []
    await resources.close()


@pytest.mark.parametrize("failure", [False, True])
def test_child_result_envelope_carries_write_facts_or_known_not_started(tmp_path, monkeypatch, failure):
    pipe = channel(tmp_path)
    request = pipe.pack(transport.bounded_dumps("input", 65536), OWNER, "input")

    class Signal:
        def send_bytes(self, _packet):
            pass

    def task(_payload):
        if failure:
            raise ValueError("PRIVATE_NATIVE_ERROR")
        return b"r" * 20000

    monkeypatch.setattr(executor, "_child_signal", Signal())
    reply = executor._call_in_slot(task, ResourceCall(pipe, OWNER, request, True), 1)
    assert reply.failed is failure
    receipt = write_row(reply.transport_write, "output")
    (row,) = receipt["transport_write_observations"]
    assert row["complete"] is True and row["observed_attempts"] == 1
    assert row["packs_started"] == row["packs_completed"] == int(not failure)
    assert row["encrypted_published_bytes"] == sum(
        path.stat().st_size for path in pipe.root.glob("*.output.*.chunk")
    )
    assert "PRIVATE_NATIVE_ERROR" not in json.dumps(receipt)
    pipe.cleanup()


def test_missing_child_observation_stays_unknown_and_prevents_complete_totals():
    collector = metrics.PerformanceCollector()
    with metrics.activate_collector(collector):
        metrics.record_transport_write_observation("output", None)
    first = collector._transport_write_observations["output"]
    assert first["published_bytes"] is first["serialized_payload_bytes"] is None
    with metrics.activate_collector(collector):
        metrics.record_transport_write_observation("output", transport.TransportWriteSummary(
            "output", pack_started=True, pack_completed=True,
            serialized_payload_bytes=12, inline_prepared_bytes=12,
        ))
    receipt = collector.finish()
    (row,) = receipt["transport_write_observations"]
    assert row["attempts"] == 2 and row["observed_attempts"] == row["unobserved_attempts"] == 1
    assert row["complete"] is False and row["serialized_payload_bytes"] == 12
    assert "transport_write_unobserved" in receipt["incomplete_codes"]


@pytest.mark.parametrize("changes", [
    {"published_bytes": True}, {"published_bytes": -1}, {"publication_attempts": 4097},
    {"capture_valid": False}, {"direction": "PRIVATE_DIRECTION"},
    {"pack_completed": True, "serialized_payload_bytes": 100},
])
def test_invalid_child_summaries_are_not_admitted(changes):
    receipt = write_row(replace(transport.TransportWriteSummary("input"), **changes))
    (row,) = receipt["transport_write_observations"]
    assert row["complete"] is False and row["unobserved_attempts"] == 1
    assert row["encrypted_published_bytes"] is None
    assert "invalid_value" in receipt["invalid_reasons"]
    assert "PRIVATE_DIRECTION" not in json.dumps(receipt)


def test_capture_failure_and_disabled_mode_do_not_change_native_transport(tmp_path, monkeypatch):
    pipe = channel(tmp_path)
    raw = transport.bounded_dumps("value", 65536)

    def fail(*_args):
        raise RuntimeError("PRIVATE_OBSERVER")

    monkeypatch.setattr(transport, "_TransportWriteCapture", fail)
    for enabled in (False, True):
        with transport.capture_transport_writes(OWNER, "input", enabled=enabled) as capture:
            assert capture is None
            reference = pipe.pack(raw, OWNER, "input")
        assert pipe.unpack(reference, OWNER, "input") == "value"
    pipe.cleanup()


def test_incomplete_child_shape_is_an_unobserved_attempt():
    incomplete = object.__new__(transport.TransportWriteSummary)
    receipt = write_row(incomplete)
    (row,) = receipt["transport_write_observations"]
    assert row["unobserved_attempts"] == 1 and row["encrypted_published_bytes"] is None
