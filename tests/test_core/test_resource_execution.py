"""Actual spawned workers, local synthetic payloads, no network or benchmarks."""

import asyncio
import json
import multiprocessing
import os
import pickle
import time
from dataclasses import replace

import pytest

from bundleInspector.core import asset_executor as executor
from bundleInspector.core.asset_executor import SlotPolicy, run_isolated_slots
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.storage.worker_transport import Transfer, TransportPolicy, WorkerResourceError


def _initialize(*_args):
    pass


def _task(payload):
    mode, value = payload
    if mode == "timeout":
        time.sleep(10)
    if mode == "crash":
        os._exit(9)
    if mode == "result":
        return b"private-result" * value
    return value


def _resources(tmp_path, **overrides):
    return SlotResources(
        workers=2,
        policy=replace(
            AdmissionPolicy(
                job_bytes=1000000,
                controller_bytes=1000,
                worker_bytes=1000,
                input_multiplier=1,
                queue_bytes=50000,
                spill_bytes=300000,
            ),
            **overrides,
        ),
        transport_policy=TransportPolicy(
            ipc_bytes=32768,
            payload_bytes=65536,
            chunk_bytes=8192,
            free_reserve_bytes=0,
            free_reserve_fraction=0,
        ),
        parent=tmp_path,
    )


async def _run(resources, payloads, **kwargs):
    return await run_isolated_slots(
        _task,
        payloads,
        policy=SlotPolicy(workers=2, startup_timeout=20, work_timeout=1),
        initializer=_initialize,
        initargs=(),
        resources=resources,
        **kwargs,
    )


@pytest.mark.asyncio
async def test_large_input_and_output_cross_only_as_bounded_references(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    references = []
    original = executor._receive_call
    loop = asyncio.get_running_loop()
    original_submit = loop.run_in_executor
    submitted = []

    def submit(pool, function, *args):
        if function is executor._call_in_slot:
            size = len(pickle.dumps(args, protocol=5))
            assert size < resources.transport_policy.ipc_bytes
            submitted.append(size)
        return original_submit(pool, function, *args)

    monkeypatch.setattr(loop, "run_in_executor", submit)

    async def observe(*args):
        reply = await original(*args)
        assert type(reply.value) is Transfer
        assert len(pickle.dumps(reply, protocol=5)) < resources.transport_policy.ipc_bytes
        references.append(reply.value)
        return reply

    monkeypatch.setattr(executor, "_receive_call", observe)
    collector = PerformanceCollector()

    async def acknowledge(_outcome):
        return True

    with activate_collector(collector):
        outcomes = await _run(
            resources,
            [("echo", b"private-input" * 3000), ("result", 3000)],
            on_result=acknowledge,
        )
    assert all(outcome.error is None for outcome in outcomes)
    assert outcomes[0].value == b"private-input" * 3000
    assert outcomes[1].value == b"private-result" * 3000
    assert all(reference.count > 1 and reference.inline is None for reference in references)
    assert len(submitted) == 2
    assert resources.active == resources.memory == resources.spill == 0
    assert list(tmp_path.iterdir()) == []
    receipt = collector.finish()
    transport_rows = {row["direction"]: row for row in receipt["transport_observations"]}
    input_sizes = [
        len(pickle.dumps(payload, protocol=5))
        for payload in [("echo", b"private-input" * 3000), ("result", 3000)]
    ]
    assert transport_rows["input"]["boundary"] == "packed"
    assert transport_rows["input"]["transfers"] == 2
    assert transport_rows["input"]["payload_bytes"] == sum(input_sizes)
    assert transport_rows["input"]["inline_payload_bytes"] == input_sizes[1]
    assert transport_rows["input"]["spill_file_bytes"] == resources.transport_policy.disk_bytes(input_sizes[0])
    assert transport_rows["output"]["boundary"] == "validated_unpack"
    assert transport_rows["output"]["transfers"] == 2
    assert transport_rows["output"]["payload_bytes"] == sum(item.size for item in references)
    assert transport_rows["output"]["spill_chunks"] == sum(item.count for item in references)
    assert transport_rows["output"]["spill_file_bytes"] == sum(
        item.size + item.count * 28 for item in references
    )
    assert all(row["coverage"] == "successful_payloads_only" for row in transport_rows.values())
    write_rows = {row["direction"]: row for row in receipt["transport_write_observations"]}
    assert set(write_rows) == {"input", "output"}
    for direction, row in write_rows.items():
        assert row["attempts"] == row["observed_attempts"] == row["packs_completed"] == 2
        assert row["unobserved_attempts"] == 0 and row["complete"] is True
        assert row["serialized_payload_bytes"] == transport_rows[direction]["payload_bytes"]
        assert row["encrypted_published_bytes"] == transport_rows[direction]["spill_file_bytes"]
        assert row["inline_prepared_bytes"] == transport_rows[direction]["inline_payload_bytes"]
    (reservation,) = receipt["resource_reservations"]
    assert reservation["policy"]["input_multiplier"] == 1
    assert reservation["peaks"]["body_bytes"] == resources.peak_body
    assert reservation["peaks"]["estimated_memory_bytes"] == resources.peak_memory
    assert reservation["peaks"]["spill_reserved_bytes"] == resources.peak_spill
    assert all(value == 0 for value in reservation["retained"].values())
    actual = receipt["resources"]
    assert 1 <= actual["max_workers"] <= 2
    assert 1 <= actual["max_queue_depth"] <= 2
    assert actual["max_ipc_bytes"] == input_sizes[1]
    assert actual["max_spill_bytes"] >= max(item.size + item.count * 28 for item in references)
    assert actual["max_spill_bytes"] < resources.peak_spill
    assert receipt["memory"]["cap_bytes"] is None
    assert receipt["memory"]["peak_process_tree_rss_bytes"] is None
    assert receipt["retries"] == {"attempts": 0, "succeeded": 0, "failed": 0}
    assert all(
        receipt["phases"][name]["count"] > 0
        for name in (
            "queue",
            "startup",
            "ipc",
            "work",
            "wait",
            "commit",
            "shutdown",
        )
    )
    assert receipt["active_span_count"] == 0
    assert "private-input" not in json.dumps(receipt)
    assert "private-result" not in json.dumps(receipt)
    assert str(tmp_path) not in json.dumps(receipt)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload,code,attempts",
    [
        (("echo", b"x" * 65536), "asset_payload_limit", 0),
        (("result", 10000), "asset_result_limit", 1),
    ],
    ids=["input", "output"],
)
async def test_oversize_is_typed_no_retry_and_sibling_result_survives(
    tmp_path, payload, code, attempts
):
    resources = _resources(tmp_path)
    outcomes = await _run(resources, [payload, ("echo", "retained")])
    assert isinstance(outcomes[0].error, WorkerResourceError)
    assert outcomes[0].error.code == code
    assert outcomes[0].attempts == attempts
    assert outcomes[0].error.__traceback__ is None
    assert outcomes[1].value == "retained"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,attempts", [("timeout", 1), ("crash", 2)])
async def test_timeout_or_crash_releases_spill_and_reservations(tmp_path, mode, attempts):
    resources = _resources(tmp_path)
    collector = PerformanceCollector()
    with activate_collector(collector):
        outcomes = await _run(resources, [(mode, b"x" * 20000), ("echo", "retained")])
    assert outcomes[0].error is not None and outcomes[0].attempts == attempts
    assert outcomes[1].value == "retained"
    assert resources.active == resources.spill == resources.memory == 0
    assert list(tmp_path.iterdir()) == []
    receipt = collector.finish()
    output = next(row for row in receipt["transport_write_observations"] if row["direction"] == "output")
    assert output["attempts"] == attempts + 1
    assert output["unobserved_attempts"] == attempts and output["observed_attempts"] == 1
    assert output["complete"] is False
    assert "transport_write_unobserved" in receipt["incomplete_codes"]


@pytest.mark.asyncio
async def test_cancel_reaps_children_before_spill_cleanup(tmp_path):
    resources = _resources(tmp_path)
    running = asyncio.Event()
    original_children = {child.pid for child in multiprocessing.active_children()}
    collector = PerformanceCollector()
    with activate_collector(collector):
        job = asyncio.create_task(
            _run(
                resources,
                [("timeout", b"x" * 20000)],
                on_transition=lambda _index, state: running.set() if state == "running" else None,
            )
        )
    await asyncio.wait_for(running.wait(), 20)
    job.cancel()
    with pytest.raises(asyncio.CancelledError):
        await job
    assert {child.pid for child in multiprocessing.active_children()} <= original_children
    assert resources.active == resources.spill == 0
    assert list(tmp_path.iterdir()) == []
    output = next(
        row for row in collector.finish()["transport_write_observations"] if row["direction"] == "output"
    )
    assert output["unobserved_attempts"] == 1 and output["observed_attempts"] == 0
    assert output["encrypted_published_bytes"] is None and output["complete"] is False


@pytest.mark.asyncio
async def test_commit_failure_cleans_spill_and_streaming_result_is_not_retained(tmp_path):
    resources = _resources(tmp_path)
    received = []

    async def consume(outcome):
        received.append(outcome.value)
        return True

    outcomes = await _run(
        resources, [("echo", b"x" * 20000)], on_result=consume, retain_values=False
    )
    assert received == [b"x" * 20000]
    assert outcomes[0].state == "committed" and outcomes[0].value is None

    async def fail(_outcome):
        raise RuntimeError("fixture commit failed")

    with pytest.raises(RuntimeError, match="fixture commit failed"):
        await _run(_resources(tmp_path), [("echo", b"x" * 20000)], on_result=fail)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_oversize_initializer_never_starts_child(tmp_path):
    resources = _resources(tmp_path)
    transitions = []
    outcomes = await run_isolated_slots(
        _task,
        [("echo", "unused")],
        policy=SlotPolicy(),
        initializer=_initialize,
        initargs=(b"x" * 32768,),
        resources=resources,
        on_transition=lambda _index, state: transitions.append(state),
    )
    assert outcomes[0].error.code == "asset_payload_limit"
    assert outcomes[0].attempts == 0
    assert "starting" not in transitions
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_unadmittable_memory_is_partial_without_starting_child(tmp_path):
    resources = _resources(tmp_path, job_bytes=1000)
    transitions = []
    outcomes = await _run(
        resources,
        [("echo", 1), ("echo", 2)],
        on_transition=lambda i, state: transitions.append(state),
    )
    assert len(outcomes) == 2
    assert all(outcome.error.code == "asset_memory_admission_limit" for outcome in outcomes)
    assert "starting" not in transitions
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_received_chunk_corruption_is_not_retried_or_committed(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    original = executor._receive_call

    async def corrupt(*args):
        reply = await original(*args)
        reference = reply.value
        path = resources.transport._path(reference.owner, "output", 0)
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        return reply

    monkeypatch.setattr(executor, "_receive_call", corrupt)
    received = []

    async def record(outcome):
        received.append(outcome)
        return True

    outcomes = await _run(resources, [("result", 3000)], on_result=record)
    assert outcomes[0].error.code == "asset_transport_integrity_failed"
    assert outcomes[0].attempts == 1 and outcomes[0].state == "failed"
    assert received[0].value is None
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_failed_exit_verification_keeps_spill_and_blocks_replacement(tmp_path, monkeypatch):
    resources = _resources(tmp_path)
    original = executor._finish_cleanup
    children_before = {child.pid for child in multiprocessing.active_children()}

    async def fail_verification(pool, grace):
        # Actually reap the fixture child, then simulate failed exit verification.
        # No live unkillable child is created by this fault-injection test.
        await original(pool, grace)
        raise executor.WorkerCleanupError("asset_worker_cleanup_failed")

    monkeypatch.setattr(executor, "_finish_cleanup", fail_verification)
    collector = PerformanceCollector()
    with activate_collector(collector), pytest.raises(executor.WorkerCleanupError):
        await _run(resources, [("timeout", b"x" * 20000)])
    receipt = collector.finish()
    (reservation,) = receipt["resource_reservations"]
    assert reservation["retained"]["retained_leases"] == 1
    assert reservation["retained"]["retained_spill_reserved_bytes"] == resources.spill
    assert reservation["retained"]["admission_blocked_runs"] == 1
    assert receipt["phases"]["shutdown"]["failed"] >= 1
    assert receipt["active_span_count"] == 0
    assert resources.active == 1
    assert list(resources.transport.root.iterdir())
    with pytest.raises(WorkerResourceError, match="asset_transport_unavailable"):
        await resources.acquire(("echo", "not-admitted"))
    assert {child.pid for child in multiprocessing.active_children()} <= children_before
    # Actual fixture termination above has been independently checked, so its
    # retained encrypted temporary files can now be safely removed.
    await resources.close()
