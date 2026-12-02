"""Bounded local fault fixtures, not benchmarks; no target or network access."""

import asyncio
import ctypes as ct
import multiprocessing
import os
import subprocess
import sys
import threading
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from bundleInspector.core import asset_executor as executor
from bundleInspector.core import worker_memory as memory
from bundleInspector.core.asset_executor import SlotPolicy, run_isolated_slots
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.storage.worker_transport import TransportPolicy, WorkerResourceError

_MIB = 1024 * 1024
_sender = _gate = None
_native = pytest.mark.skipif(os.name != "nt", reason="Windows Job Object backend")


def _initialize(sender=None, gate=None):
    global _sender, _gate
    _sender, _gate = sender, gate


def _virtual_allocate(size):
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.VirtualAlloc.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_uint32, ct.c_uint32]
    api.VirtualAlloc.restype = ct.c_void_p
    api.VirtualFree.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_uint32]
    api.VirtualFree.restype = ct.c_int32
    address = api.VirtualAlloc(None, size, 0x1000 | 0x2000, 0x04)
    if address:
        api.VirtualFree(address, 0, 0x8000)
    return bool(address)


def _task(mode):
    if mode == "python-oom":
        return len(bytearray(1024 * _MIB))
    if mode == "caught-oom":
        try:
            bytearray(1024 * _MIB)
        except MemoryError:
            return "caught internally, must not commit"
    if mode == "native-denial":
        return _virtual_allocate(1024 * _MIB)
    if mode == "threshold":
        info = memory._query(memory._api(), None, 9, memory._ExtendedLimit)
        return _virtual_allocate(max(_MIB, info.job_memory * 95 // 100 - info.peak_job))
    if mode == "crash":
        os._exit(9)
    if mode in {"descendant", "wait-descendant"}:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        _sender.send((os.getpid(), child.pid))
        if not _gate.wait(15):
            raise RuntimeError("fixture gate not released")
        return "descendant remains, must not commit"
    return mode, os.getpid()


def _failing_task(_payload):
    raise ValueError("private fixture failure")


def _policy(**kwargs):
    return replace(
        SlotPolicy(startup_timeout=20, work_timeout=3, worker_memory_bytes=512 * _MIB),
        **kwargs,
    )


async def _run(payloads, **kwargs):
    return await run_isolated_slots(
        _task, payloads, initializer=_initialize, initargs=(), policy=_policy(), **kwargs
    )


@_native
def test_native_abi_limits_and_empty_job_cleanup():
    assert ct.sizeof(memory._Accounting) == 48
    assert ct.sizeof(memory._NotificationLimit) == 48
    assert ct.sizeof(memory._ExtendedLimit) == (144 if ct.sizeof(ct.c_void_p) == 8 else 112)
    job = memory.WindowsMemoryJob(128 * _MIB)
    api, name = job.api, job.spec.name
    try:
        info = memory._query(api, job.job, 9, memory._ExtendedLimit)
        notification = memory._query(api, job.job, 12, memory._NotificationLimit)
        assert info.basic.flags == 0x2200
        assert info.job_memory == 128 * _MIB
        assert notification.job_memory == job.notification_bytes
        assert memory._query(api, job.job, 1, memory._Accounting).active == 0
        job.check()
    finally:
        job.close(1)
    assert job.job is job.port is None
    assert not api.OpenJobObjectW(4, False, name)


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "128", 65536 * _MIB + 1])
def test_policy_rejects_non_strict_or_unbounded_limit(value):
    with pytest.raises(ValueError):
        _policy(worker_memory_bytes=value)
    with pytest.raises(ValueError):
        memory.WindowsMemoryJob(value)


def test_unsupported_platform_is_explicit(monkeypatch):
    monkeypatch.setattr(memory, "os", SimpleNamespace(name="posix"))
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        memory.WindowsMemoryJob(128 * _MIB)


@pytest.mark.asyncio
async def test_cap_setup_failure_never_falls_back_or_commits(monkeypatch):
    def unavailable(_limit, **_kwargs):
        raise WorkerResourceError("asset_os_memory_limit_unavailable")

    monkeypatch.setattr(executor, "create_memory_job", unavailable)
    states = []

    async def acknowledge(_outcome):
        return True

    outcomes = await _run(
        ["ok"], on_result=acknowledge, on_transition=lambda _i, state: states.append(state)
    )
    assert outcomes[0].error.code == "asset_os_memory_limit_unavailable"
    assert outcomes[0].attempts == 1
    assert "running" not in states and "committed" not in states


@_native
@pytest.mark.asyncio
async def test_small_work_reuses_own_job_and_commits():
    async def acknowledge(_outcome):
        return True

    outcomes = await _run(["one", "two"], on_result=acknowledge)
    assert all(outcome.error is None and outcome.state == "committed" for outcome in outcomes), (
        outcomes
    )
    assert outcomes[0].value[1] == outcomes[1].value[1]


@_native
@pytest.mark.asyncio
async def test_child_cannot_join_wrong_job_and_never_runs(monkeypatch):
    original = executor.create_memory_job

    def wrong_spec(limit, **kwargs):
        job = original(limit, **kwargs)
        job.spec = replace(job.spec, name=job.spec.name + "-missing")
        return job

    monkeypatch.setattr(executor, "create_memory_job", wrong_spec)
    states = []
    outcomes = await _run(["one"], on_transition=lambda _i, state: states.append(state))
    assert outcomes[0].error.code == "asset_os_memory_limit_unavailable"
    assert "running" not in states


@_native
def test_failed_native_setup_closes_unpublished_owned_handles(monkeypatch):
    api = memory._api()
    names = []

    class FailingSetup:
        def __getattr__(self, name):
            return getattr(api, name)

        def CreateJobObjectW(self, security, name):
            names.append(name)
            return api.CreateJobObjectW(security, name)

        def SetInformationJobObject(self, job, information_class, value, size):
            return (
                0
                if information_class == 9
                else api.SetInformationJobObject(job, information_class, value, size)
            )

    monkeypatch.setattr(memory, "_api", FailingSetup)
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        memory.WindowsMemoryJob(512 * _MIB)
    assert len(names) == 1 and not api.OpenJobObjectW(4, False, names[0])


@_native
@pytest.mark.asyncio
async def test_monitor_failure_is_not_success(monkeypatch):
    original = memory.WindowsMemoryJob.check
    checked = []

    def fail_after_ready(self):
        checked.append(1)
        if len(checked) > 1:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        original(self)

    monkeypatch.setattr(memory.WindowsMemoryJob, "check", fail_after_ready)
    outcomes = await _run(["one"])
    assert outcomes[0].error.code == "asset_os_memory_monitor_failed"
    assert outcomes[0].value is None and outcomes[0].state == "failed"


@_native
@pytest.mark.asyncio
async def test_uncertain_job_cleanup_preserves_spill_and_blocks_admission(tmp_path, monkeypatch):
    resources = SlotResources(
        workers=1,
        policy=AdmissionPolicy(job_bytes=2048 * _MIB),
        transport_policy=TransportPolicy(ipc_bytes=32768, payload_bytes=65536),
        parent=tmp_path,
    )
    original = memory.WindowsMemoryJob.close
    reaped = []

    def close_then_fail_verification(self, grace):
        original(self, grace)
        reaped.append(self.job is None)
        raise memory.MemoryJobCleanupError()

    monkeypatch.setattr(memory.WindowsMemoryJob, "close", close_then_fail_verification)
    with pytest.raises(executor.WorkerCleanupError, match="asset_os_memory_cleanup_failed"):
        await run_isolated_slots(
            _failing_task,
            ["x" * 40000],
            initializer=_initialize,
            initargs=(),
            policy=_policy(),
            resources=resources,
        )
    assert reaped == [True] and resources._poisoned
    # Here the fixture actually verified exit before injecting uncertainty, so
    # it alone can release the retained encrypted transport files safely.
    assert resources.transport is not None
    assert resources.active == 1
    assert list(resources.transport.root.glob("*.chunk"))
    with pytest.raises(WorkerResourceError, match="asset_transport_unavailable"):
        await resources.acquire("not admitted")
    await resources.close()
    assert list(tmp_path.iterdir()) == []


@_native
@pytest.mark.asyncio
async def test_cancellation_cannot_hide_cleanup_failure_or_delete_owned_spill(
    tmp_path, monkeypatch
):
    resources = SlotResources(
        workers=1,
        policy=AdmissionPolicy(job_bytes=2048 * _MIB),
        transport_policy=TransportPolicy(ipc_bytes=32768, payload_bytes=65536),
        parent=tmp_path,
    )
    original = memory.WindowsMemoryJob.close
    started, finish = threading.Event(), threading.Event()
    reaped = []

    def close_then_block_failure(self, grace):
        original(self, grace)
        reaped.append(self.job is None)
        started.set()
        assert finish.wait(10)
        raise memory.MemoryJobCleanupError()

    monkeypatch.setattr(memory.WindowsMemoryJob, "close", close_then_block_failure)
    work = asyncio.create_task(
        run_isolated_slots(
            _failing_task,
            ["x" * 40000],
            initializer=_initialize,
            initargs=(),
            policy=_policy(),
            resources=resources,
        )
    )
    try:
        assert await asyncio.to_thread(started.wait, 10)
        work.cancel()
        await asyncio.sleep(0)
        finish.set()
        with pytest.raises(executor.WorkerCleanupError, match="asset_os_memory_cleanup_failed"):
            await work
        assert reaped == [True] and resources._poisoned
        assert resources.active == 1
        assert list(resources.transport.root.glob("*.chunk"))
    finally:
        finish.set()
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        # Independent exit confirmation is part of this fault fixture only.
        if reaped == [True]:
            await resources.close()


@pytest.mark.asyncio
async def test_cleanup_exception_wins_when_completion_and_cancellation_coincide(monkeypatch):
    class FailedJob:
        def close(self, _grace):
            raise memory.MemoryJobCleanupError()

    async def complete_then_cancel(future):
        # Deterministically simulate the loop seeing cancellation after the
        # background cleanup has already completed with an error.
        await asyncio.gather(future, return_exceptions=True)
        raise asyncio.CancelledError

    monkeypatch.setattr(executor.asyncio, "shield", complete_then_cancel)
    with pytest.raises(memory.MemoryJobCleanupError):
        await executor._finish_memory_cleanup(FailedJob(), 1)


@_native
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", ["python-oom", "caught-oom", "native-denial", "threshold", "crash"]
)
async def test_limit_failures_not_committed_or_retried_and_next_asset_survives(mode):
    callbacks = []

    async def acknowledge(outcome):
        callbacks.append(outcome)
        return True

    outcomes = await _run([mode, "survives"], on_result=acknowledge)
    failed = outcomes[0]
    assert isinstance(failed.error, WorkerResourceError)
    assert failed.error.code in {
        "asset_os_memory_limit",
        "asset_worker_memory_exhausted",
        "asset_worker_crashed_under_memory_limit",
    }
    if mode in {"caught-oom", "native-denial", "threshold"}:
        assert failed.error.code == "asset_os_memory_limit"
    assert failed.attempts == 1 and failed.state == "failed"
    assert failed.value is None and callbacks[0].value is None
    assert outcomes[1].value[0] == "survives" and outcomes[1].state == "committed"


@_native
@pytest.mark.asyncio
async def test_limit_failure_does_not_kill_sibling_slot():
    outcomes = await run_isolated_slots(
        _task,
        ["python-oom", "sibling", "after"],
        initializer=_initialize,
        initargs=(),
        policy=_policy(workers=2),
    )
    assert isinstance(outcomes[0].error, WorkerResourceError)
    assert outcomes[0].attempts == 1
    assert [outcome.value[0] for outcome in outcomes[1:]] == ["sibling", "after"]


async def _receive_ids(receiver):
    deadline = time.monotonic() + 20
    while not receiver.poll():
        if time.monotonic() >= deadline:
            raise AssertionError("fixture child did not announce itself")
        await asyncio.sleep(0.01)
    return receiver.recv()


def _process_handle(pid):
    api = memory._api()
    api.OpenProcess.argtypes = [ct.c_uint32, ct.c_int32, ct.c_uint32]
    api.OpenProcess.restype = ct.c_void_p
    api.WaitForSingleObject.argtypes = [ct.c_void_p, ct.c_uint32]
    api.WaitForSingleObject.restype = ct.c_uint32
    handle = api.OpenProcess(0x100000, False, pid)  # synchronize only
    assert handle
    return api, handle


@_native
@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["return", "timeout", "cancel"])
async def test_descendant_cleanup_before_reuse_or_cancellation(ending):
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    gate = context.Event()
    policy = _policy(work_timeout=1 if ending == "timeout" else 10)
    work = asyncio.create_task(
        run_isolated_slots(
            _task,
            ["descendant", "after"],
            initializer=_initialize,
            initargs=(sender, gate),
            policy=policy,
        )
    )
    handle = None
    try:
        _worker_pid, descendant_pid = await _receive_ids(receiver)
        api, handle = _process_handle(descendant_pid)
        if ending == "return":
            gate.set()
        elif ending == "cancel":
            work.cancel()
        if ending == "cancel":
            with pytest.raises(asyncio.CancelledError):
                await work
        else:
            outcomes = await work
            if ending == "return":
                assert outcomes[0].error.code == "asset_worker_descendants_remaining"
            else:
                assert isinstance(outcomes[0].error, TimeoutError)
            assert outcomes[1].value[0] == "after"
        assert api.WaitForSingleObject(handle, 1000) == 0
    finally:
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        if handle:
            api.CloseHandle(handle)
        receiver.close()
        sender.close()


def _controller(sender, gate):
    asyncio.run(
        run_isolated_slots(
            _task,
            ["descendant"],
            initializer=_initialize,
            initargs=(sender, gate),
            policy=_policy(work_timeout=20),
        )
    )


@_native
@pytest.mark.asyncio
async def test_controller_death_closes_only_its_owned_worker_tree():
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    gate = context.Event()
    controller = context.Process(target=_controller, args=(sender, gate))
    controller.start()
    handles = []
    try:
        worker_pid, descendant_pid = await _receive_ids(receiver)
        for pid in (worker_pid, descendant_pid):
            api, handle = _process_handle(pid)
            handles.append(handle)
        controller.terminate()  # Exact process created by this fixture, never arbitrary PIDs.
        await asyncio.to_thread(controller.join, 5)
        assert not controller.is_alive()
        assert all(api.WaitForSingleObject(handle, 3000) == 0 for handle in handles)
    finally:
        if controller.is_alive():
            controller.terminate()
            await asyncio.to_thread(controller.join, 5)
        for handle in handles:
            api.CloseHandle(handle)
        receiver.close()
        sender.close()
        controller.close()
