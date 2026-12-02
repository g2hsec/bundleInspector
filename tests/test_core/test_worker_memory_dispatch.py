"""Native backend routing and ownership faults without OS control mutations."""

import asyncio
import ctypes as ct
import threading
from types import SimpleNamespace

import pytest

from bundleInspector.core import asset_executor as executor
from bundleInspector.core import worker_memory as memory
from bundleInspector.core.resource_admission import AdmissionPolicy, SlotResources
from bundleInspector.storage.worker_transport import TransportPolicy, WorkerResourceError


def _initialize():
    pass


def _task(value):
    return value


@pytest.mark.parametrize("platform", ["win32", "linux", "darwin"])
def test_native_factory_routes_without_uncapped_fallback(monkeypatch, platform):
    from bundleInspector.core import worker_memory_linux as linux

    selected = []

    def windows(limit):
        selected.append(("windows", limit))
        return "windows-job"

    def cgroup(limit, **kwargs):
        selected.append(("linux", limit, kwargs))
        return "linux-job"

    monkeypatch.setattr(
        memory, "os", SimpleNamespace(name="nt" if platform == "win32" else "posix", environ={})
    )
    monkeypatch.setattr(memory, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(memory, "WindowsMemoryJob", windows)
    monkeypatch.setattr(linux, "LinuxMemoryJob", cgroup)
    if platform == "darwin":
        with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
            memory.create_memory_job(1024, cgroup_parent="/delegated/fixture", startup_timeout=2)
        assert selected == []
    else:
        assert memory.create_memory_job(
            1024, cgroup_parent="/delegated/fixture", startup_timeout=2
        ) == ("windows-job" if platform == "win32" else "linux-job")
        assert selected == (
            [("windows", 1024)]
            if platform == "win32"
            else [("linux", 1024, {"cgroup_parent": "/delegated/fixture", "startup_timeout": 2})]
        )


def test_linux_spec_routes_to_linux_join_and_unknown_specs_are_rejected(monkeypatch):
    from bundleInspector.core import worker_memory_linux as linux

    joined = []
    monkeypatch.setattr(linux, "join_linux_memory_job", joined.append)
    spec = linux.LinuxMemoryJobSpec(limit_bytes=1024, cgroup=object(), guardian=object())
    memory.join_memory_job(spec)
    assert joined == [spec]
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        memory.join_memory_job(object())
    assert joined == [spec]


@pytest.mark.parametrize("cleanup_fails", [False, True])
@pytest.mark.asyncio
async def test_cancelled_setup_settles_ownership_before_releasing_reservation(
    tmp_path, monkeypatch, cleanup_fails
):
    started, finish = threading.Event(), threading.Event()
    closed, calls = [], []
    resources = SlotResources(
        workers=1,
        policy=AdmissionPolicy(),
        transport_policy=TransportPolicy(ipc_bytes=32768, payload_bytes=65536),
        parent=tmp_path,
    )

    class Job:
        def close(self, grace):
            closed.append(grace)

    def create(limit, **kwargs):
        calls.append((limit, kwargs))
        started.set()
        assert finish.wait(5)
        if cleanup_fails:
            raise memory.MemoryJobCleanupError()
        return Job()

    monkeypatch.setattr(executor, "create_memory_job", create)
    policy = executor.SlotPolicy(
        worker_memory_bytes=512 * 1024 * 1024,
        worker_cgroup_parent="/delegated/fixture",
    )
    work = asyncio.create_task(
        executor.run_isolated_slots(
            _task,
            ["x" * 40000, "must not be admitted"],
            initializer=_initialize,
            initargs=(),
            policy=policy,
            resources=resources,
        )
    )
    try:
        assert await asyncio.to_thread(started.wait, 5)
        work.cancel()
        await asyncio.sleep(0)
        assert not work.done()
        finish.set()
        if cleanup_fails:
            with pytest.raises(executor.WorkerCleanupError, match="asset_os_memory_cleanup_failed"):
                await work
            assert resources._poisoned and resources.active == 1
            assert list(resources.transport.root.glob("*.chunk"))
            with pytest.raises(WorkerResourceError, match="asset_transport_unavailable"):
                await resources.acquire("blocked")
            assert closed == []
        else:
            with pytest.raises(asyncio.CancelledError):
                await work
            assert closed == [policy.stop_grace]
            assert list(tmp_path.iterdir()) == []
        assert calls == [
            (
                policy.worker_memory_bytes,
                {
                    "cgroup_parent": "/delegated/fixture",
                    "startup_timeout": policy.startup_timeout,
                },
            )
        ]
    finally:
        finish.set()
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        # This fixture never creates an OS job or worker; retained spill is safe.
        if resources.transport is not None and resources.transport.root.exists():
            await resources.close()


@pytest.mark.asyncio
async def test_late_memory_cleanup_cancellation_cannot_hide_direct_worker_cleanup_failure(
    monkeypatch,
):
    called = []

    async def pool_cleanup(_pool, _grace):
        called.append("pool")
        raise executor.WorkerCleanupError("asset_worker_cleanup_failed")

    async def memory_cleanup(_job, _grace):
        called.append("memory")
        raise asyncio.CancelledError

    monkeypatch.setattr(executor, "_finish_cleanup", pool_cleanup)
    monkeypatch.setattr(executor, "_finish_memory_cleanup", memory_cleanup)
    with pytest.raises(executor.WorkerCleanupError, match="asset_worker_cleanup_failed"):
        await executor._finish_slot_cleanup(object(), object(), 1)
    assert called == ["pool", "memory"]


def test_pool_binding_uses_the_only_live_owned_process():
    bound = []
    job = SimpleNamespace(bind_worker=bound.append)
    process = SimpleNamespace(pid=987, is_alive=lambda: True)
    executor._bind_memory_worker(job, SimpleNamespace(_processes={987: process}))
    assert bound == [987]
    for processes in (
        {},
        {1: process, 2: process},
        {1: SimpleNamespace(pid=987, is_alive=lambda: False)},
    ):
        with pytest.raises(WorkerResourceError, match="asset_os_memory_monitor_failed"):
            executor._bind_memory_worker(job, SimpleNamespace(_processes=processes))
    assert bound == [987]


def test_failed_cleanup_process_inventory_is_owned_cleanup_failure():
    shutdown = []

    class Pool:
        @property
        def _processes(self):
            raise MemoryError()

        def shutdown(self, **kwargs):
            shutdown.append(kwargs)

    with pytest.raises(executor.WorkerCleanupError, match="asset_worker_cleanup_failed"):
        executor._stop_pool(Pool(), 1)
    assert shutdown == [{"wait": False, "cancel_futures": True}]


def test_windows_single_unrelated_member_does_not_satisfy_quiescence(monkeypatch):
    class Api:
        def QueryInformationJobObject(self, _job, info, output, _size, returned):
            assert info == 3
            members = ct.cast(output, ct.POINTER(memory._ProcessIdList)).contents
            members.assigned = members.listed = 1
            members.ids[0] = 444
            ct.cast(returned, ct.POINTER(memory._DWORD)).contents.value = ct.sizeof(members)
            return 1

    job = object.__new__(memory.WindowsMemoryJob)
    job.api, job.job, job.worker_pid = Api(), 1, None
    monkeypatch.setattr(memory.WindowsMemoryJob, "check", lambda _self: None)
    monkeypatch.setattr(memory, "_query", lambda *_args: SimpleNamespace(active=1))
    with pytest.raises(WorkerResourceError, match="asset_worker_descendants_remaining"):
        job.bind_worker(333)
    job.worker_pid = None
    job.bind_worker(444)


@pytest.mark.asyncio
async def test_configured_parent_reaches_slot_policy(tmp_path, monkeypatch):
    from bundleInspector.config import Config

    captured = []

    async def capture(_task, _payloads, **kwargs):
        captured.append(kwargs["policy"].worker_cgroup_parent)
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", capture)
    config = Config(
        cache_dir=tmp_path,
        performance={
            "execution": "isolated",
            "worker_memory_limit_mib": 512,
            "worker_cgroup_parent": "/delegated/fixture",
        },
    )
    await executor.run_configured_asset_slots(
        _task, [], config=config, initializer=_initialize, initargs=()
    )
    assert captured == ["/delegated/fixture"]
