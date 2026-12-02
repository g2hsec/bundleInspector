"""Offline contracts only: these fakes do not establish native Linux support."""

from __future__ import annotations

import ctypes
import pickle
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from bundleInspector.core import worker_memory_guardian as guardian_module
from bundleInspector.core import worker_memory_linux as linux
from bundleInspector.core.worker_memory import MemoryJobCleanupError
from bundleInspector.storage.worker_transport import WorkerResourceError

IDENTITY = linux.CgroupIdentity("/delegated/test", 3, 4, "bundleinspector-worker-" + "a" * 32, 3, 5)


class FakeCgroup:
    def __init__(self):
        self.identity = IDENTITY
        self.values = {
            "cgroup.type": "domain\n", "cgroup.subtree_control": "\n",
            "cgroup.stat": "nr_descendants 0\nnr_dying_descendants 0\n",
            "memory.peak": "0\n",
            "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
        }
        self.pids, self.writes, self.probes = set(), [], []
        self.identity_failure = self.ignore_setting = None
        self.is_removed = self.closed = False

    def verify_identity(self):
        if self.identity_failure:
            raise self.identity_failure

    def read(self, name, max_bytes=65536):
        self.verify_identity()
        if name == "cgroup.procs":
            return "".join(f"{pid}\n" for pid in sorted(self.pids))
        if name == "cgroup.events":
            return f"populated {int(bool(self.pids))}\nfrozen 0\n"
        return self.values[name]

    def write(self, name, value):
        self.verify_identity()
        self.writes.append((name, value))
        if name == "cgroup.procs":
            self.pids.add(int(value))
        elif name == "cgroup.kill":
            self.pids.clear()
        elif name != self.ignore_setting:
            self.values[name] = value + "\n"

    def probe_write(self, name):
        self.probes.append(name)

    def members(self):
        return linux.OwnedCgroup.members(self)

    def populated(self):
        return linux.OwnedCgroup.populated(self)

    def kill(self):
        self.write("cgroup.kill", "1")

    def removed(self):
        return self.is_removed

    def remove(self):
        if self.pids:
            return False
        self.is_removed = True
        return True

    def close_handles(self):
        self.closed = True


class FakeGuardian:
    def __init__(self, group):
        self.group = group
        self.spec = SimpleNamespace(controller_pid=100, guardian_pid=101)
        self.health_error = self.close_error = None
        self.bound = None
        self.refreshes = 0

    def check(self):
        if self.health_error:
            raise self.health_error

    def bind_worker(self, pid):
        self.bound = pid

    def refresh(self):
        self.refreshes += 1
        self.check()

    def close(self, grace):
        if self.close_error:
            raise self.close_error
        self.group.kill()
        assert self.group.remove()


@pytest.fixture
def environment(monkeypatch):
    group = FakeCgroup()
    guardian = FakeGuardian(group)
    armed = []

    def arm(identity, *, startup_timeout):
        assert identity == IDENTITY and startup_timeout == 15
        assert group.writes == [
            ("cgroup.max.descendants", "0"), ("cgroup.max.depth", "0"),
            ("memory.max", "1000"), ("memory.swap.max", "0"), ("memory.oom.group", "1"),
        ]
        assert group.probes == ["cgroup.kill"]
        armed.append(True)
        return guardian

    monkeypatch.setattr(linux, "_require_linux", lambda: None)
    monkeypatch.setattr(linux, "_create_owned_cgroup", lambda _path: group)
    monkeypatch.setattr(guardian_module, "arm_guardian", arm)
    return group, guardian, armed


def test_setup_is_leaf_only_readback_then_arm_and_spec_is_picklable(environment):
    group, guardian, armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    assert armed == [True]
    assert job.spec.backend == "linux-cgroup-v2"
    assert pickle.loads(pickle.dumps(job.spec)) == job.spec
    assert guardian.bound is None and not group.pids
    job.close(1)
    assert group.closed and group.removed()
    job.close(1)


def test_setting_readback_failure_never_arms_or_exposes_worker_spec(environment):
    group, _guardian, armed = environment
    group.ignore_setting = "memory.swap.max"
    group.values["memory.swap.max"] = "max\n"
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    assert not armed and group.removed() and group.closed


@pytest.mark.parametrize("breach", ["peak", "max", "oom_kill"])
def test_lifetime_peak_and_limit_events_latch_for_reusable_slot(environment, breach):
    group, _guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    if breach == "peak":
        group.values["memory.peak"] = "901\n"
    else:
        group.values["memory.events"] = group.values["memory.events"].replace(f"{breach} 0\n", f"{breach} 1\n")
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit$"):
        job.check()
    group.values["memory.peak"] = "0\n"
    group.values["memory.events"] = group.values["memory.events"].replace(" 1\n", " 0\n")
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit$"):
        job.check()
    job.close(1)


@pytest.mark.parametrize("fault", ["counter_regression", "missing_event", "changed_setting", "identity", "guardian"])
def test_monitor_loss_and_regression_fail_closed(environment, fault):
    group, guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    if fault == "counter_regression":
        group.values["memory.peak"] = "10\n"
        job.check()
        group.values["memory.peak"] = "9\n"
    elif fault == "missing_event":
        group.values["memory.events"] = group.values["memory.events"].replace("oom 0\n", "")
    elif fault == "changed_setting":
        group.values["memory.swap.max"] = "1\n"
    elif fault == "identity":
        group.identity_failure = OSError("replaced")
    else:
        guardian.health_error = OSError("lost")
    with pytest.raises(WorkerResourceError, match="asset_os_memory_monitor_failed"):
        job.check()
    group.identity_failure = None
    guardian.health_error = None
    job.close(1)


def test_quiescence_requires_the_exact_bound_worker_not_any_single_pid(environment):
    group, guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    group.pids = {123}
    with pytest.raises(WorkerResourceError, match="asset_os_memory_monitor_failed"):
        job.ensure_quiescent()
    job.bind_worker(123)
    assert guardian.bound == 123
    job.ensure_quiescent()
    for members in ({124}, {123, 124}, set()):
        group.pids = members
        with pytest.raises(WorkerResourceError, match="asset_worker_descendants_remaining"):
            job.ensure_quiescent()
    job.close(1)


def test_cleanup_uncertainty_retains_job_handles_and_is_not_success(environment):
    group, guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    guardian.close_error = MemoryJobCleanupError()
    try:
        with pytest.raises(MemoryJobCleanupError):
            job.close(1)
        assert job in linux._unreaped_linux_jobs
        assert not group.closed and not group.removed()
        guardian.close_error = None
        job.close(1)
        assert group.closed
    finally:
        if job in linux._unreaped_linux_jobs:
            linux._unreaped_linux_jobs.remove(job)


def test_guardian_startup_cleanup_error_survives_successful_local_leaf_cleanup(environment, monkeypatch):
    group, _guardian, _armed = environment
    original = MemoryJobCleanupError()

    def failed_startup(*_args, **_kwargs):
        raise original

    monkeypatch.setattr(guardian_module, "arm_guardian", failed_startup)
    with pytest.raises(MemoryJobCleanupError) as error:
        linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    assert error.value is original
    assert group.removed() and group.closed


def test_fresh_bind_and_quiescence_exchange_precede_cached_guardian_health(environment, monkeypatch):
    group, guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    group.pids = {123}
    calls = []

    def fresh_bind(pid):
        assert pid == 123
        calls.append("bind")
        guardian.health_error = None

    def fresh_refresh():
        calls.append("refresh")
        guardian.refreshes += 1
        guardian.health_error = None

    monkeypatch.setattr(guardian, "bind_worker", fresh_bind)
    monkeypatch.setattr(guardian, "refresh", fresh_refresh)
    guardian.health_error = OSError("old queued heartbeat")
    job.bind_worker(123)
    guardian.health_error = OSError("old queued heartbeat")
    job.ensure_quiescent()
    assert calls == ["bind", "refresh"] and guardian.refreshes == 1
    job.close(1)


@pytest.mark.parametrize("foreign_member", [False, True])
def test_worker_only_join_is_inside_guardian_permit_and_requires_ack(environment, monkeypatch, foreign_member):
    group, guardian, _armed = environment
    job = linux.LinuxMemoryJob(1000, cgroup_parent="/delegated/test")
    observed = []

    @contextmanager
    def permit(spec):
        assert spec is guardian.spec
        observed.append("permit")
        yield
        assert group.pids == {123}
        observed.append("ack")

    original = group.write

    def write(name, value):
        assert observed == ["permit"]
        original(name, value)
        if foreign_member:
            group.pids.add(456)

    monkeypatch.setattr(linux, "open_owned_cgroup", lambda identity: group)
    monkeypatch.setattr(linux, "os", SimpleNamespace(getpid=lambda: 123))
    monkeypatch.setattr(guardian_module, "guarded_join", permit)
    monkeypatch.setattr(group, "write", write)
    if foreign_member:
        with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
            linux.join_linux_memory_job(job.spec)
        assert observed == ["permit"]
    else:
        linux.join_linux_memory_job(job.spec)
        assert observed == ["permit", "ack"]
    assert group.writes[-1] == ("cgroup.procs", "123")
    assert group.closed


@pytest.mark.parametrize("unlinked", [False, True])
def test_missing_leaf_name_requires_original_inode_unlinked_before_cleanup_success(unlinked, monkeypatch):
    owned = linux.OwnedCgroup(IDENTITY, 11, 12)

    def missing():
        raise FileNotFoundError("renamed or deleted")

    monkeypatch.setattr(owned, "verify_identity", missing)
    monkeypatch.setattr(owned, "removed", lambda: unlinked)
    if unlinked:
        assert owned.remove()
    else:
        with pytest.raises(FileNotFoundError):
            owned.remove()


@pytest.mark.parametrize("state", ["removed", "renamed", "replacement", "denied", "wrong_inode", "wrong_fs"])
def test_removed_cgroup_uses_retained_kernel_object_not_directory_link_count(state, monkeypatch):
    owned = linux.OwnedCgroup(IDENTITY, 11, 12)
    closed = []
    identities = {11: (IDENTITY.parent_device, IDENTITY.parent_inode),
                  12: (IDENTITY.leaf_device, IDENTITY.leaf_inode)}
    if state == "wrong_inode":
        identities[12] = (IDENTITY.leaf_device, IDENTITY.leaf_inode + 1)
    monkeypatch.setattr(linux, "_identity", lambda descriptor: identities[descriptor])

    def filesystem(descriptor):
        if state == "wrong_fs":
            raise OSError("not_cgroup_v2")

    def entry(*_args, **_kwargs):
        if state == "replacement":
            return SimpleNamespace(st_ino=IDENTITY.leaf_inode + 1)
        raise FileNotFoundError("original entry absent")

    def control(descriptor, name):
        assert (descriptor, name) == (12, "cgroup.events")
        if state == "denied":
            raise PermissionError("not removal evidence")
        if state == "renamed":
            return 77
        raise FileNotFoundError("removed kernfs node has no control files")

    monkeypatch.setattr(linux, "_verify_cgroup2", filesystem)
    monkeypatch.setattr(linux, "_open_control", control)
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        stat=entry, close=closed.append, fstat=lambda _fd: SimpleNamespace(st_nlink=2),
    ))
    if state in {"denied", "wrong_inode", "wrong_fs"}:
        with pytest.raises(OSError):
            owned.removed()
    else:
        assert owned.removed() is (state == "removed")
    assert closed == ([77] if state == "renamed" else [])


def test_bounded_control_read_rejects_extra_byte_and_closes_handle(monkeypatch):
    calls, closed = [], []

    def read(descriptor, count):
        calls.append((descriptor, count))
        return b"12345"

    monkeypatch.setattr(linux, "_open_control", lambda *_args: 77)
    monkeypatch.setattr(linux, "os", SimpleNamespace(read=read, close=closed.append))
    with pytest.raises(OSError, match="cgroup_control_too_large"):
        linux._read_control(1, "memory.peak", 4)
    assert calls == [(77, 5)] and closed == [77]


def test_native_filesystem_magic_and_platform_are_required(monkeypatch):
    def fstatfs(descriptor, output):
        assert descriptor == 4
        ctypes.cast(output, ctypes.POINTER(ctypes.c_long))[0] = 0x01021994  # tmpfs, not cgroup2
        return 0

    monkeypatch.setattr(linux.ctypes, "CDLL", lambda *_args, **_kwargs: SimpleNamespace(fstatfs=fstatfs))
    with pytest.raises(OSError, match="not_cgroup_v2"):
        linux._verify_cgroup2(4)
    monkeypatch.setattr(linux, "sys", SimpleNamespace(platform="unsupported-test"))
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        linux._require_linux()


def test_missing_delegation_never_creates_or_changes_parent_controls(monkeypatch):
    calls = []
    monkeypatch.setattr(linux, "_open_absolute_directory", lambda path: 10)
    values = {"cgroup.type": "domain\n", "cgroup.controllers": "memory\n", "cgroup.subtree_control": "cpu\n"}
    monkeypatch.setattr(linux, "_read_control", lambda _descriptor, name: values[name])
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        close=lambda descriptor: calls.append(("close", descriptor)),
        mkdir=lambda *_args, **_kwargs: calls.append(("mkdir",)),
    ))
    with pytest.raises(OSError, match="memory_not_delegated_to_children"):
        linux._create_owned_cgroup("/delegated/test")
    assert calls == [("close", 10)]
