"""An explicit owned Job narrows sampling without weakening lifetime checks."""

import ctypes
import sys
import threading

import pytest

from bundleInspector.core import process_tree_observer as tree


class API:
    def __init__(self, release):
        self.release = release
        self.handles = {100: "job", 110: 10}
        self.next_handle = 200
        self.members = {10, 20}
        self.births = {10: 1000, 20: 2000, 30: 3000}
        self.parents = {10: 1, 20: 10, 30: 20}
        self.dead = set()
        self.nonmembers = set()
        self.closed = []
        self.failed_close = set()
        self.parent_reads = 0
        self.opened = []
        self.on_parents = self.on_rss = self.on_members = None
        self.fail_duplicate = None

    def close(self, handle):
        assert handle not in {100, 110}
        if handle in self.failed_close:
            return False
        self.closed.append(handle)
        self.handles.pop(handle)
        return True

    def duplicate(self, handle, access):
        assert access == (tree._OWNED_JOB_QUERY if handle == 100 else tree._OWNED_PROCESS_READ)
        if handle == self.fail_duplicate:
            raise OSError("private duplicate details")
        self.next_handle += 1
        self.handles[self.next_handle] = self.handles[handle]
        return self.next_handle

    def job_pids(self, job):
        assert self.handles[job] == "job" and job != 100
        if self.on_members:
            self.on_members()
        return frozenset(self.members)

    def open_process(self, pid):
        self.opened.append(pid)
        self.next_handle += 1
        self.handles[self.next_handle] = pid
        return self.next_handle

    def identity(self, handle, job, pid):
        assert self.handles[handle] == pid and self.handles[job] == "job"
        if pid in self.nonmembers:
            raise OSError("private membership details")
        return None if pid in self.dead else self.births[pid]

    def rss(self, handle):
        assert handle != 110
        if self.on_rss:
            self.on_rss()
        return self.handles[handle] * 100

    def enumerate_parents(self, needed):
        self.parent_reads += 1
        if self.on_parents:
            self.on_parents()
        return {pid: self.parents[pid] for pid in needed if pid in self.parents}


@pytest.fixture
def backend(monkeypatch):
    monkeypatch.setattr(tree, "_OwnedWindowsJobAPI", API)
    return tree._OwnedWindowsJobBackend(job_handle=100, root_process_handle=110, root_pid=10)


def test_stable_members_use_identity_parent_cache_and_only_leased_handles(backend):
    first = backend.snapshot(10, {})
    second = backend.snapshot(10, {10: 1000, 20: 2000})
    assert first == second and first.complete
    assert [(p.pid, p.parent_pid, p.birth_id, p.rss_bytes) for p in first.processes] == [
        (10, 1, 1000, 1000), (20, 10, 2000, 2000),
    ]
    assert backend._api.parent_reads == 1
    assert backend._api.handles == {100: "job", 110: 10}
    assert backend.close()


def test_new_birth_cannot_inherit_parent_cache_and_parent_exit_keeps_owned_child(backend):
    backend.snapshot(10, {})
    backend._api.births[20] = 2500
    backend._api.parents[20] = 99
    result = backend.snapshot(10, {10: 1000, 20: 2000})
    assert result.complete and result.processes[1].parent_pid == 99
    assert result.processes[1].birth_id == 2500 and backend._api.parent_reads == 2
    backend._api.members = {10, 30}
    result = backend.snapshot(10, {})
    assert result.complete and result.processes[1].parent_pid == 20


@pytest.mark.parametrize("change", ["death", "birth", "membership", "missing_parent"])
def test_parent_metadata_admission_is_bracketed_by_live_identity(backend, change):
    def mutate():
        if change == "death":
            backend._api.dead.add(20)
        elif change == "birth":
            backend._api.births[20] += 1
        elif change == "membership":
            backend._api.nonmembers.add(20)
        else:
            del backend._api.parents[20]
    backend._api.on_parents = mutate
    if change == "membership":
        with pytest.raises(OSError):
            backend.snapshot(10, {})
    else:
        result = backend.snapshot(10, {})
        assert not result.complete and all(p.pid != 20 for p in result.processes)
    assert (20, 2000) not in backend._parents
    assert backend._api.handles == {100: "job", 110: 10}


def test_cache_capacity_does_not_drop_current_members(backend, monkeypatch):
    monkeypatch.setattr(tree, "_OWNED_JOB_PARENT_CACHE", 1)
    for _ in range(2):
        result = backend.snapshot(10, {})
        assert result.complete and sum(p.rss_bytes for p in result.processes) == 3000
    assert len(backend._parents) == 1 and backend._api.parent_reads == 2


def test_live_member_work_bound_opens_no_partial_prefix(backend, monkeypatch):
    monkeypatch.setattr(tree, "_OWNED_JOB_MAX_MEMBERS", 1)
    with pytest.raises(OSError, match="member_limit"):
        backend.snapshot(10, {})
    assert not backend._api.opened
    assert backend._api.handles == {100: "job", 110: 10}


def test_membership_churn_and_missing_live_root_remain_incomplete(backend):
    calls = 0
    def change():
        nonlocal calls
        calls += 1
        if calls == 2:
            backend._api.members.add(30)
    backend._api.on_members = change
    assert not backend.snapshot(10, {}).complete
    backend._api.on_members = None
    backend._api.members = {20}
    assert not backend.snapshot(10, {}).complete


def test_root_identity_mismatch_is_rejected_without_native_work(backend):
    assert not backend.snapshot(11, {}).complete
    assert not backend.snapshot(10, {10: 999}).complete
    assert not backend._api.closed


def test_duplicate_failure_closes_successful_first_lease(backend):
    backend._api.fail_duplicate = 110
    with pytest.raises(OSError):
        backend.snapshot(10, {})
    assert backend._api.handles == {100: "job", 110: 10}
    assert backend.close()


def test_partial_lease_cleanup_cannot_be_confirmed_while_release_is_pending(backend):
    backend._api.fail_duplicate = 110
    entered, finish = threading.Event(), threading.Event()
    close = backend._api.close
    errors = []
    def delayed_close(handle):
        entered.set()
        assert finish.wait(3)
        return close(handle)
    backend._api.close = delayed_close
    def read():
        try:
            backend.snapshot(10, {})
        except OSError as error:
            errors.append(str(error))
    thread = threading.Thread(target=read)
    thread.start()
    try:
        assert entered.wait(2)
        backend.revoke()
        assert not backend.close()
    finally:
        finish.set()
        thread.join(3)
    assert errors and not thread.is_alive() and backend.close()
    assert backend._api.handles == {100: "job", 110: 10}


def test_close_failure_is_retained_and_retried(backend):
    backend._api.failed_close.add(201)
    with pytest.raises(OSError, match="handle_close_failed"):
        backend.snapshot(10, {})
    assert not backend.close() and backend._failed_handles == [201]
    with pytest.raises(OSError, match="lifetime_invalid"):
        backend.snapshot(10, {})
    backend._api.failed_close.clear()
    assert backend.close() and backend._api.handles == {100: "job", 110: 10}


def test_revoke_during_blocked_read_never_waits_or_publishes_late(backend):
    entered, finish = threading.Event(), threading.Event()
    errors = []
    def block():
        entered.set()
        assert finish.wait(3)
    backend._api.on_parents = block
    def read():
        try:
            backend.snapshot(10, {})
        except OSError as error:
            errors.append(str(error))
    thread = threading.Thread(target=read)
    thread.start()
    try:
        assert entered.wait(2)
        backend.revoke()
        assert not backend.close()  # no wait on the blocked native reader
        # Original owner handles may close/recycle; leases retain native objects.
        backend._api.handles.pop(100)
        backend._api.handles.pop(110)
    finally:
        finish.set()
        thread.join(3)
    assert not thread.is_alive() and errors == ["owned_observation_lifetime_invalid"]
    assert backend.close() and not backend._api.handles


@pytest.mark.parametrize("fault", ["memory", "members"])
def test_native_faults_raise_even_when_root_exits(backend, fault):
    def fail(*_args):
        backend._api.dead.add(10)
        raise OSError("private fault detail")
    if fault == "memory":
        backend._api.rss = fail
    else:
        backend._api.job_pids = fail
    with pytest.raises(OSError):
        backend.snapshot(10, {})
    assert backend._api.handles == {100: "job", 110: 10}


@pytest.mark.parametrize("kind", ["valid", "growth", "duplicate", "zero", "short", "truncated", "overflow", "error"])
def test_native_variable_pid_list_validates_full_buffer(kind, monkeypatch):
    calls = []
    if sys.platform != "win32":
        # The error code of the last call, which ctypes keeps itself on Windows only.
        errors = [0]
        monkeypatch.setattr(ctypes, "set_last_error", lambda code: errors.__setitem__(0, code), raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: errors[0], raising=False)

    class Kernel:
        def QueryInformationJobObject(self, job, information, buffer, size, returned):
            assert job == 71 and information == 3
            calls.append(size)
            pids = [10, 20]
            assigned = listed = 2
            success = kind != "error"
            error = 5
            if kind == "growth" and len(calls) == 1:
                assigned, listed, success, error = 70, 64, False, 234
                pids = list(range(1, 65))
            elif kind == "growth":
                pids = list(range(1, 71))
                assigned = listed = 70
            elif kind == "duplicate":
                pids = [10, 10]
            elif kind == "zero":
                pids = [0, 20]
            elif kind == "truncated":
                assigned = 3
            elif kind == "overflow":
                assigned, listed, success, error = 4097, 0, False, 234
                pids = []
            width = ctypes.sizeof(ctypes.c_size_t)
            raw = assigned.to_bytes(4, "little") + listed.to_bytes(4, "little")
            raw += b"".join(pid.to_bytes(width, "little") for pid in pids)
            ctypes.memmove(buffer, raw, len(raw))
            ctypes.cast(returned, ctypes.POINTER(tree.wintypes.DWORD))[0] = 7 if kind == "short" else len(raw)
            ctypes.set_last_error(error)
            return success
    api = object.__new__(tree._OwnedWindowsJobAPI)
    api.kernel = Kernel()
    if kind in {"valid", "growth"}:
        result = api.job_pids(71)
        assert result == (frozenset({10, 20}) if kind == "valid" else frozenset(range(1, 71)))
        assert len(calls) == (2 if kind == "growth" else 1)
    else:
        with pytest.raises(OSError):
            api.job_pids(71)
