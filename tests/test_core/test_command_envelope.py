"""Local command ownership fixtures; no network, corpus or performance measurement."""

import ctypes as ct
import json
import os
import subprocess
import sys
import sysconfig
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope as envelope

_MIB = 1024 * 1024
_SOURCE = str(Path(__file__).resolve().parents[2] / "src")
_PACKAGES = sysconfig.get_paths()["purelib"]
_PYTHON = getattr(sys, "_base_executable", sys.executable)
_native = pytest.mark.skipif(os.name != "nt", reason="Windows command Job Object backend")


@pytest.fixture(autouse=True)
def windows_backend_dispatch(monkeypatch):
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))


class _Api:
    def __init__(self, *, interrupt=None, console=0):
        self.interrupt = interrupt
        self.console = console
        self.closed = []
        self.attributes = {}
        self.duplicates = []
        self.flags = None
        self.streams = None

    def GetCurrentProcess(self):
        return 1

    def GetStdHandle(self, standard):
        return 20 - standard

    def GetConsoleCP(self):
        return self.console

    def DuplicateHandle(self, _current, source, _target, output, *_args):
        output._obj.value = source + 100
        self.duplicates.append(source + 100)
        if self.interrupt == "duplicate":
            raise KeyboardInterrupt
        return 1

    def InitializeProcThreadAttributeList(self, storage, count, _flags, required):
        assert count == 2
        required._obj.value = 256
        return int(storage is not None)

    def UpdateProcThreadAttribute(self, _storage, _flags, kind, value, size, *_args):
        self.attributes[kind] = tuple(value)
        assert size == len(value) * ct.sizeof(ct.c_void_p)
        return 1

    def DeleteProcThreadAttributeList(self, _storage):
        pass

    def CreateProcessW(self, _program, _command, _pa, _ta, inherit, flags, _env, _cwd,
                       startup, result):
        assert inherit is True
        self.flags = flags
        info = startup._obj.startup
        self.streams = (info.stdin, info.stdout, info.stderr)
        assert info.flags & 0x100 and info.flags & 0x1 and info.show == 0
        result._obj.process, result._obj.thread, result._obj.pid = 201, 202, 203
        if self.interrupt == "create":
            raise KeyboardInterrupt
        return 1

    def IsProcessInJob(self, process, job, member):
        assert (process, job) == (201, 91)
        member._obj.value = 1
        return 1

    def WaitForSingleObject(self, _handle, _milliseconds):
        return 0

    def CloseHandle(self, handle):
        self.closed.append(handle)
        return 1


def _owned_fake(monkeypatch, **options):
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace())
    owner = envelope._OwnedCommand()
    owner.api = _Api(**options)
    owner.job = SimpleNamespace(job=91, close=lambda _grace: None)
    return owner


def test_unsupported_platform_never_launches_unrestricted_child(monkeypatch):
    monkeypatch.setattr(envelope, "os", SimpleNamespace(name="posix"))

    def forbidden(*_args, **_kwargs):
        raise AssertionError("unsupported mode must not launch")

    monkeypatch.setattr(envelope.memory, "WindowsMemoryJob", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    result = envelope.run_command(("fixture",), 64 * _MIB)
    assert result.status == "start_failed"
    assert result.code == "command_memory_limit_unavailable"
    assert result.child_pid is None and result.cleanup_confirmed


@pytest.mark.parametrize("phase", ["setup", "launch", "monitor"])
def test_boundary_failure_is_source_free_and_always_closes(monkeypatch, phase):
    calls = []

    class Owner:
        job = None
        pid = None
        peak = None

        def setup(self, _limit):
            calls.append("setup")
            if phase == "setup":
                raise envelope._CommandFailure("start_failed", "command_memory_limit_unavailable")
            self.job = object()

        def launch(self, _argv):
            calls.append("launch")
            if phase == "launch":
                raise RuntimeError("private-source-path-and-secret")
            self.pid = 203

        def check(self):
            raise envelope._CommandFailure("monitor_failed", "command_memory_monitor_failed")

        def close(self, _grace):
            calls.append("close")

    monkeypatch.setattr(envelope, "_OwnedCommand", Owner)
    result = envelope.run_command(("private-source-path-and-secret",), 64 * _MIB)
    assert calls[-1] == "close" and result.cleanup_confirmed
    assert result.status == ("monitor_failed" if phase == "monitor" else "start_failed")
    assert result.exit_code is None and "private-source" not in repr(result)


def test_launch_uses_atomic_job_and_only_explicit_standard_handles(monkeypatch):
    for console in (0, 65001):
        owner = _owned_fake(monkeypatch, console=console)
        owner.launch(("fixture.exe", "argument with spaces"))
        api = owner.api
        assert api.attributes == {
            envelope._JOB_LIST: (91,), envelope._HANDLE_LIST: tuple(api.duplicates),
        }
        assert api.streams == tuple(api.duplicates)
        assert api.flags & envelope._EXTENDED_STARTUPINFO_PRESENT
        assert bool(api.flags & envelope._CREATE_NO_WINDOW) is (console == 0)
        assert bool(api.flags & envelope._CREATE_NEW_PROCESS_GROUP) is bool(console)
        assert set(api.duplicates) <= set(api.closed) and 202 in api.closed
        owner.close(1)
        assert owner.process is owner.thread is None


@pytest.mark.parametrize("boundary", ["duplicate", "create"])
def test_populated_handles_are_owned_even_when_native_call_interrupts(monkeypatch, boundary):
    owner = _owned_fake(monkeypatch, interrupt=boundary)
    with pytest.raises(KeyboardInterrupt):
        owner.launch(("fixture.exe",))
    api = owner.api
    owner.close(1)
    assert set(api.duplicates) <= set(api.closed)
    if boundary == "create":
        assert {201, 202} <= set(api.closed) and owner.pid == 203
        assert not owner.duplicates and owner.process is owner.thread is None


def test_private_startup_handles_are_inherited_without_becoming_standard_streams(monkeypatch):
    owner = _owned_fake(monkeypatch)
    owner.launch(("fixture.exe", "51", "52"), inherited_handles=(51, 52))
    assert owner.api.attributes[envelope._HANDLE_LIST] == (*owner.api.duplicates, 51, 52)
    assert owner.api.streams == tuple(owner.api.duplicates)
    assert 51 not in owner.api.closed and 52 not in owner.api.closed
    owner.close(1)


def test_cleanup_failure_overrides_cancel_and_retains_exact_ownership(monkeypatch):
    owner = _owned_fake(monkeypatch)
    owner.process, owner.pid = 201, 203
    monkeypatch.setattr(owner, "setup", lambda _limit: None)
    monkeypatch.setattr(owner, "launch", lambda _argv: None)
    fail_close = True

    def close_job(_grace):
        if fail_close:
            raise envelope.memory.MemoryJobCleanupError()

    owner.job.close = close_job
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda: owner)

    def cancel(_pid):
        raise KeyboardInterrupt

    try:
        result = envelope.run_command(("fixture.exe",), 64 * _MIB, on_started=cancel)
        assert result.status == "cleanup_failed" and not result.cleanup_confirmed
        assert owner in envelope._unreaped_commands and owner.process == 201
    finally:
        fail_close = False
        owner.close(1)
    assert owner not in envelope._unreaped_commands and owner.process is None


def test_nested_memory_messages_do_not_override_outer_peak(monkeypatch):
    owner = envelope._OwnedCommand()
    messages = iter((9, 10, 11))

    def poll(_port, message, _key, _overlap, _timeout):
        try:
            message._obj.value = next(messages)
            return 1
        except StopIteration:
            return 0

    owner.api = SimpleNamespace(GetQueuedCompletionStatus=poll)
    owner.job = SimpleNamespace(
        api=owner.api, job=91, port=92, spec=SimpleNamespace(limit_bytes=1000),
        notification_bytes=900,
    )
    info = SimpleNamespace(basic=SimpleNamespace(flags=envelope.memory._LIMIT_FLAGS),
                           job_memory=1000, peak_job=500)
    monkeypatch.setattr(envelope.memory, "_query", lambda *_args: info)
    monkeypatch.setattr(ct, "get_last_error", lambda: 258, raising=False)
    owner.check()
    assert owner.peak == 500
    info.peak_job = 901
    with pytest.raises(envelope._CommandFailure) as caught:
        owner.check()
    assert caught.value.status == "resource_limit"


def _wait_file(path, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return json.loads(path.read_text())
            except (ValueError, OSError):
                pass
        time.sleep(0.01)
    raise AssertionError("bounded fixture did not publish readiness")


def _assert_denied(path, status):
    """The allocation was refused: the child says so, unless the limit stopped it before it could."""
    if status == "resource_limit":
        assert not path.exists() or path.read_text() in {"", '{"denied": true}'}
    else:
        assert _wait_file(path) == {"denied": True}


def _assert_gone(pid):
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.OpenProcess.argtypes = [ct.c_uint32, ct.c_int32, ct.c_uint32]
    api.OpenProcess.restype = ct.c_void_p
    api.WaitForSingleObject.argtypes = [ct.c_void_p, ct.c_uint32]
    api.WaitForSingleObject.restype = ct.c_uint32
    api.CloseHandle.argtypes = [ct.c_void_p]
    handle = api.OpenProcess(0x100000, False, pid)
    if handle:
        try:
            assert api.WaitForSingleObject(handle, 1000) == 0, "owned process remains alive"
        finally:
            api.CloseHandle(handle)


def _child_code(body):
    return f"import sys; sys.path[0:0] = [{_SOURCE!r}, {_PACKAGES!r}];\n" + body


_DESCENDANT = """
import json, os, pathlib, subprocess, sys, time
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    creationflags=subprocess.CREATE_NO_WINDOW)
pathlib.Path(sys.argv[1]).write_text(json.dumps([os.getpid(), child.pid]))
"""


@_native
def test_native_first_code_is_in_named_job_and_root_exit_cleans_descendant(tmp_path, monkeypatch):
    ready = tmp_path / "membership.json"
    original = envelope._OwnedCommand.launch

    def launch_with_name(owner, argv):
        return original(owner, (*argv, owner.job.spec.name))

    monkeypatch.setattr(envelope._OwnedCommand, "launch", launch_with_name)
    body = """
import ctypes as ct
from bundleInspector.core import worker_memory as memory
api = memory._api()
job = api.OpenJobObjectW(4, False, sys.argv[2])
member = ct.c_int32()
assert job and api.IsProcessInJob(api.GetCurrentProcess(), job, ct.byref(member)) and member.value
api.CloseHandle(job)
""" + _DESCENDANT + "time.sleep(0.2)\nsys.exit(7)\n"
    result = envelope.run_command((_PYTHON, "-c", _child_code(body), str(ready)),
                                  256 * _MIB, stop_grace=2)
    pids = _wait_file(ready)
    assert result.status == "process_exited" and result.exit_code == 7
    assert result.cleanup_confirmed and result.child_pid == pids[0]
    assert 0 < result.peak_committed_bytes < 256 * _MIB
    for pid in pids:
        _assert_gone(pid)


@_native
def test_native_wall_deadline_cleans_child_and_grandchild(tmp_path):
    ready = tmp_path / "deadline.json"
    result = envelope.run_command(
        (_PYTHON, "-c", _child_code(_DESCENDANT + "time.sleep(8)\n"), str(ready)),
        256 * _MIB, timeout_s=2, stop_grace=2,
    )
    assert result.status == "timed_out" and result.code == "command_timeout"
    assert result.exit_code is None and result.cleanup_confirmed
    for pid in _wait_file(ready):
        _assert_gone(pid)


@_native
def test_native_cancel_and_status_callback_failure_clean_descendants(tmp_path):
    for status in ("cancelled", "status_failed"):
        ready = tmp_path / f"{status}.json"
        pids = []

        def interrupt(pid, pids=pids, ready=ready, status=status):
            pids.extend(_wait_file(ready))
            assert pid == pids[0]
            if status == "cancelled":
                raise KeyboardInterrupt
            raise ValueError("private callback details")

        result = envelope.run_command(
            (_PYTHON, "-c", _child_code(_DESCENDANT + "time.sleep(7)\n"), str(ready)),
            256 * _MIB, on_started=interrupt, stop_grace=2,
        )
        assert result.status == status and result.cleanup_confirmed
        assert result.exit_code is None and "private callback" not in repr(result)
        for pid in pids:
            _assert_gone(pid)


@_native
def test_native_outer_allocation_denial_and_nested_limit_leave_sibling_alive(tmp_path):
    sibling = subprocess.Popen(
        [_PYTHON, "-c", "import time; time.sleep(8)"], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    allocation = """
import ctypes as ct, json, pathlib
api = ct.WinDLL('kernel32', use_last_error=True)
api.VirtualAlloc.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_uint32, ct.c_uint32]
api.VirtualAlloc.restype = ct.c_void_p
address = api.VirtualAlloc(None, 1024 * 1024 * 1024, 0x3000, 4)
pathlib.Path(sys.argv[1]).write_text(json.dumps({'denied': not bool(address)}))
sys.exit(0 if not address else 3)
"""
    try:
        direct = tmp_path / "direct.json"
        result = envelope.run_command(
            (_PYTHON, "-c", _child_code(allocation), str(direct)), 256 * _MIB, stop_grace=2,
        )
        assert result.status in {"process_exited", "resource_limit"}, result
        _assert_denied(direct, result.status)
        if result.status == "process_exited":
            assert result.exit_code == 0
        else:
            assert result.code == "command_memory_limit" and result.exit_code is None
        assert result.cleanup_confirmed and sibling.poll() is None
        nested = tmp_path / "nested.json"
        # Windows can count a denied allocation in lifetime peak accounting.
        # Keep that attempted nested peak below the outer threshold as well.
        inner = _child_code(allocation.replace("1024 * 1024 * 1024", str(512 * _MIB)))
        body = f"""
import json, pathlib
from bundleInspector.core.command_envelope import run_command
result = run_command((sys.executable, '-c', {inner!r}, sys.argv[1]), {256 * _MIB}, stop_grace=2)
pathlib.Path(sys.argv[2]).write_text(json.dumps(result.status))
assert result.status in ('process_exited', 'resource_limit') and result.cleanup_confirmed
"""
        outer = envelope.run_command(
            (_PYTHON, "-c", _child_code(body), str(nested), str(tmp_path / "status.json")),
            1024 * _MIB, stop_grace=2,
        )
        assert outer.status == "process_exited" and outer.exit_code == 0, outer
        _assert_denied(nested, _wait_file(tmp_path / "status.json"))
        assert outer.cleanup_confirmed and outer.peak_committed_bytes < 1024 * _MIB * 9 // 10
        assert sibling.poll() is None
    finally:
        if sibling.poll() is None:
            sibling.terminate()
        sibling.wait(timeout=2)


@_native
def test_native_supervisor_death_kills_owned_command_and_descendant(tmp_path):
    ready = tmp_path / "supervisor.json"
    child = _child_code(_DESCENDANT + "time.sleep(7)\n")
    supervisor_code = _child_code(f"""
from bundleInspector.core.command_envelope import run_command
run_command((sys.executable, '-c', {child!r}, sys.argv[1]), {256 * _MIB}, stop_grace=2)
""")
    supervisor = subprocess.Popen(
        [_PYTHON, "-c", supervisor_code, str(ready)], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        pids = _wait_file(ready)
        assert supervisor.poll() is None
        supervisor.terminate()
        supervisor.wait(timeout=2)
        for pid in pids:
            _assert_gone(pid)
    finally:
        if supervisor.poll() is None:
            supervisor.terminate()
        supervisor.wait(timeout=2)
