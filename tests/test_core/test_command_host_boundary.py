"""External service-boundary contracts with fake kernel/service-manager evidence."""

import stat
import subprocess
from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope_linux as linux
from bundleInspector.core import command_host_boundary as host

_UNIT = "fixture.service"
_GROUP = "/system.slice/fixture.service"
_MEMBERSHIP = _GROUP + "/supervisor"
_PARENT = "/sys/fs/cgroup" + _GROUP
_INVOCATION = "a" * 32


def _properties():
    return {
        "Id": _UNIT, "LoadState": "loaded", "ActiveState": "active", "Type": "exec",
        "MainPID": "42", "ExecMainPID": "42", "InvocationID": _INVOCATION,
        "ControlGroup": _GROUP, "Delegate": "yes", "DelegateControllers": "cpu memory pids",
        "DelegateSubgroup": "supervisor", "MemoryMax": "1000", "StartupMemoryMax": "1000",
        "MemorySwapMax": "0", "StartupMemorySwapMax": "0", "OOMPolicy": "kill",
        "KillMode": "control-group", "SendSIGKILL": "yes", "NotifyAccess": "none",
    }


def _fixture(monkeypatch):
    events = []
    controls = {
        "memory.max": "1000", "memory.swap.max": "0", "memory.oom.group": "1",
        "cgroup.type": "domain", "cgroup.controllers": "cpu memory pids",
        "cgroup.subtree_control": "memory", "cgroup.procs": "42\n",
        "memory.peak": "100", "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
    }

    class Directory:
        def __init__(self, path):
            self.path, self.closed = path, False
            events.append(("open", path))

        def verify(self):
            assert not self.closed
            events.append(("verify", self.path))

        def read(self, name):
            events.append(("read", self.path, name))
            return controls[name]

        def close(self):
            self.closed = True
            events.append(("close", self.path))

    def query(unit, *, user_manager):
        assert unit == _UNIT
        assert ("read", _PARENT, "memory.max") in events
        assert ("read", _PARENT, "memory.events") in events
        events.append(("query", user_manager))
        return _properties()

    monkeypatch.setattr(host, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(host, "os", SimpleNamespace(name="posix", getpid=lambda: 42, environ={"INVOCATION_ID": _INVOCATION}))
    monkeypatch.setattr(host, "_current_cgroup", lambda: _MEMBERSHIP)
    monkeypatch.setattr(host, "_cgroup_mount", lambda: ("17", "0:26", "cgroup2"))
    monkeypatch.setattr(host, "_PinnedDirectory", Directory)
    monkeypatch.setattr(host, "_query_service", query)
    monkeypatch.setattr(linux, "_require_launch_context", lambda: None)
    return controls, events


def test_verified_service_covers_supervisor_and_only_releases_query_handles(monkeypatch):
    controls, events = _fixture(monkeypatch)
    boundary = host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT, user_manager=True)
    assert boundary.includes_supervisor and boundary.creation_provenance == "systemd-type-exec-main-process"
    assert boundary.backend == "linux-systemd-service" and boundary.memory_metric == "cgroup_memory_bytes"
    assert boundary.limit_bytes == 1000 and boundary.observed_peak_bytes() == 100
    controls["memory.peak"] = "123"
    boundary.check()
    assert boundary.observed_peak_bytes() == 123
    assert events.count(("query", True)) == 1  # Runtime checking never spawns another helper.
    boundary.close()
    assert len([event for event in events if event[0] == "close"]) == 3
    assert not any(event[0] in {"write", "kill", "remove", "move"} for event in events)
    boundary.close()
    with pytest.raises(host.HostBoundaryError, match="command_memory_monitor_failed"):
        boundary.check()


@pytest.mark.parametrize("field,value", [
    ("Type", "simple"), ("MainPID", "43"), ("ExecMainPID", "43"),
    ("InvocationID", "b" * 32), ("ControlGroup", "/other.service"),
    ("NotifyAccess", "all"), ("DelegateControllers", "cpu pids"),
    ("DelegateSubgroup", "other"), ("StartupMemoryMax", "infinity"),
    ("StartupMemorySwapMax", "infinity"), ("OOMPolicy", "continue"),
    ("OOMPolicy", "stop"), ("KillMode", "process"), ("SendSIGKILL", "no"),
])
def test_current_membership_cannot_replace_service_creation_and_limit_evidence(monkeypatch, field, value):
    _controls, events = _fixture(monkeypatch)
    values = _properties()
    values[field] = value
    monkeypatch.setattr(host, "_query_service", lambda *_a, **_k: values)
    with pytest.raises(host.HostBoundaryError) as caught:
        host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)
    assert caught.value.status == "start_failed"
    assert caught.value.code == "command_memory_limit_unavailable"
    assert len([event for event in events if event[0] == "close"]) == 3


def test_kernel_cap_is_required_before_service_query_helper(monkeypatch):
    controls, _events = _fixture(monkeypatch)
    controls["memory.max"] = "max"
    monkeypatch.setattr(host, "_query_service", lambda *_a, **_k: pytest.fail("uncapped query"))
    with pytest.raises(host.HostBoundaryError, match="command_memory_limit_unavailable"):
        host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)


@pytest.mark.parametrize("unit,parent", [
    ("fixture.scope", _PARENT), ("../fixture.service", _PARENT),
    (_UNIT, "/sys/fs/cgroup/sibling"), (_UNIT, _PARENT + "-sibling"),
])
def test_scope_and_sibling_delegation_never_launch_query(monkeypatch, unit, parent):
    _fixture(monkeypatch)
    monkeypatch.setattr(host, "_query_service", lambda *_a, **_k: pytest.fail("query"))
    with pytest.raises(host.HostBoundaryError, match="command_memory_limit_unavailable"):
        host.verify_systemd_host_boundary(unit, 1000, cgroup_parent=parent)


def test_descendant_delegated_parent_is_checked_inside_same_outer_boundary(monkeypatch):
    _fixture(monkeypatch)
    boundary = host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT + "/workers")
    assert boundary._delegated.path == _PARENT + "/workers"
    boundary.close()


@pytest.mark.parametrize("change", ["cap", "delegation", "members", "peak_regression", "event_regression", "mount", "membership", "identity"])
def test_runtime_identity_settings_and_counter_loss_fail_closed(monkeypatch, change):
    controls, _events = _fixture(monkeypatch)
    controls["memory.events"] = "low 1\nhigh 0\nmax 0\noom 0\noom_kill 0\n"
    boundary = host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)
    if change == "cap":
        controls["memory.max"] = "2000"
    elif change == "delegation":
        controls["cgroup.subtree_control"] = "cpu"
    elif change == "members":
        controls["cgroup.procs"] = "42\nnot-a-pid\n"
    elif change == "peak_regression":
        controls["memory.peak"] = "99"
    elif change == "event_regression":
        controls["memory.events"] = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"
    elif change == "mount":
        monkeypatch.setattr(host, "_cgroup_mount", lambda: ("18", "0:26", "cgroup2"))
    elif change == "membership":
        monkeypatch.setattr(host, "_current_cgroup", lambda: "/other/supervisor")
    else:
        def changed():
            raise OSError("private path")

        boundary._outer.verify = changed
    try:
        with pytest.raises(host.HostBoundaryError) as caught:
            boundary.check()
        assert caught.value.status == "monitor_failed"
        assert str(caught.value) == "command_memory_monitor_failed"
    finally:
        boundary.close()


@pytest.mark.parametrize("breach", ["peak", "event"])
def test_outer_limit_breach_preserves_peak_and_latches_without_outer_cleanup(monkeypatch, breach):
    controls, events = _fixture(monkeypatch)
    boundary = host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)
    controls["memory.peak"] = "901" if breach == "peak" else "201"
    if breach == "event":
        controls["memory.events"] = "low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\n"
    with pytest.raises(host.HostBoundaryError) as caught:
        boundary.check()
    assert (caught.value.status, caught.value.code) == ("resource_limit", "command_memory_limit")
    assert boundary.observed_peak_bytes() == (901 if breach == "peak" else 201)
    controls["memory.peak"] = "0"
    with pytest.raises(host.HostBoundaryError, match="command_memory_limit"):
        boundary.check()
    assert not any(event[0] == "close" for event in events)
    boundary.close()


def test_windows_request_cannot_assert_pre_interpreter_provenance(monkeypatch):
    monkeypatch.setattr(host, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(host, "_query_service", lambda *_a, **_k: pytest.fail("query"))
    with pytest.raises(host.HostBoundaryError, match="command_memory_limit_unavailable"):
        host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)


def test_unsettled_previous_query_prevents_new_admission(monkeypatch):
    _fixture(monkeypatch)
    retained = object()
    host._unreaped_queries.append(retained)
    monkeypatch.setattr(host, "_query_service", lambda *_a, **_k: pytest.fail("new query"))
    try:
        with pytest.raises(host.HostBoundaryError) as caught:
            host.verify_systemd_host_boundary(_UNIT, 1000, cgroup_parent=_PARENT)
        assert caught.value.status == "cleanup_failed"
    finally:
        host._unreaped_queries.remove(retained)


def _query_fixture(monkeypatch, *, chunks, running=False, cleanup_fails=False):
    calls = []
    pieces = list(chunks)

    class Output:
        def fileno(self):
            return 55

        def close(self):
            calls.append("stdout-close")

    class Process:
        stdout = Output()

        def poll(self):
            return None if running else 0

        def kill(self):
            calls.append("kill-exact-child")

        def wait(self, timeout):
            calls.append(("reap", timeout))
            if cleanup_fails:
                raise subprocess.TimeoutExpired("private", timeout)
            return 0

    process = Process()

    def launch(arguments, **kwargs):
        calls.append(("launch", arguments, kwargs))
        return process

    def read(fd, maximum):
        assert fd == 55
        piece = pieces.pop(0)
        assert len(piece) <= maximum
        return piece

    monkeypatch.setattr(host, "_systemctl_descriptor", lambda: 17)
    monkeypatch.setattr(host, "os", SimpleNamespace(
        getuid=lambda: 1000, set_blocking=lambda *args: calls.append(("blocking", *args)),
        read=read, close=lambda fd: calls.append(("fd-close", fd)),
    ))
    monkeypatch.setattr(host, "signal", SimpleNamespace(
        SIGKILL=9, SIGSTOP=19, SIG_BLOCK=1, SIG_SETMASK=2, valid_signals=lambda: {2, 9, 19},
        pthread_sigmask=lambda *args: calls.append(("mask", *args)) or {3},
    ))
    monkeypatch.setattr(host, "select", SimpleNamespace(select=lambda *_args: ([process.stdout], (), ())))
    monkeypatch.setattr(host, "subprocess", SimpleNamespace(Popen=launch, DEVNULL=-3, PIPE=-1))
    return calls, process


def test_query_is_bounded_private_and_uses_only_pinned_read_only_helper(monkeypatch):
    payload = "\n".join(f"{key}={value}" for key, value in _properties().items()).encode()
    calls, _process = _query_fixture(monkeypatch, chunks=[payload, b""])
    assert host._query_service(_UNIT, user_manager=True) == _properties()
    _tag, arguments, options = next(call for call in calls if isinstance(call, tuple) and call[0] == "launch")
    assert arguments[:2] == ["/usr/bin/systemctl", "--user"] and arguments[-2:] == ["--", _UNIT]
    assert "ExecStart" not in " ".join(arguments)
    assert options["executable"] == "/proc/self/fd/17" and options["pass_fds"] == (17,)
    assert options["close_fds"] and options["start_new_session"]
    assert options["env"]["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert "DBUS_SESSION_BUS_ADDRESS" not in options["env"]
    assert calls[-3:] == [("reap", 0.5), "stdout-close", ("fd-close", 17)]
    assert "kill-exact-child" not in calls


@pytest.mark.parametrize("failure", ["timeout", "overflow", "interrupt"])
def test_query_failure_kills_and_reaps_exact_helper_before_return(monkeypatch, failure):
    chunks = [b"x" * 4096] * 8 + [b"x"]
    calls, _process = _query_fixture(monkeypatch, chunks=chunks, running=True)
    if failure == "timeout":
        ticks = iter([0.0, 3.0])
        monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
        expected = TimeoutError
    elif failure == "interrupt":
        def mask(kind, values):
            if kind == 2:
                raise KeyboardInterrupt
            return set()

        host.signal.pthread_sigmask = mask
        expected = KeyboardInterrupt
    else:
        expected = OSError
    with pytest.raises(expected):
        host._query_service(_UNIT, user_manager=False)
    assert calls[-4:] == ["kill-exact-child", ("reap", 0.5), "stdout-close", ("fd-close", 17)]


def test_query_cleanup_failure_retains_exact_owner_and_reports_cleanup_failure(monkeypatch):
    calls, process = _query_fixture(monkeypatch, chunks=[], running=True, cleanup_fails=True)
    ticks = iter([0.0, 3.0])
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    before = len(host._unreaped_queries)
    try:
        with pytest.raises(host.HostBoundaryError) as caught:
            host._query_service(_UNIT, user_manager=False)
        assert caught.value.status == "cleanup_failed"
        assert host._unreaped_queries[-1] == (process, 17)
        assert ("fd-close", 17) not in calls
    finally:
        del host._unreaped_queries[before:]


def test_pinned_directory_adopts_fd_before_identity_check_can_fail(monkeypatch):
    opened = iter([11, 22])
    closed = []
    monkeypatch.setattr(host, "os", SimpleNamespace(
        O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_CLOEXEC=4,
        open=lambda *_a, **_k: next(opened), close=closed.append,
    ))

    def identity(fd):
        if fd == 22:
            raise OSError("private identity")
        return 1, 1

    monkeypatch.setattr(host, "_directory_identity", identity)
    with pytest.raises(OSError):
        host._PinnedDirectory("/bad")
    assert closed == [22, 11]


def test_mount_namespace_alias_and_duplicate_property_are_rejected(monkeypatch):
    monkeypatch.setattr(host, "_read_proc", lambda *_a: "17 1 0:26 /delegated /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
    with pytest.raises(OSError, match="host_cgroup_mount_ambiguous"):
        host._cgroup_mount()
    payload = "\n".join(f"{key}={value}" for key, value in _properties().items()).encode()
    with pytest.raises(ValueError, match="host_service_reply_invalid"):
        host._parse_properties(payload + b"\nType=exec")


def test_proc_read_is_bounded_and_closes_descriptor_on_overflow(monkeypatch):
    closed = []
    monkeypatch.setattr(host, "os", SimpleNamespace(
        O_RDONLY=0, O_CLOEXEC=1, O_NOFOLLOW=2, O_NONBLOCK=4,
        open=lambda *_a: 17, fstat=lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG),
        read=lambda _fd, maximum: b"x" * maximum, close=closed.append,
    ))
    with pytest.raises(OSError, match="host_proc_file_too_large"):
        host._read_proc("/proc/self/cgroup", 4)
    assert closed == [17]
