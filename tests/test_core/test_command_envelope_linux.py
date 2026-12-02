"""Linux command ownership contracts with fake OS calls; never fork or use cgroups."""

import errno
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope_linux as linux
from bundleInspector.core import worker_memory as memory
from bundleInspector.core.command_envelope import _CommandFailure
from bundleInspector.storage.worker_transport import WorkerResourceError


@contextmanager
def _entries(names):
    yield iter(SimpleNamespace(name=str(name)) for name in names)


def _raise(error):
    raise error


def _context(monkeypatch):
    native = SimpleNamespace(
        name="posix", environ={}, getpid=lambda: 41,
        fork=lambda: pytest.fail("native fork"), pidfd_open=lambda *_a: pytest.fail("native pidfd"),
        waitpid=lambda *_a: pytest.fail("native waitpid"), execvpe=lambda *_a: pytest.fail("native exec"),
        scandir=lambda _path: _entries([41]),
    )
    signals = SimpleNamespace(
        SIGCHLD=17, SIG_DFL=0, getsignal=lambda _kind: 0,
        pidfd_send_signal=lambda *_a: pytest.fail("native signal"),
        pthread_sigmask=lambda *_a: pytest.fail("native mask"),
    )
    thread = object()
    monkeypatch.setattr(linux, "os", native)
    monkeypatch.setattr(linux, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(linux, "signal", signals)
    monkeypatch.setattr(linux, "threading", SimpleNamespace(
        current_thread=lambda: thread, main_thread=lambda: thread,
    ))
    return native, signals


def test_single_thread_default_reaper_context_is_required_without_native_calls(monkeypatch):
    _context(monkeypatch)
    linux._require_launch_context()


@pytest.mark.parametrize("fault", [
    "platform", "os", "missing_fork", "missing_pidfd", "foreign_thread", "nested",
    "sigchld", "missing_task", "foreign_task", "multiple_tasks", "inventory_error",
])
def test_unsupported_launch_context_fails_before_creating_owner(monkeypatch, fault):
    native, signals = _context(monkeypatch)
    if fault == "platform":
        linux.sys.platform = "darwin"
    elif fault == "os":
        native.name = "nt"
    elif fault.startswith("missing_") and fault != "missing_task":
        delattr(native, "fork" if fault == "missing_fork" else "pidfd_open")
    elif fault == "foreign_thread":
        linux.threading.current_thread = object
    elif fault == "nested":
        native.environ[linux.COMMAND_CGROUP_MARKER] = "1"
    elif fault == "sigchld":
        signals.getsignal = lambda _kind: 1
    elif fault == "inventory_error":
        native.scandir = lambda _path: _raise(OSError("private path"))
    else:
        names = {"missing_task": [], "foreign_task": [42], "multiple_tasks": [41, 42]}[fault]
        native.scandir = lambda _path: _entries(names)
    with pytest.raises(_CommandFailure) as caught:
        linux._require_launch_context()
    assert (caught.value.status, caught.value.code) == (
        "start_failed", "command_memory_limit_unavailable",
    )


def test_inherited_descriptors_use_cloexec_without_invalidating_python_owners(monkeypatch):
    marked = []

    def mark(fd, inheritable):
        marked.append((fd, inheritable))
        if fd == 99:  # descriptor owned by the already-closed scandir iterator
            raise OSError(errno.EBADF, "closed")

    monkeypatch.setattr(linux, "os", SimpleNamespace(
        scandir=lambda _path: _entries([0, 1, 2, 3, 7, 99]), set_inheritable=mark,
        close=lambda _fd: pytest.fail("raw close would invalidate inherited Python owners"),
    ))
    linux._prepare_inherited_descriptors()
    assert marked == [(3, False), (7, False), (99, False)]


@pytest.mark.parametrize("names", [["unknown"], ["٣"], list(range(4097))])
def test_descriptor_inventory_is_bounded_and_fail_closed(monkeypatch, names):
    monkeypatch.setattr(linux, "os", SimpleNamespace(scandir=lambda _path: _entries(names)))
    with pytest.raises(OSError, match="command_descriptor_inventory_invalid"):
        linux._prepare_inherited_descriptors()


def test_descriptor_privacy_failure_is_not_ignored(monkeypatch):
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        scandir=lambda _path: _entries([3]),
        set_inheritable=lambda *_a: _raise(OSError(errno.EIO, "private")),
    ))
    with pytest.raises(OSError):
        linux._prepare_inherited_descriptors()


class _Channel:
    def __init__(self, events, name="channel", packet=linux._GO):
        self.events, self.name, self.packet = events, name, packet
        self.closed = False

    def close(self):
        self.closed = True
        self.events.append((self.name, "close"))

    def setblocking(self, value):
        self.events.append((self.name, "blocking", value))

    def fileno(self):
        return 73

    def send(self, packet):
        self.events.append((self.name, "send", packet))
        return len(packet)

    def recv(self, size):
        assert size == 2
        self.events.append((self.name, "receive"))
        return self.packet


@pytest.mark.parametrize("failure", [None, "timeout", "bad_release", "parent_gone", "join"])
def test_child_cannot_pass_join_bind_release_boundary_early(monkeypatch, failure):
    events = []
    channel, parent = _Channel(events), _Channel(events, "parent")
    if failure == "bad_release":
        channel.packet = b"bad"
    spec = SimpleNamespace(guardian=SimpleNamespace(controller_pid=41))
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        setsid=lambda: events.append("setsid"),
        set_inheritable=lambda *args: events.append(("inheritable", *args)),
        getppid=lambda: 42 if failure == "parent_gone" else 41,
    ))
    monkeypatch.setattr(linux, "signal", SimpleNamespace(
        SIG_SETMASK=2, pthread_sigmask=lambda *args: events.append(("mask", *args)),
    ))
    monkeypatch.setattr(linux, "select", SimpleNamespace(
        select=lambda *_args: ([] if failure == "timeout" else [channel], [], []),
    ))
    monkeypatch.setattr(linux, "_prepare_inherited_descriptors", lambda: events.append("private-fds"))

    def join(received):
        assert received is spec
        events.append("join")
        if failure == "join":
            raise WorkerResourceError("asset_os_memory_limit_unavailable")

    monkeypatch.setattr(linux, "join_linux_memory_job", join)
    environment = {"EXISTING": "retained"}
    if failure:
        with pytest.raises((OSError, WorkerResourceError)):
            linux._prepare_child_exec(spec, channel, parent, {3}, environment)
        assert linux.COMMAND_CGROUP_MARKER not in environment
        assert (("channel", "send", linux._READY) in events) is (failure != "join")
    else:
        assert linux._prepare_child_exec(spec, channel, parent, {3}, environment) is environment
        assert environment == {"EXISTING": "retained", linux.COMMAND_CGROUP_MARKER: "1"}
        assert events.index("join") < events.index(("channel", "send", linux._READY))
        assert events.index(("channel", "send", linux._READY)) < events.index(("channel", "receive"))
    assert events[:4] == [("parent", "close"), ("mask", 2, {3}), "setsid", "private-fds"]


def test_child_exec_failure_sends_only_fixed_packet_and_always_exits(monkeypatch):
    events = []
    channel = _Channel(events)
    environment = {linux.COMMAND_CGROUP_MARKER: "1"}
    monkeypatch.setattr(linux, "_prepare_child_exec", lambda *_args: environment)

    def execute(program, argv, received):
        assert program == "private-program" and argv == (program, "private-argument")
        assert received is environment
        raise OSError("private failure detail")

    class Exited(BaseException):
        pass

    def exit_child(code):
        events.append(("exit", code))
        raise Exited

    monkeypatch.setattr(linux, "os", SimpleNamespace(execvpe=execute, _exit=exit_child))
    with pytest.raises(Exited):
        linux._exec_child(("private-program", "private-argument"), object(), channel, None, set(), {})
    assert events == [("channel", "send", linux._FAILED), ("exit", 127)]


@pytest.mark.parametrize("pidfd_fails", [False, True])
def test_fork_records_direct_child_before_pidfd_failure_and_unblocks_last(monkeypatch, pidfd_fails):
    events = []
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.job = SimpleNamespace(spec=object())
    parent, child = _Channel(events, "parent"), _Channel(events, "child")

    def pidfd(pid, flags):
        assert (pid, flags) == (42, 0) and owner.pid == 42
        events.append("pidfd")
        if pidfd_fails:
            raise OSError("pidfd unavailable")
        return 51

    def mask(kind, values):
        events.append(("mask", kind, values))
        return {6}

    monkeypatch.setattr(linux, "os", SimpleNamespace(environ={}, fork=lambda: 42, pidfd_open=pidfd))
    monkeypatch.setattr(linux, "signal", SimpleNamespace(
        SIGKILL=9, SIGSTOP=19, SIG_BLOCK=0, SIG_SETMASK=2,
        valid_signals=lambda: {2, 9, 15, 19}, pthread_sigmask=mask,
    ))
    monkeypatch.setattr(linux, "socket", SimpleNamespace(
        AF_UNIX=1, SOCK_SEQPACKET=5, socketpair=lambda *_args: (parent, child),
    ))
    monkeypatch.setattr(linux, "_require_launch_context", lambda: events.append("validated"))
    if pidfd_fails:
        with pytest.raises(OSError):
            owner._fork_child(("fixture",))
        assert owner.pidfd is None and owner.child_channel is child
    else:
        owner._fork_child(("fixture",))
        assert owner.pidfd == 51 and owner.child_channel is None and child.closed
    assert owner.pid == 42
    assert events[0] == ("mask", 0, {2, 15})
    assert events[-1] == ("mask", 2, {6})


@pytest.mark.parametrize("failure", [None, "no_ready", "bind", "exec"])
def test_parent_binds_exact_child_before_go_and_checks_exec_boundary(monkeypatch, failure):
    events = []
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.channel = _Channel(events)
    owner.pid = 42

    def bind(pid):
        assert pid == 42
        events.append("bind")
        if failure == "bind":
            owner.job._peak = 901
            raise WorkerResourceError("asset_os_memory_limit")

    owner.job = SimpleNamespace(bind_worker=bind, _peak=0)
    packets = iter((b"" if failure == "no_ready" else linux._READY,
                    linux._FAILED if failure == "exec" else b""))
    monkeypatch.setattr(owner, "_fork_child", lambda _argv: events.append("fork"))
    monkeypatch.setattr(owner, "_receive_startup", lambda _deadline: next(packets))
    monkeypatch.setattr(owner, "check", lambda: events.append("check"))
    if failure:
        with pytest.raises(_CommandFailure) as caught:
            owner.launch(("fixture",))
        assert caught.value.status == ("resource_limit" if failure == "bind" else "start_failed")
        assert (("channel", "send", linux._GO) in events) is (failure == "exec")
        if failure == "bind":
            assert owner.peak == 901
    else:
        owner.launch(("fixture",))
        assert events == ["fork", "bind", "check", ("channel", "send", linux._GO), ("channel", "close")]
        assert owner.bound and owner.channel is None


@pytest.mark.parametrize("code,status", [
    ("asset_os_memory_limit", "resource_limit"),
    ("asset_os_memory_monitor_failed", "monitor_failed"),
])
def test_failed_job_check_preserves_latest_validated_peak(code, status):
    owner = linux._OwnedLinuxCommand("/delegated")

    def check():
        owner.job._peak = 901
        raise WorkerResourceError(code)

    owner.job = SimpleNamespace(check=check, _peak=1)
    with pytest.raises(_CommandFailure) as caught:
        owner.check()
    assert caught.value.status == status and owner.peak == 901


@pytest.mark.parametrize("state", ["live_member", "live_outside", "exited", "exit_race"])
def test_root_membership_check_allows_descendants_and_exit_race(monkeypatch, state):
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.pid, owner.bound = 42, True
    members = {42, 43} if state == "live_member" else set()
    owner.job = SimpleNamespace(check=lambda: None, _peak=100, _group=SimpleNamespace(members=lambda: members))
    codes = iter([0] if state == "exited" else [None, 0 if state == "exit_race" else None])
    monkeypatch.setattr(owner, "_poll_child", lambda: next(codes))
    if state == "live_outside":
        with pytest.raises(_CommandFailure, match="command_memory_monitor_failed"):
            owner.check()
    else:
        owner.check()
    assert owner.peak == 100


def test_direct_child_is_reaped_once_and_signal_exit_is_shell_compatible(monkeypatch):
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.pid = 42
    calls = []

    def waitpid(pid, flags):
        calls.append((pid, flags))
        return 42, 9

    monkeypatch.setattr(linux, "os", SimpleNamespace(WNOHANG=1, waitpid=waitpid, waitstatus_to_exitcode=lambda _: -9))
    assert owner._poll_child() == 137
    assert owner._poll_child() == 137 and calls == [(42, 1)] and owner.reaped


@pytest.mark.parametrize("pidfd", [None, 51])
def test_cleanup_owns_tree_before_direct_child_and_uses_exact_signal_authority(monkeypatch, pidfd):
    events = []
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.pid, owner.pidfd = 42, pidfd
    owner.channel, owner.child_channel = _Channel(events), _Channel(events, "child")
    owner.job = SimpleNamespace(close=lambda _grace: events.append("tree-close"))
    states = iter([None, 137])
    monkeypatch.setattr(owner, "_poll_child", lambda: next(states))
    monkeypatch.setattr(linux, "signal", SimpleNamespace(
        SIGKILL=9, pidfd_send_signal=lambda *args: events.append(("pidfd-kill", *args)),
    ))
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        kill=lambda *args: events.append(("child-kill", *args)),
        close=lambda descriptor: events.append(("fd-close", descriptor)),
    ))
    owner.close(1)
    signal_event = ("child-kill", 42, 9) if pidfd is None else ("pidfd-kill", 51, 9)
    assert events[:4] == [("channel", "close"), ("child", "close"), "tree-close", signal_event]
    assert owner.channel is owner.child_channel is owner.pidfd is None
    assert owner not in linux._unreaped_linux_commands


def test_uncertain_tree_cleanup_retains_pidfd_and_owner_until_retry(monkeypatch):
    events = []
    owner = linux._OwnedLinuxCommand("/delegated")
    owner.pid, owner.pidfd = 42, 51
    owner.job = SimpleNamespace(close=lambda _grace: _raise(memory.MemoryJobCleanupError()))
    monkeypatch.setattr(owner, "_poll_child", lambda: 0)
    monkeypatch.setattr(linux, "os", SimpleNamespace(close=lambda fd: events.append(fd)))
    try:
        with pytest.raises(_CommandFailure, match="command_cleanup_failed"):
            owner.close(1)
        assert owner in linux._unreaped_linux_commands and owner.pidfd == 51 and events == []
        owner.job.close = lambda _grace: None
        owner.close(1)
        assert owner not in linux._unreaped_linux_commands and owner.pidfd is None and events == [51]
    finally:
        if owner in linux._unreaped_linux_commands:
            linux._unreaped_linux_commands.remove(owner)


@pytest.mark.parametrize("failure", [None, "setup", "constructor_cleanup", "launch", "limit", "cancel", "status", "cleanup"])
def test_backend_outcomes_are_source_free_and_cleanup_failure_wins(monkeypatch, failure):
    events = []

    class Owner:
        job = None
        pid = None
        peak = None

        def setup(self, limit):
            assert limit == 1024
            if failure in {"setup", "constructor_cleanup"}:
                raise _CommandFailure(
                    "cleanup_failed" if failure == "constructor_cleanup" else "start_failed",
                    "command_cleanup_failed" if failure == "constructor_cleanup" else "command_memory_limit_unavailable",
                )
            self.job = object()

        def launch(self, argv):
            self.pid = 42
            if failure == "launch":
                raise OSError("private source argument")

        def check(self):
            self.peak = 901
            if failure == "limit":
                raise _CommandFailure("resource_limit", "command_memory_limit")

        def wait(self, milliseconds):
            assert milliseconds == 50
            return 7

        def close(self, grace):
            events.append(("close", grace))
            if failure == "cleanup":
                raise KeyboardInterrupt

    owner = Owner()
    monkeypatch.setattr(linux, "_OwnedLinuxCommand", lambda parent: owner)

    def started(pid):
        assert pid == 42
        if failure in {"cancel", "cleanup"}:
            raise KeyboardInterrupt
        if failure == "status":
            raise OSError("private status path")

    result = linux.run_linux_command(
        ("private command",), 1024, cgroup_parent="/private/delegated", on_started=started,
    )
    expected = {
        None: "process_exited", "setup": "start_failed", "constructor_cleanup": "cleanup_failed",
        "launch": "start_failed", "limit": "resource_limit", "cancel": "cancelled",
        "status": "status_failed", "cleanup": "cleanup_failed",
    }[failure]
    assert result.status == expected
    assert result.cleanup_confirmed is (failure not in {"cleanup", "constructor_cleanup"})
    assert result.exit_code == (7 if failure is None else None)
    assert result.backend == "linux-cgroup-v2" and result.memory_metric == "cgroup_memory_bytes"
    assert result.peak_committed_bytes is None and result.peak_memory_bytes == owner.peak
    assert "private" not in repr(result) and events == [("close", 5.0)]


def test_nested_worker_factory_refuses_sibling_migration(monkeypatch):
    monkeypatch.setattr(memory, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(memory, "os", SimpleNamespace(
        name="posix", environ={linux.COMMAND_CGROUP_MARKER: "1"},
    ))
    from bundleInspector.core import worker_memory_linux

    monkeypatch.setattr(worker_memory_linux, "LinuxMemoryJob", lambda *_a, **_k: pytest.fail("migrated"))
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        memory.create_memory_job(1024, cgroup_parent="/separate/parent")
