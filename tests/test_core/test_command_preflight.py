"""Cap-owned preflight lifecycle using deterministic native-owner substitutes."""

from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope as envelope
from bundleInspector.core import command_envelope_linux as linux
from bundleInspector.core.command_startup import StartupError


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_preflight_tokens_and_only_explicit_endpoints_reach_owned_launch(monkeypatch, platform):
    events = []
    released = False
    module = envelope if platform == "windows" else linux

    class Channel:
        child_fds = (31, 32)

        def child_tokens(self):
            return ("51", "52") if platform == "windows" else ("31", "32")

        def inherited_handles(self):
            return 51, 52

        def close_child_ends(self):
            events.append("child-ends-closed")

        def poll(self):
            return b"private roots"

        def acknowledge(self):
            nonlocal released
            events.append("ack")
            released = True

        def close(self):
            events.append("channel-closed")

    class Owner:
        job, pid, peak = object(), 42, 100

        def setup(self, _limit):
            events.append("cap-setup")

        def launch(self, argv, **kwargs):
            events.append(("launch", argv, kwargs))

        def check(self):
            events.append("check")

        def wait(self, _milliseconds):
            return 0 if released else None

        def close(self, _grace):
            events.append("tree-closed")

    monkeypatch.setattr(module, "StartupChannel", Channel)
    if platform == "windows":
        monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))
        monkeypatch.setattr(envelope, "_OwnedCommand", Owner)
        run = envelope.run_command
        options = {}
    else:
        monkeypatch.setattr(linux, "_OwnedLinuxCommand", lambda _parent: Owner())
        run, options = linux.run_linux_command, {"cgroup_parent": "/delegated"}

    def callback(pid, payload):
        assert (pid, payload) == (42, b"private roots")
        assert not released
        events.append("callback")

    result = run(("python", "bootstrap"), 1024, on_preflight=callback, **options)
    assert result.status == "process_exited" and result.cleanup_confirmed
    inheritance = {"inherited_handles": (51, 52)} if platform == "windows" else {"inherited_fds": (31, 32)}
    tokens = ("51", "52") if platform == "windows" else ("31", "32")
    assert events[0:3] == ["cap-setup", ("launch", ("python", "bootstrap", *tokens), inheritance), "child-ends-closed"]
    assert events.index("callback") < events.index("ack") < events.index("channel-closed")
    assert events[-1] == "tree-closed"


@pytest.mark.parametrize("failure,expected", [
    ("frame", "start_failed"), ("child_exit", "start_failed"),
    ("invalid_arguments", "start_failed"), ("callback", "status_failed"),
    ("cancel", "cancelled"), ("limit", "resource_limit"), ("cleanup", "cleanup_failed"),
])
def test_failed_preflight_never_acknowledges_and_still_settles_tree(monkeypatch, failure, expected):
    events = []

    class Channel:
        def child_tokens(self):
            return "51", "52"

        def inherited_handles(self):
            return 51, 52

        def close_child_ends(self):
            pass

        def poll(self):
            if failure == "frame":
                raise StartupError()
            return b"private roots"

        def acknowledge(self):
            pytest.fail("failure released child")

        def close(self):
            events.append("channel-closed")

    class Owner:
        job, pid, peak = object(), 42, 100

        def setup(self, _limit):
            pass

        def launch(self, _argv, **_kwargs):
            pass

        def check(self):
            if failure == "limit":
                raise envelope._CommandFailure("resource_limit", "command_memory_limit")

        def wait(self, _milliseconds):
            return 1 if failure == "child_exit" else None

        def close(self, _grace):
            events.append("tree-closed")
            if failure == "cleanup":
                raise OSError("private cleanup")

    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(envelope, "StartupChannel", Channel)
    monkeypatch.setattr(envelope, "_OwnedCommand", Owner)

    def callback(_pid, _payload):
        if failure == "invalid_arguments":
            raise envelope._CommandFailure("start_failed", "command_arguments_invalid")
        if failure in {"cancel", "cleanup"}:
            raise KeyboardInterrupt
        raise OSError("private status path")

    result = envelope.run_command(("private command",), 1024, on_preflight=callback)
    assert result.status == expected and result.cleanup_confirmed is (failure != "cleanup")
    assert result.exit_code is None and "private" not in repr(result)
    assert events[-2:] == ["channel-closed", "tree-closed"]
    if failure == "invalid_arguments":
        assert result.code == "command_arguments_invalid"


def test_preflight_deadline_is_checked_while_child_has_no_frame(monkeypatch):
    ticks = iter([0.0, 0.0, 2.0])
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    owner = SimpleNamespace(check=lambda: None, wait=lambda _ms: None)
    channel = SimpleNamespace(poll=lambda: None)
    with pytest.raises(envelope._CommandFailure, match="command_start_failed"):
        envelope._run_preflight(owner, channel, lambda *_a: pytest.fail("callback"), 1.0)


def test_post_callback_cap_check_precedes_ack():
    called = []

    def check():
        if called:
            raise envelope._CommandFailure("resource_limit", "command_memory_limit")

    owner = SimpleNamespace(pid=42, check=check, wait=lambda _ms: None)
    channel = SimpleNamespace(poll=lambda: b"roots", acknowledge=lambda: pytest.fail("released"))
    with pytest.raises(envelope._CommandFailure, match="command_memory_limit"):
        envelope._run_preflight(owner, channel, lambda *_a: called.append("callback"), 1.0)
    assert called == ["callback"]


def test_both_callbacks_are_rejected_before_native_owner(monkeypatch):
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda: pytest.fail("owner"))
    with pytest.raises(ValueError, match="command_preflight_callback_invalid"):
        envelope.run_command(("fixture",), 1024, on_started=lambda _: None, on_preflight=lambda *_a: None)


def test_linux_explicit_pipe_fds_survive_exec_while_other_handles_are_private(monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def entries(_path):
        yield iter(SimpleNamespace(name=str(fd)) for fd in (0, 1, 2, 31, 32, 70, 71))

    changed = []
    monkeypatch.setattr(linux, "os", SimpleNamespace(
        scandir=entries, set_inheritable=lambda *args: changed.append(args),
    ))
    linux._prepare_inherited_descriptors((31, 32))
    assert changed == [(31, True), (32, True), (70, False), (71, False)]
