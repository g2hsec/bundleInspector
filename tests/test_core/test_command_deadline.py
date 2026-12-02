"""Wall deadlines settle exact command ownership without native processes."""

from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope as envelope
from bundleInspector.core import command_envelope_linux as linux


@pytest.mark.parametrize("backend", ["windows", "linux"])
@pytest.mark.parametrize("phase", ["setup", "launch", "callback", "wait", "cleanup"])
def test_expired_command_keeps_timeout_reason_and_settles_owned_tree(monkeypatch, backend, phase):
    now, events = [0.0], []
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: now[0]))

    class Owner:
        job, pid, peak = None, None, 73

        def setup(self, _limit):
            events.append("setup")
            self.job = object()
            if phase == "setup":
                now[0] = 2.0

        def launch(self, _argv):
            events.append("launch")
            self.pid = 42
            if phase == "launch":
                now[0] = 2.0

        def check(self):
            events.append("check")

        def wait(self, _milliseconds):
            events.append("wait")
            now[0] = 2.0
            return None

        def close(self, grace):
            assert grace == 5.0
            events.append("tree-close")
            if phase == "cleanup":
                raise OSError("private cleanup detail")

    owner = Owner()
    if backend == "windows":
        monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))
        monkeypatch.setattr(envelope, "_OwnedCommand", lambda: owner)
        run, options = envelope.run_command, {}
    else:
        def create(parent, *, deadline):
            assert parent == "/delegated" and deadline.expires == 1.0
            return owner

        monkeypatch.setattr(linux, "_OwnedLinuxCommand", create)
        run, options = linux.run_linux_command, {"cgroup_parent": "/delegated"}

    def started(pid):
        assert pid == 42
        events.append("callback")
        if phase == "callback":
            now[0] = 2.0

    result = run(("private command",), 1024, timeout_s=1, on_started=started, **options)
    assert (result.status, result.code) == (
        ("cleanup_failed", "command_cleanup_failed") if phase == "cleanup"
        else ("timed_out", "command_timeout")
    )
    assert result.cleanup_confirmed is (phase != "cleanup")
    assert result.exit_code is None and events[-1] == "tree-close"
    assert "private" not in repr(result)
    if phase == "setup":
        assert "launch" not in events
    if phase in {"setup", "launch"}:
        assert "callback" not in events
    if phase == "callback":
        assert "wait" not in events


@pytest.mark.parametrize("timeout_s", [False, 0, float("nan"), 3601])
def test_invalid_deadline_is_rejected_before_native_ownership(monkeypatch, timeout_s):
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda: pytest.fail("native owner"))
    with pytest.raises(ValueError, match="command_timeout_invalid"):
        envelope.run_command(("fixture",), 1024, timeout_s=timeout_s)


@pytest.mark.parametrize("phase", ["waiting", "callback"])
def test_preflight_wall_timeout_never_releases_child(monkeypatch, phase):
    now, events = [0.0], []
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: now[0]))
    deadline = envelope._CommandDeadline(1.0)
    owner = SimpleNamespace(pid=42, check=lambda: None, wait=lambda _ms: None)

    def poll():
        if phase == "waiting":
            now[0] = 2.0
            return None
        return b"private preflight"

    def callback(_pid, _payload):
        events.append("callback")
        now[0] = 2.0

    channel = SimpleNamespace(poll=poll, acknowledge=lambda: pytest.fail("ACK after timeout"))
    with pytest.raises(envelope._CommandFailure) as caught:
        envelope._run_preflight(owner, channel, callback, 30, command_deadline=deadline)
    assert (caught.value.status, caught.value.code) == ("timed_out", "command_timeout")
    assert events == ([] if phase == "waiting" else ["callback"])


def test_linux_ready_go_handshake_observes_same_command_deadline(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: now[0]))
    owner = linux._OwnedLinuxCommand("/delegated", deadline=envelope._CommandDeadline(1.0))
    owner.job = SimpleNamespace(check=lambda: pytest.fail("inner check"), _peak=0)

    def fork(_argv):
        now[0] = 2.0

    monkeypatch.setattr(owner, "_fork_child", fork)
    monkeypatch.setattr(linux, "_send", lambda *_a: pytest.fail("GO after timeout"))
    with pytest.raises(envelope._CommandFailure) as caught:
        owner.launch(("fixture",))
    assert (caught.value.status, caught.value.code) == ("timed_out", "command_timeout")


def test_shared_dispatch_forwards_explicit_wall_timeout(monkeypatch):
    calls = []
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(linux, "run_linux_command", lambda *a, **kw: calls.append((a, kw)) or "outcome")
    assert envelope.run_command(("fixture",), 1024, timeout_s=4.5, cgroup_parent="/delegated") == "outcome"
    assert calls[0][1] == {
        "cgroup_parent": "/delegated", "on_started": None, "stop_grace": 5.0, "timeout_s": 4.5,
    }
