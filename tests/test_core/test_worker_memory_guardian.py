"""Offline guardian lifecycle contracts; no native cgroups or process launches."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bundleInspector.core import worker_memory_guardian as guardian
from bundleInspector.core.worker_memory import MemoryJobCleanupError
from bundleInspector.storage.worker_transport import WorkerResourceError


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def monotonic(self):
        return self.now

    def monotonic_ns(self):
        return int(self.now * 1_000_000_000)

    def sleep(self, duration):
        self.now += duration


class FakeCgroup:
    def __init__(self):
        self.pids = set()
        self.events = []
        self.late_join = False
        self.never_exits = False
        self.is_removed = False
        self.closed = False

    def verify_identity(self):
        self.events.append("verify")

    def members(self):
        return self.pids.copy()

    def kill(self):
        self.events.append("kill")
        if not self.never_exits:
            self.pids.clear()

    def populated(self):
        return bool(self.pids)

    def remove(self):
        self.events.append("remove")
        if self.pids:
            return False
        if self.late_join:
            self.late_join = False
            self.pids = {82}
            return False
        self.is_removed = True
        return True

    def close_handles(self):
        self.closed = True


class FakeSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def setblocking(self, _blocking):
        pass

    def fileno(self):
        return 50


class FakeProcess:
    pid = 200

    def __init__(self, *, exited=False):
        self.status = 0 if exited else None
        self.events = []

    def poll(self):
        return self.status

    def wait(self, timeout):
        self.events.append(("wait", timeout))
        if self.status is None:
            raise AssertionError("live process was not stopped")
        return self.status

    def terminate(self):
        self.events.append(("terminate",))
        self.status = -15

    def kill(self):
        self.events.append(("kill",))
        self.status = -9


def make_guardian(monkeypatch, group, *, exited=False):
    closed_fds = []
    monkeypatch.setattr(guardian, "os", SimpleNamespace(getpid=lambda: 100, close=closed_fds.append))
    owner = guardian.Guardian(
        FakeProcess(exited=exited), FakeSocket(), FakeSocket(), 37, group, startup_timeout=1,
    )
    return owner, closed_fds


def test_cleanup_repeats_kill_after_late_join_and_requires_removal(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(guardian, "time", clock)
    group = FakeCgroup()
    group.pids = {81}
    group.late_join = True
    guardian._cleanup_owned(group, guardian._deadline(1))
    assert group.events == ["kill", "remove", "kill", "remove"]
    assert group.is_removed and not group.closed


def test_cleanup_timeout_does_not_release_live_owned_handles(monkeypatch):
    monkeypatch.setattr(guardian, "time", FakeClock())
    group = FakeCgroup()
    group.pids, group.never_exits = {81}, True
    with pytest.raises(TimeoutError):
        guardian._cleanup_owned(group, guardian._deadline(0.025))
    assert group.pids == {81} and not group.closed and not group.is_removed


def test_registration_binds_only_permitted_joined_exact_worker(monkeypatch):
    alive = [True]
    monkeypatch.setattr(guardian, "_controller_alive", lambda fd: fd == 37 and alive[0])
    group = FakeCgroup()
    registration = guardian._Registration(group, 37)
    registration.permit(81)
    with pytest.raises(guardian._ProtocolError):
        registration.bind(81)
    group.pids = {81, 82}
    with pytest.raises(guardian._ProtocolError):
        registration.complete(81)
    group.pids = {81}
    registration.complete(81)
    with pytest.raises(guardian._ProtocolError):
        registration.bind(82)
    registration.bind(81)
    assert registration.bound
    alive[0] = False
    with pytest.raises(guardian._ControllerGone):
        registration.require_controller()


def test_registration_rechecks_controller_before_join_ack(monkeypatch):
    observed = iter([True, True, False])
    monkeypatch.setattr(guardian, "_controller_alive", lambda _fd: next(observed))
    group = FakeCgroup()
    registration = guardian._Registration(group, 37)
    registration.permit(81)
    group.pids = {81}
    with pytest.raises(guardian._ControllerGone):
        registration.complete(81)
    assert not registration.joined


def test_worker_migration_requires_two_exact_guardian_replies(monkeypatch):
    channel = FakeSocket()
    spec = guardian.GuardianJoinSpec(100, 200, channel, 1)
    monkeypatch.setattr(guardian, "os", SimpleNamespace(getpid=lambda: 81, getppid=lambda: 100))
    packets = iter([(guardian._PERMIT, 1, 200), (guardian._ACCEPTED, 2, 200)])
    sent, states = [], []
    monkeypatch.setattr(guardian, "_receive", lambda *_args: next(packets))
    monkeypatch.setattr(guardian, "_send", lambda _socket, *packet: sent.append(packet))
    with guardian.guarded_join(spec):
        states.append("migration")
        assert sent == [(guardian._JOIN, 1, 81)]
    states.append("initializer")
    assert states == ["migration", "initializer"]
    assert sent == [(guardian._JOIN, 1, 81), (guardian._JOINED, 2, 81)]
    assert channel.closed


def test_worker_rejected_postjoin_reply_prevents_initializer(monkeypatch):
    channel = FakeSocket()
    spec = guardian.GuardianJoinSpec(100, 200, channel, 1)
    monkeypatch.setattr(guardian, "os", SimpleNamespace(getpid=lambda: 81, getppid=lambda: 100))
    packets = iter([(guardian._PERMIT, 1, 200), (guardian._ACCEPTED, 2, 201)])
    monkeypatch.setattr(guardian, "_receive", lambda *_args: next(packets))
    monkeypatch.setattr(guardian, "_send", lambda *_args: None)
    states = []
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit_unavailable"):
        with guardian.guarded_join(spec):
            states.append("migration")
        states.append("initializer")
    assert states == ["migration"] and channel.closed


def test_worker_self_terminates_if_controller_dies_after_migration(monkeypatch):
    class Exited(BaseException):
        pass

    parent, exits = [100], []

    def exit_self(code):
        exits.append(code)
        raise Exited

    channel = FakeSocket()
    spec = guardian.GuardianJoinSpec(100, 200, channel, 1)
    monkeypatch.setattr(guardian, "os", SimpleNamespace(
        getpid=lambda: 81, getppid=lambda: parent[0], _exit=exit_self,
    ))
    monkeypatch.setattr(guardian, "_receive", lambda *_args: (guardian._PERMIT, 1, 200))
    monkeypatch.setattr(guardian, "_send", lambda *_args: None)
    with pytest.raises(Exited):
        with guardian.guarded_join(spec):
            parent[0] = 1
    assert exits == [1] and channel.closed


def test_dead_guardian_fallback_removes_leaf_then_reaps_exact_child(monkeypatch):
    group = FakeCgroup()
    group.pids = {81}
    owner, closed_fds = make_guardian(monkeypatch, group, exited=True)
    owner.close(1)
    assert group.events == ["kill", "remove"]
    assert owner.process.events == [("wait", 0)]
    assert owner.closed and group.closed and closed_fds == [37]
    owner.close(1)
    assert closed_fds == [37]


def test_unresponsive_guardian_fallback_stops_only_owned_child_after_leaf_removal(monkeypatch):
    group = FakeCgroup()
    group.pids = {81}
    owner, _closed_fds = make_guardian(monkeypatch, group)

    def no_reply(*_args):
        raise guardian._ProtocolError("lost")

    def terminate():
        assert group.is_removed
        owner.process.events.append(("terminate",))
        owner.process.status = -15

    monkeypatch.setattr(owner, "_exchange", no_reply)
    monkeypatch.setattr(owner.process, "terminate", terminate)
    owner.close(1)
    assert owner.process.events[0] == ("terminate",)
    assert owner.closed and group.closed


def test_uncertain_cleanup_retains_process_channels_and_cgroup_ownership(monkeypatch):
    monkeypatch.setattr(guardian, "time", FakeClock())
    group = FakeCgroup()
    group.pids, group.never_exits = {81}, True
    owner, closed_fds = make_guardian(monkeypatch, group, exited=True)
    try:
        with pytest.raises(MemoryJobCleanupError):
            owner.close(0.025)
        assert owner in guardian._unreaped_guardians
        assert not owner.closed and not group.closed and not closed_fds
        assert not owner.control.closed and not owner.worker.closed
        group.never_exits = False
        owner.close(1)
        assert owner.closed and owner not in guardian._unreaped_guardians
    finally:
        if owner in guardian._unreaped_guardians:
            guardian._unreaped_guardians.remove(owner)


def test_monitor_gap_is_failure_without_touching_cgroup(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(guardian, "time", clock)
    group = FakeCgroup()
    owner, _closed_fds = make_guardian(monkeypatch, group)
    monkeypatch.setattr(guardian, "_wait_readable", lambda *_args: [])
    clock.now += guardian._HEALTH_TIMEOUT + 0.1
    with pytest.raises(WorkerResourceError, match="asset_os_memory_monitor_failed"):
        owner.check()
    assert not group.events and not group.closed


def test_old_pulse_is_not_fresh_health_but_refresh_requires_new_matching_reply(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(guardian, "time", clock)
    owner, _closed_fds = make_guardian(monkeypatch, FakeCgroup())
    pulse = (guardian._HEARTBEAT, 0, clock.monotonic_ns())
    clock.now += 10
    sent = []
    monkeypatch.setattr(guardian, "_send", lambda _channel, *packet: sent.append(packet))
    assert owner._observe(pulse)
    assert owner.last_heartbeat == 100
    monkeypatch.setattr(guardian, "_wait_readable", lambda *_args: [])
    with pytest.raises(WorkerResourceError, match="asset_os_memory_monitor_failed"):
        owner.check()
    replies = iter([pulse, (guardian._FRESH, 1, owner.process.pid)])
    monkeypatch.setattr(guardian, "_receive", lambda *_args: next(replies))
    owner.refresh()
    assert owner.last_heartbeat == 110
    assert (guardian._REFRESH, 1, 0) in sent
    owner.check()


def test_guardian_monitor_exception_keeps_retrying_exact_cleanup(monkeypatch):
    group = FakeCgroup()
    attempts = []
    monkeypatch.setattr(guardian, "time", FakeClock())

    def monitor_failure(*_args):
        raise OSError("monitor failed after readiness")

    def cleanup(owned, deadline):
        assert owned is group and deadline > 100
        attempts.append(1)
        if len(attempts) == 1:
            raise OSError("transient cleanup failure")
        owned.kill()
        assert owned.remove()

    monkeypatch.setattr(guardian, "_serve_guardian", monitor_failure)
    monkeypatch.setattr(guardian, "_cleanup_owned", cleanup)
    guardian._guardian_loop(group, 37, FakeSocket(), FakeSocket())
    assert len(attempts) == 2 and group.is_removed and not group.closed


def test_slow_startup_requires_fresh_exchange_inside_original_budget(monkeypatch):
    from dataclasses import dataclass

    @dataclass
    class Identity:
        leaf: str = "fixture"

    clock, group, process = FakeClock(), FakeCgroup(), FakeProcess()
    sent, deadlines = [], []
    replies = iter([(guardian._READY, 0, process.pid), (guardian._FRESH, 1, process.pid)])

    def receive(_channel, deadline):
        deadlines.append(deadline)
        packet = next(replies)
        if packet[0] == guardian._READY:
            clock.now += 3
        return packet

    monkeypatch.setattr(guardian, "time", clock)
    monkeypatch.setattr(guardian, "sys", SimpleNamespace(platform="linux", executable="fixture"))
    monkeypatch.setattr(guardian, "os", SimpleNamespace(
        pidfd_open=lambda *_args: 37, getpid=lambda: 100, close=lambda _fd: None,
    ))
    monkeypatch.setattr(guardian, "socket", SimpleNamespace(
        AF_UNIX=1, SOCK_SEQPACKET=5, socketpair=lambda *_args: (FakeSocket(), FakeSocket()),
    ))
    monkeypatch.setattr(guardian, "subprocess", SimpleNamespace(
        Popen=lambda *_args, **_kwargs: process, DEVNULL=-1,
    ))
    monkeypatch.setattr(guardian, "_open_owned", lambda _identity: group)
    monkeypatch.setattr(guardian, "_send", lambda _channel, *packet: sent.append(packet))
    monkeypatch.setattr(guardian, "_receive", receive)
    monkeypatch.setattr(guardian, "_wait_readable", lambda *_args: [])
    owner = guardian.arm_guardian(Identity(), startup_timeout=5)
    assert owner.last_heartbeat == 103
    assert sent == [(guardian._REFRESH, 1, 0)]
    assert deadlines == [105, 105]


@pytest.mark.parametrize("failure", [MemoryError("oom"), KeyboardInterrupt()])
def test_setup_preserves_fatal_exception_after_owned_handles_close(monkeypatch, failure):
    group = FakeCgroup()
    monkeypatch.setattr(guardian, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(guardian, "_open_owned", lambda _identity: group)

    def fail_pidfd(*_args):
        raise failure

    monkeypatch.setattr(guardian, "os", SimpleNamespace(pidfd_open=fail_pidfd, getpid=lambda: 100))
    with pytest.raises(type(failure)) as caught:
        guardian.arm_guardian(object(), startup_timeout=1)
    assert caught.value is failure and group.closed
