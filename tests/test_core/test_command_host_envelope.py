"""Verified external-host monitoring around the owned inner command lifecycle."""

from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope as envelope
from bundleInspector.core import command_envelope_linux as linux
from bundleInspector.core.command_host_boundary import (
    HostBoundary,
    HostBoundaryError,
    _ServiceIdentity,
)


def _host(monkeypatch, check):
    boundary = HostBoundary(2000)
    boundary._identity = _ServiceIdentity("fixture.service", "a" * 32, "/unit", "/unit/supervisor", 42)
    boundary._delegated = SimpleNamespace(path="/delegated")
    boundary._peak = 100
    monkeypatch.setattr(boundary, "check", check)
    monkeypatch.setattr(boundary, "close", lambda: pytest.fail("backend closed external host"))
    return boundary


@pytest.mark.parametrize("failure", [None, "initial", "prelaunch", "running", "after_cleanup", "cleanup"])
def test_host_failures_settle_inner_ownership_and_keep_outer_peak(monkeypatch, failure):
    events, calls = [], 0

    def check():
        nonlocal calls
        calls += 1
        events.append("host-check")
        boundary._peak = 200 + calls
        failed = (
            (failure == "initial" and calls == 1)
            or (failure == "prelaunch" and calls == 2)
            or (failure in {"running", "cleanup"} and calls == 3)
            or (failure == "after_cleanup" and "inner-close" in events)
        )
        if failed:
            raise HostBoundaryError("resource_limit", "command_memory_limit")

    boundary = _host(monkeypatch, check)

    class Owner:
        job, pid, peak = None, None, 50

        def __init__(self, parent, *, host_boundary):
            assert parent == "/delegated" and host_boundary is boundary

        def setup(self, _limit):
            events.append("setup")
            self.job = object()

        def launch(self, _argv):
            events.append("launch")
            self.pid = 73

        def check(self):
            boundary.check()
            events.append("inner-check")

        def wait(self, _milliseconds):
            return 0

        def close(self, _grace):
            events.append("inner-close")
            if failure == "cleanup":
                raise OSError("private cleanup")

    monkeypatch.setattr(linux, "_OwnedLinuxCommand", Owner)
    result = linux.run_linux_command(("private argument",), 2000, cgroup_parent="/delegated", host_boundary=boundary)
    expected = "process_exited" if failure is None else "cleanup_failed" if failure == "cleanup" else "resource_limit"
    assert result.status == expected
    assert result.cleanup_confirmed is (failure != "cleanup")
    assert result.exit_code == (0 if failure is None else None)
    assert events[0] == "host-check" and events[-2:] == ["inner-close", "host-check"]
    if failure == "initial":
        assert "setup" not in events
    if failure in {"initial", "prelaunch"}:
        assert "launch" not in events
    assert (result.host_boundary_backend, result.host_memory_metric) == ("linux-systemd-service", "cgroup_memory_bytes")
    assert result.host_memory_limit_bytes == 2000 and result.host_peak_memory_bytes == boundary._peak
    assert result.peak_memory_bytes == 50 and "private" not in repr(result)


@pytest.mark.parametrize("boundary", [True, {}, HostBoundary(1000)])
def test_only_verified_concrete_host_instances_are_accepted_before_native_owner(monkeypatch, boundary):
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda: pytest.fail("native owner"))
    with pytest.raises(ValueError, match="command_host_boundary_invalid"):
        envelope.run_command(("fixture",), 1000, host_boundary=boundary)


def test_shared_dispatch_forwards_exact_host_only_to_linux(monkeypatch):
    boundary = _host(monkeypatch, lambda: None)
    calls = []
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(linux, "run_linux_command", lambda *args, **kwargs: calls.append((args, kwargs)) or "outcome")
    assert envelope.run_command(("fixture",), 2000, cgroup_parent="/delegated", host_boundary=boundary) == "outcome"
    assert calls[0][1] == {"cgroup_parent": "/delegated", "on_started": None, "stop_grace": 5.0, "host_boundary": boundary}
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda: pytest.fail("Windows fallback"))
    rejected = envelope.run_command(("fixture",), 2000, host_boundary=boundary)
    assert rejected.code == "command_memory_limit_unavailable" and rejected.host_boundary_backend is None


@pytest.mark.parametrize("mismatch", ["limit", "parent", "unbound_parent"])
def test_verified_authority_cannot_be_reused_for_another_command_boundary(monkeypatch, mismatch):
    boundary = _host(monkeypatch, lambda: pytest.fail("invalid authority checked"))
    if mismatch == "unbound_parent":
        boundary._delegated = None
    monkeypatch.setattr(linux, "_OwnedLinuxCommand", lambda *_a, **_kw: pytest.fail("native owner"))
    with pytest.raises(ValueError, match="command_host_boundary_invalid"):
        linux.run_linux_command(
            ("fixture",), 1000 if mismatch == "limit" else 2000,
            cgroup_parent="/outside" if mismatch == "parent" else "/delegated",
            host_boundary=boundary,
        )


def test_owned_check_polls_outer_before_inner_counters(monkeypatch):
    events = []

    def check():
        events.append("outer")
        raise HostBoundaryError("monitor_failed", "command_memory_monitor_failed")

    boundary = _host(monkeypatch, check)
    owner = linux._OwnedLinuxCommand("/delegated", host_boundary=boundary)
    owner.job = SimpleNamespace(check=lambda: events.append("inner"), _peak=0)
    with pytest.raises(HostBoundaryError, match="command_memory_monitor_failed"):
        owner.check()
    assert events == ["outer"]


def test_cli_preflight_host_failure_prevents_callback_and_ack(monkeypatch):
    boundary = _host(monkeypatch, lambda: (_ for _ in ()).throw(HostBoundaryError("resource_limit", "command_memory_limit")))
    owner = linux._OwnedLinuxCommand("/delegated", host_boundary=boundary)
    owner.job = SimpleNamespace(check=lambda: None, _peak=0)
    channel = SimpleNamespace(poll=lambda: pytest.fail("read after cap failure"), acknowledge=lambda: pytest.fail("ACK"))
    with pytest.raises(HostBoundaryError, match="command_memory_limit"):
        envelope._run_preflight(owner, channel, lambda *_a: pytest.fail("callback"), 1)


def test_ready_go_handshake_preserves_outer_failure_without_releasing_child(monkeypatch):
    failure = HostBoundaryError("resource_limit", "command_memory_limit")

    def check():
        raise failure

    boundary = _host(monkeypatch, check)
    owner = linux._OwnedLinuxCommand("/delegated", host_boundary=boundary)
    owner.job = SimpleNamespace(check=lambda: pytest.fail("inner check"), _peak=0)
    monkeypatch.setattr(owner, "_fork_child", lambda _argv: None)
    monkeypatch.setattr(linux, "_send", lambda *_a: pytest.fail("released child"))
    with pytest.raises(HostBoundaryError) as caught:
        owner.launch(("fixture",))
    assert caught.value is failure
