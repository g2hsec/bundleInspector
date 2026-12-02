"""Offline lifecycle integration for a separately verified Windows host."""

from types import SimpleNamespace

import pytest

from bundleInspector.core import command_envelope as envelope
from bundleInspector.core import command_host_windows as windows
from bundleInspector.core.command_host_boundary import HostBoundaryError


def _host(monkeypatch, check):
    host = SimpleNamespace(
        backend="windows-native-host", memory_metric="committed_bytes", limit_bytes=2000,
        check=check, observed_peak_bytes=lambda: 100,
        close=lambda: pytest.fail("backend closed external host"),
    )
    monkeypatch.setattr(windows, "_is_verified_windows_boundary", lambda value: value is host)
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="win32"))
    return host


@pytest.mark.parametrize("failure", [None, "initial", "prelaunch", "running", "after_cleanup", "cleanup"])
def test_windows_host_checks_surround_owned_command_and_preserve_cleanup_priority(monkeypatch, failure):
    events = []
    checks = 0

    def check():
        nonlocal checks
        checks += 1
        events.append("host")
        if (
            (failure == "initial" and checks == 1)
            or (failure == "prelaunch" and checks == 2)
            or (failure in {"running", "cleanup"} and checks == 3)
            or (failure == "after_cleanup" and "close" in events)
        ):
            raise HostBoundaryError("resource_limit", "command_memory_limit")

    host = _host(monkeypatch, check)

    class Owner:
        job, pid, peak = None, None, 50

        def __init__(self, *, host_boundary):
            assert host_boundary is host

        def setup(self, limit):
            assert limit == 2000
            events.append("setup")
            self.job = object()

        def launch(self, argv):
            assert argv == ("private-argument",)
            events.append("launch")
            self.pid = 73

        def check(self):
            host.check()

        def wait(self, _milliseconds):
            return 0

        def close(self, _grace):
            events.append("close")
            if failure == "cleanup":
                raise OSError("private cleanup detail")

    monkeypatch.setattr(envelope, "_OwnedCommand", Owner)
    outcome = envelope.run_command(("private-argument",), 2000, host_boundary=host)
    expected = "process_exited" if failure is None else "cleanup_failed" if failure == "cleanup" else "resource_limit"
    assert outcome.status == expected
    assert outcome.cleanup_confirmed is (failure != "cleanup")
    assert outcome.exit_code == (0 if failure is None else None)
    assert events[0] == "host" and events[-2:] == ["close", "host"]
    if failure == "initial":
        assert "setup" not in events
    if failure in {"initial", "prelaunch"}:
        assert "launch" not in events
    assert outcome.host_boundary_backend == "windows-native-host"
    assert outcome.host_memory_metric == "committed_bytes"
    assert outcome.host_memory_limit_bytes == 2000 and outcome.host_peak_memory_bytes == 100
    assert outcome.peak_committed_bytes == 50 and outcome.peak_memory_bytes is None
    assert "private" not in repr(outcome)


def test_windows_host_limit_is_bound_before_owner_construction(monkeypatch):
    host = _host(monkeypatch, lambda: pytest.fail("checked mismatched host"))
    monkeypatch.setattr(envelope, "_OwnedCommand", lambda **_kw: pytest.fail("owner created"))
    with pytest.raises(ValueError, match="command_host_boundary_invalid"):
        envelope.run_command(("fixture",), 1999, host_boundary=host)


def test_windows_host_is_never_sent_to_linux(monkeypatch):
    host = _host(monkeypatch, lambda: pytest.fail("checked mismatched platform"))
    monkeypatch.setattr(envelope, "sys", SimpleNamespace(platform="linux"))
    with pytest.raises(ValueError, match="command_host_boundary_invalid"):
        envelope.run_command(("fixture",), 2000, cgroup_parent="/delegated", host_boundary=host)


def test_native_owner_checks_host_before_querying_inner_job(monkeypatch):
    failure = HostBoundaryError("monitor_failed", "command_memory_monitor_failed")
    host = _host(monkeypatch, lambda: (_ for _ in ()).throw(failure))
    owner = envelope._OwnedCommand(host_boundary=host)
    with pytest.raises(HostBoundaryError) as caught:
        owner.check()
    assert caught.value is failure


def test_host_preflight_failure_prevents_ack_and_callback(monkeypatch):
    failure = HostBoundaryError("resource_limit", "command_memory_limit")
    host = _host(monkeypatch, lambda: (_ for _ in ()).throw(failure))
    owner = envelope._OwnedCommand(host_boundary=host)
    channel = SimpleNamespace(
        poll=lambda: pytest.fail("read after host failure"),
        acknowledge=lambda: pytest.fail("ACK after host failure"),
    )
    with pytest.raises(HostBoundaryError) as caught:
        envelope._run_preflight(owner, channel, lambda *_a: pytest.fail("callback"), 1)
    assert caught.value is failure
