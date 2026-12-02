"""Offline trusted Windows host CLI and diagnostic status contracts."""

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from bundleInspector import entrypoint
from bundleInspector.core import command_envelope, command_host_windows
from bundleInspector.core.command_envelope import CommandOutcome
from bundleInspector.core.command_host_boundary import HostBoundaryError
from bundleInspector.core.command_status import CommandStatusError, CommandStatusFile

LIMIT = 512 * 1024 * 1024
PROVIDER = r"C:\trusted-private\host.exe"
PIN = "a" * 64


def _arguments(tmp_path):
    return [
        "--memory-limit-mib", "512", "--job-id", "windows-host", "--status", str(tmp_path / "status.json"),
        "--host-windows-provider", PROVIDER, "--host-windows-sha256", PIN,
        "--host-windows-channel", "1234", "--", "analyze", "private-input.js",
    ]


def _outcome():
    return CommandOutcome(
        "process_exited", 0, 42, 1000, True,
        host_boundary_backend="windows-native-host", host_memory_metric="committed_bytes",
        host_memory_limit_bytes=LIMIT, host_peak_memory_bytes=2000,
    )


@pytest.mark.parametrize("failure", [None, "resource", "close", "runner"])
def test_windows_host_retained_until_command_settles_and_closed_once(tmp_path, monkeypatch, failure):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="win32", executable="python"))
    events = []

    def close():
        events.append("close")
        if failure == "close":
            raise HostBoundaryError("cleanup_failed", "command_cleanup_failed")

    host = SimpleNamespace(backend="windows-native-host", limit_bytes=LIMIT, close=close)

    def verify(path, digest, limit, *, channel_handle):
        assert (path, digest, limit, channel_handle) == (PROVIDER, PIN, LIMIT, 1234)
        assert not (tmp_path / "status.json").exists()
        events.append("verify")
        return host

    def run(argv, limit, *, on_preflight, host_boundary):
        assert host_boundary is host and limit == LIMIT and events == ["verify"]
        assert not any("host-windows" in argument for argument in argv)
        events.append("run")
        on_preflight(42, json.dumps({
            "schema_version": "CommandPreflight/v1",
            "cache_roots": [str(tmp_path / name) for name in ("cache1", "cache2", "cache3")],
        }).encode())
        if failure == "runner":
            raise RuntimeError("test_runner_failure")
        return replace(_outcome(), status="resource_limit", code="command_memory_limit", exit_code=None) if failure == "resource" else _outcome()

    monkeypatch.setattr(command_host_windows, "verify_windows_host_boundary", verify)
    monkeypatch.setattr(command_envelope, "run_command", run)
    result = CliRunner().invoke(entrypoint.bounded_command, _arguments(tmp_path))
    assert events == ["verify", "run", "close"]
    assert result.exit_code == (0 if failure is None else 1)
    if failure == "runner":
        assert isinstance(result.exception, RuntimeError)
        return
    payload = (tmp_path / "status.json").read_text()
    record = json.loads(payload)
    assert record["schema_version"] == "CommandStatus/v3"
    assert record["host_boundary_backend"] == "windows-native-host"
    assert record["host_memory_metric"] == "committed_bytes"
    assert record["host_memory_limit_bytes"] == LIMIT and record["host_peak_memory_bytes"] == 2000
    assert record["peak_committed_bytes"] == 1000
    assert record["status"] == {None: "process_exited", "resource": "resource_limit", "close": "cleanup_failed"}[failure]
    assert record["cleanup_confirmed"] is (failure != "close")
    assert all(secret not in payload + result.output for secret in ("trusted-private", PIN, "private-input.js", "cache1"))


def test_unverified_windows_host_never_launches_or_creates_status(tmp_path, monkeypatch):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="win32", executable="python"))
    monkeypatch.setattr(command_host_windows, "verify_windows_host_boundary", lambda *_a, **_kw: (_ for _ in ()).throw(HostBoundaryError()))
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_kw: pytest.fail("launched"))
    result = CliRunner().invoke(entrypoint.bounded_command, _arguments(tmp_path))
    assert result.exit_code == 1 and result.output.strip() == "command_memory_limit_unavailable"
    assert not (tmp_path / "status.json").exists()


@pytest.mark.parametrize("change", ["missing_pin", "missing_path", "missing_channel", "bad_channel", "foreign_platform", "mixed_provider"])
def test_windows_host_options_are_complete_and_platform_specific(tmp_path, monkeypatch, change):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="darwin" if change == "foreign_platform" else "win32", executable="python"))
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_kw: pytest.fail("launched"))
    arguments = _arguments(tmp_path)
    if change.startswith("missing_"):
        option = {"missing_pin": "--host-windows-sha256", "missing_path": "--host-windows-provider", "missing_channel": "--host-windows-channel"}[change]
        offset = arguments.index(option)
        del arguments[offset:offset + 2]
    elif change == "bad_channel":
        arguments[arguments.index("--host-windows-channel") + 1] = "0"
    elif change == "mixed_provider":
        arguments[0:0] = ["--host-systemd-unit", "private.service"]
    result = CliRunner().invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert not (tmp_path / "status.json").exists()


def test_windows_host_status_rejects_wrong_metric_and_unrequested_host_claim(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(path, job_id="host-status", command="analyze", limit_bytes=LIMIT,
                               host_boundary_backend="windows-native-host", host_memory_limit_bytes=LIMIT)
    status.running(42)
    before = path.read_bytes()
    for changes in ({"host_memory_metric": "rss_bytes"}, {"host_memory_metric": "cgroup_memory_bytes"},
                    {"host_memory_limit_bytes": LIMIT + 1}, {"host_peak_memory_bytes": True},
                    {"host_boundary_backend": "linux-systemd-service"}):
        with pytest.raises(CommandStatusError):
            status.finished(replace(_outcome(), **changes))
        assert path.read_bytes() == before
    status.finished(_outcome())
    ordinary = CommandStatusFile(tmp_path / "ordinary.json", job_id="ordinary", command="analyze", limit_bytes=LIMIT)
    ordinary.running(42)
    with pytest.raises(CommandStatusError):
        ordinary.finished(_outcome())
