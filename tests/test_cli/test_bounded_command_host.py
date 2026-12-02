"""Strict host dispatch contracts without querying systemd or launching children."""

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from bundleInspector import entrypoint
from bundleInspector.core import command_envelope, command_host_boundary
from bundleInspector.core.command_envelope import CommandOutcome
from bundleInspector.core.command_host_boundary import HostBoundaryError
from bundleInspector.core.command_status import CommandStatusError, CommandStatusFile

LIMIT = 512 * 1024 * 1024


def _arguments(tmp_path):
    return [
        "--memory-limit-mib", "512", "--job-id", "host-unit", "--status", str(tmp_path / "status.json"),
        "--cgroup-parent", "/sys/fs/cgroup/private.service",
        "--host-systemd-unit", "private.service", "--host-systemd-user",
        "--", "analyze", "private-input.js",
    ]


def _outcome():
    return CommandOutcome(
        "process_exited", 0, 42, None, True,
        backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes", peak_memory_bytes=1000,
        host_boundary_backend="linux-systemd-service", host_memory_metric="cgroup_memory_bytes",
        host_memory_limit_bytes=LIMIT, host_peak_memory_bytes=2000,
    )


@pytest.mark.parametrize("failure", [None, "resource", "close", "runner"])
def test_verified_host_is_retained_through_command_and_closed_once(tmp_path, monkeypatch, failure):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="linux", executable="python"))
    events = []

    def close():
        events.append("close")
        if failure == "close":
            raise HostBoundaryError("cleanup_failed", "command_cleanup_failed")

    host = SimpleNamespace(backend="linux-systemd-service", limit_bytes=LIMIT, close=close)

    def verify(unit, limit, *, cgroup_parent, user_manager):
        assert (unit, limit, cgroup_parent, user_manager) == (
            "private.service", LIMIT, "/sys/fs/cgroup/private.service", True,
        )
        assert not (tmp_path / "status.json").exists()
        events.append("verify")
        return host

    def run(argv, limit, *, on_preflight, cgroup_parent, host_boundary):
        assert host_boundary is host and limit == LIMIT
        assert events == ["verify"]
        events.append("run")
        on_preflight(42, json.dumps({
            "schema_version": "CommandPreflight/v1",
            "cache_roots": [str(tmp_path / name) for name in ("cache1", "cache2", "cache3")],
        }).encode())
        if failure == "runner":
            raise RuntimeError("test_runner_failure")
        outcome = _outcome()
        if failure == "resource":
            outcome = replace(outcome, status="resource_limit", code="command_memory_limit", exit_code=None)
        return outcome

    monkeypatch.setattr(command_host_boundary, "verify_systemd_host_boundary", verify)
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
    assert record["host_boundary_backend"] == "linux-systemd-service"
    assert record["host_memory_metric"] == "cgroup_memory_bytes"
    assert record["host_memory_limit_bytes"] == LIMIT
    assert record["host_peak_memory_bytes"] == 2000 and record["peak_memory_bytes"] == 1000
    assert record["status"] == {None: "process_exited", "resource": "resource_limit", "close": "cleanup_failed"}[failure]
    assert record["cleanup_confirmed"] is (failure != "close")
    assert all(secret not in payload + result.output for secret in ("private.service", "private-input.js", "cache1"))


def test_host_verification_failure_never_launches_or_creates_status(tmp_path, monkeypatch):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="linux", executable="python"))

    def rejected(*_args, **_kwargs):
        raise HostBoundaryError()

    monkeypatch.setattr(command_host_boundary, "verify_systemd_host_boundary", rejected)
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_k: pytest.fail("launched"))
    result = CliRunner().invoke(entrypoint.bounded_command, _arguments(tmp_path))
    assert result.exit_code == 1 and result.output.strip() == "command_memory_limit_unavailable"
    assert not (tmp_path / "status.json").exists()


@pytest.mark.parametrize("platform,unit", [("win32", True), ("linux", False)])
def test_host_flags_are_not_silently_ignored(tmp_path, monkeypatch, platform, unit):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform=platform, executable="python"))
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_k: pytest.fail("launched"))
    arguments = _arguments(tmp_path)
    if platform == "win32":
        del arguments[6:8]
    if not unit:
        offset = arguments.index("--host-systemd-unit")
        del arguments[offset:offset + 2]
    result = CliRunner().invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert not (tmp_path / "status.json").exists()


def test_host_status_requires_matching_outcome_and_preserves_file_on_rejection(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(
        path, job_id="host-status", command="analyze", limit_bytes=LIMIT, backend="linux-cgroup-v2",
        host_boundary_backend="linux-systemd-service", host_memory_limit_bytes=LIMIT,
    )
    status.running(42)
    before = path.read_bytes()
    for changes in (
        {"host_boundary_backend": None}, {"host_memory_metric": "rss_bytes"},
        {"host_memory_limit_bytes": LIMIT + 1}, {"host_peak_memory_bytes": True},
        {"host_peak_memory_bytes": -1},
    ):
        with pytest.raises(CommandStatusError):
            status.finished(replace(_outcome(), **changes))
        assert path.read_bytes() == before
    status.finished(_outcome())


def test_ordinary_status_cannot_accept_a_host_claim(tmp_path):
    status = CommandStatusFile(
        tmp_path / "status.json", job_id="ordinary", command="analyze",
        limit_bytes=LIMIT, backend="linux-cgroup-v2",
    )
    status.running(42)
    with pytest.raises(CommandStatusError):
        status.finished(_outcome())


@pytest.mark.parametrize("changes", [
    {"backend": "windows-job-object"}, {"host_boundary_backend": "private.service"},
    {"host_memory_limit_bytes": True}, {"host_memory_limit_bytes": LIMIT + 1},
])
def test_invalid_host_status_identity_creates_no_file(tmp_path, changes):
    path = tmp_path / "status.json"
    options = {
        "backend": "linux-cgroup-v2", "host_boundary_backend": "linux-systemd-service",
        "host_memory_limit_bytes": LIMIT,
    }
    options.update(changes)
    with pytest.raises(CommandStatusError):
        CommandStatusFile(path, job_id="host-status", command="analyze", limit_bytes=LIMIT, **options)
    assert not path.exists()
