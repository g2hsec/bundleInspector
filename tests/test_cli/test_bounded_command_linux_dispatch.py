"""Offline Linux wrapper contracts; no cgroup, fork or external command is used."""

import json
import sys
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from bundleInspector import bounded_child, entrypoint
from bundleInspector.core import command_envelope
from bundleInspector.core.command_envelope import CommandOutcome, _CommandFailure


def _arguments(tmp_path):
    return [
        "--memory-limit-mib", "512", "--job-id", "linux-unit",
        "--status", str(tmp_path / "status.json"),
        "--cgroup-parent", "/sys/fs/cgroup/delegated", "--", "analyze", "input.js",
    ]


def _linux(monkeypatch):
    simulated = SimpleNamespace(platform="linux", executable="python")
    monkeypatch.setattr(entrypoint, "sys", simulated)
    monkeypatch.setattr(bounded_child, "sys", simulated)


def test_linux_wrapper_binds_parent_and_reports_cgroup_memory(tmp_path, monkeypatch):
    _linux(monkeypatch)
    calls = []

    def run(argv, limit, *, on_preflight, cgroup_parent):
        assert not (tmp_path / "status.json").exists()
        calls.append((argv, limit, cgroup_parent))
        child, payload = bounded_child._prepare(tuple(argv[3:]))
        assert child == ("analyze", "--job-id", "linux-unit", "input.js")
        on_preflight(42, payload)
        assert json.loads((tmp_path / "status.json").read_bytes())["status"] == "running"
        return CommandOutcome(
            "process_exited", 0, 42, None, True,
            backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes", peak_memory_bytes=12345,
        )

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = CliRunner().invoke(entrypoint.bounded_command, _arguments(tmp_path))
    assert result.exit_code == 0, result.output
    assert calls == [(
        ("python", "-m", "bundleInspector.bounded_child", "linux-unit", "analyze", "input.js"),
        512 * 1024 * 1024, "/sys/fs/cgroup/delegated",
    )]
    payload = (tmp_path / "status.json").read_text()
    record = json.loads(payload)
    assert record["schema_version"] == "CommandStatus/v2"
    assert record["memory_metric"] == "cgroup_memory_bytes"
    assert record["peak_memory_bytes"] == 12345
    assert record["peak_committed_bytes"] is None
    assert "input.js" not in payload and "/sys/fs/cgroup/delegated" not in payload


@pytest.mark.parametrize("parent", [None, "relative", "/", "/a/../b", "/a//b", "/a/", "/a\\b"])
def test_linux_parent_must_be_explicit_and_canonical(tmp_path, monkeypatch, parent):
    _linux(monkeypatch)
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_k: pytest.fail("spawned"))
    args = _arguments(tmp_path)
    if parent is None:
        del args[6:8]
    else:
        args[7] = parent
    result = CliRunner().invoke(entrypoint.bounded_command, args)
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert not (tmp_path / "status.json").exists()


def test_linux_wrapper_rejects_nested_worker_cap_during_bounded_preflight(tmp_path, monkeypatch):
    _linux(monkeypatch)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"performance": {"worker_memory_limit_mib": 64}}))
    prepared = []

    def run(argv, _limit, *, on_preflight, cgroup_parent):
        assert cgroup_parent == "/sys/fs/cgroup/delegated"
        prepared.append(argv)
        with pytest.raises(ValueError, match="command_nested_worker_limit_unavailable"):
            bounded_child._prepare(tuple(argv[3:]))
        payload = b'{"schema_version":"CommandPreflight/v1","error":"command_arguments_invalid"}'
        with pytest.raises(_CommandFailure) as failed:
            on_preflight(42, payload)
        assert failed.value.status == "start_failed" and failed.value.code == "command_arguments_invalid"
        return CommandOutcome(
            failed.value.status, None, 42, None, True, failed.value.code,
            backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes",
        )

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = CliRunner().invoke(
        entrypoint.bounded_command, [*_arguments(tmp_path), "--config", str(config)],
    )
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert not (tmp_path / "status.json").exists()
    assert len(prepared) == 1


def test_non_linux_parent_is_not_silently_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(entrypoint, "sys", SimpleNamespace(platform="win32", executable="python"))
    monkeypatch.setattr(command_envelope, "run_command", lambda *_a, **_k: pytest.fail("spawned"))
    result = CliRunner().invoke(entrypoint.bounded_command, _arguments(tmp_path))
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert not (tmp_path / "status.json").exists()


@pytest.mark.parametrize("parent", [None, "/sys/fs/cgroup/delegated"])
def test_shared_dispatch_passes_explicit_or_missing_parent_to_linux_backend(monkeypatch, parent):
    calls = []
    outcome = CommandOutcome(
        "start_failed", None, None, None, True, "command_memory_limit_unavailable",
        backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes",
    )

    def backend(*args, **kwargs):
        calls.append((args, kwargs))
        return outcome

    monkeypatch.setattr(command_envelope, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setitem(sys.modules, "bundleInspector.core.command_envelope_linux", SimpleNamespace(
        run_linux_command=backend,
    ))
    monkeypatch.setattr(command_envelope, "_OwnedCommand", lambda: pytest.fail("Windows fallback"))
    result = command_envelope.run_command(("python", "fixture"), 1024, cgroup_parent=parent)
    assert result is outcome
    assert calls == [((("python", "fixture"), 1024), {
        "cgroup_parent": parent, "on_started": None, "stop_grace": 5.0,
    })]
