"""Windows wrapper contracts; Linux dispatch and native ownership are separate."""

import json
import sys
import types

import click
import pytest
from click.testing import CliRunner

from bundleInspector import bounded_child, entrypoint
from bundleInspector.config import Config
from bundleInspector.core import command_envelope
from bundleInspector.core.command_envelope import CommandOutcome, _CommandFailure
from bundleInspector.core.command_status import CommandStatusError, CommandStatusFile


@pytest.fixture(autouse=True)
def windows_wrapper_dispatch(monkeypatch):
    simulated = types.SimpleNamespace(
        platform="win32", executable=sys.executable, argv=sys.argv,
    )
    monkeypatch.setattr(entrypoint, "sys", simulated)
    monkeypatch.setattr(bounded_child, "sys", simulated)


def _preflight(argv, on_preflight):
    """Simulate bounded preparation/ACK without invoking the analysis command."""
    try:
        child, payload = bounded_child._prepare(tuple(argv[3:]))
    except (ValueError, OSError, click.ClickException):
        child = None
        payload = b'{"schema_version":"CommandPreflight/v1","error":"command_arguments_invalid"}'
    try:
        on_preflight(42, payload)
    except _CommandFailure as error:
        return child, CommandOutcome(error.status, None, 42, None, True, error.code)
    assert child is not None
    return child, None


@pytest.fixture
def wrapper(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    status = tmp_path / "status.json"
    arguments = [
        "--memory-limit-mib", "2048", "--job-id", "bounded-unit", "--status", str(status),
        "--", "analyze", "input.js",
    ]
    return CliRunner(), arguments, status


@pytest.mark.parametrize("exit_code", [0, 1, 2])
def test_forwards_arguments_and_process_exit_without_source_in_status(wrapper, monkeypatch, exit_code):
    runner, arguments, status = wrapper
    child_tail = ["--resume", "--output", "SOURCE_CANARY.json", "--", "--job-id=positional.js"]
    arguments.extend(child_tail)
    calls = []

    def run(argv, limit_bytes, *, on_preflight):
        assert not status.exists()
        calls.append((argv, limit_bytes))
        child, failure = _preflight(argv, on_preflight)
        assert failure is None
        assert child == ("analyze", "--job-id", "bounded-unit", "input.js", *child_tail)
        assert json.loads(status.read_bytes())["status"] == "running"
        return CommandOutcome("process_exited", exit_code, 42, 12345, True)

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == exit_code, result.output
    assert calls == [((
        sys.executable, "-m", "bundleInspector.bounded_child", "bounded-unit", "analyze", "input.js",
        *child_tail,
    ), 2048 * 1024 * 1024)]
    payload = status.read_text(encoding="ascii")
    record = json.loads(payload)
    assert record["status"] == "process_exited" and record["exit_code"] == exit_code
    assert record["cleanup_confirmed"] is True and record["peak_committed_bytes"] == 12345
    assert "SOURCE_CANARY" not in payload and "input.js" not in payload


@pytest.mark.parametrize(("state", "code", "exit_code"), [
    ("start_failed", "command_memory_limit_unavailable", 1),
    ("start_failed", "command_start_failed", 1),
    ("resource_limit", "command_memory_limit", 1),
    ("monitor_failed", "command_memory_monitor_failed", 1),
    ("cancelled", "command_cancelled", 130),
    ("cleanup_failed", "command_cleanup_failed", 1),
    ("status_failed", "command_status_failed", 1),
])
def test_backend_failure_has_fixed_diagnostic_and_never_success(wrapper, monkeypatch, state, code, exit_code):
    runner, arguments, status = wrapper
    before_preflight = state == "start_failed"
    outcome = CommandOutcome(state, None, None if before_preflight else 42, None,
                             state != "cleanup_failed", code)

    def run(argv, _limit, *, on_preflight):
        assert not status.exists()
        if not before_preflight:
            _child, failure = _preflight(argv, on_preflight)
            assert failure is None
        return outcome

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == exit_code
    assert result.output.strip() == code
    if before_preflight:
        assert not status.exists()
    else:
        record = json.loads(status.read_bytes())
        assert record["status"] == state and record["code"] == code
        assert record["exit_code"] is None and record["cleanup_confirmed"] == outcome.cleanup_confirmed


def test_preflight_rejects_invalid_limits_identifiers_and_argv_before_status(wrapper, monkeypatch):
    runner, arguments, status = wrapper
    seen = []

    def run(argv, _limit, *, on_preflight):
        seen.append(argv)
        _child, failure = _preflight(argv, on_preflight)
        assert failure is not None, "analysis was released for invalid arguments"
        return failure

    monkeypatch.setattr(command_envelope, "run_command", run)
    invalid = []
    for value in ("0", "-1", "1.5", "65537", "１", "1" * 5000):
        candidate = arguments.copy()
        candidate[1] = value
        invalid.append(candidate)
    candidate = arguments.copy()
    candidate[3] = "../SOURCE_CANARY"
    invalid.extend([
        candidate,
        [*arguments[:-2], "bounded", "input.js"],
        [*arguments, "SOURCE_CANARY\0"],
        [*arguments, "x" * 33000],
        ["--SOURCE_CANARY"],
    ])
    for candidate in invalid:
        result = runner.invoke(entrypoint.bounded_command, candidate)
        assert result.exit_code != 0
        assert "command_arguments_invalid" in result.output
        assert "SOURCE_CANARY" not in result.output
        assert not status.exists()
    assert seen == []
    for child_options in (["--job-id=other"], ["--job-id", "other"]):
        result = runner.invoke(entrypoint.bounded_command, [*arguments, *child_options])
        assert result.exit_code == 1 and "command_arguments_invalid" in result.output
        assert not status.exists()
    assert len(seen) == 2


def test_preflight_preserves_existing_status_and_refuses_cache_targets(wrapper, monkeypatch):
    runner, arguments, status = wrapper
    preflights = []

    def run(argv, _limit, *, on_preflight):
        preflights.append(argv)
        _child, failure = _preflight(argv, on_preflight)
        assert failure is not None, "analysis was released for an invalid status path"
        return failure

    monkeypatch.setattr(command_envelope, "run_command", run)
    status.write_bytes(b"existing checkpoint canary")
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and "command_status_failed" in result.output
    assert status.read_bytes() == b"existing checkpoint canary"
    config_path = status.parent / "config.json"
    configured = status.parent / "configured-cache"
    fallback = status.parent / ".bundleInspector" / "cache"
    config_path.write_text(json.dumps({"cache_dir": str(configured)}), encoding="utf-8")
    for cache in (configured, fallback):
        cache.mkdir(parents=True)
        candidate = arguments.copy()
        candidate[5] = str(cache / "new-status.json")
        candidate.extend(["--config", str(config_path)])
        result = runner.invoke(entrypoint.bounded_command, candidate)
        assert result.exit_code == 1 and "command_status_failed" in result.output
        assert not (cache / "new-status.json").exists()
        assert list(cache.iterdir()) == []
    assert len(preflights) == 3


def test_config_snapshot_is_bounded_and_does_not_create_cache(wrapper, monkeypatch):
    runner, arguments, status = wrapper
    config_path = status.parent / "config.yaml"
    cache = status.parent / "not-created"
    config_path.write_text('cache_dir: "' + cache.as_posix() + '"\n', encoding="utf-8-sig")
    monkeypatch.setattr(Config, "ensure_dirs", lambda _self: pytest.fail("created directories"))
    seen = []

    def run(argv, _limit, *, on_preflight):
        seen.append(argv)
        assert not status.exists()
        _child, failure = _preflight(argv, on_preflight)
        assert not cache.exists()
        return failure or CommandOutcome("start_failed", None, 42, None, True, "command_start_failed")

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, [*arguments, "--config=" + str(config_path)])
    assert result.exit_code == 1 and len(seen) == 1
    assert seen[0][-1] == "--config=" + str(config_path)
    status.unlink()
    config_path.write_bytes(b"x" * (entrypoint._MAX_CONFIG_BYTES + 1))
    result = runner.invoke(entrypoint.bounded_command, [*arguments, "--config", str(config_path)])
    assert result.exit_code == 1 and "command_arguments_invalid" in result.output
    assert len(seen) == 2 and not status.exists() and not cache.exists()


def test_terminal_status_failure_cannot_turn_successful_process_into_success(wrapper, monkeypatch):
    runner, arguments, status = wrapper

    def run(argv, _limit, *, on_preflight):
        _child, failure = _preflight(argv, on_preflight)
        assert failure is None
        status.write_bytes(b"replacement canary")
        return CommandOutcome("process_exited", 0, 42, 12345, True)

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and "command_status_failed" in result.output
    assert status.read_bytes() == b"replacement canary"


def test_running_status_failure_is_delivered_to_backend_cleanup_path(wrapper, monkeypatch):
    runner, arguments, status = wrapper
    observed = []

    def failing_running(_self, _pid):
        raise CommandStatusError()

    def run(argv, _limit, *, on_preflight):
        _child, failure = _preflight(argv, on_preflight)
        assert failure.status == "status_failed" and failure.code == "command_status_failed"
        observed.append("callback failed; backend cleanup completed")
        return CommandOutcome("status_failed", None, 42, 12345, True, "command_status_failed")

    monkeypatch.setattr(CommandStatusFile, "running", failing_running)
    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and observed
    record = json.loads(status.read_bytes())
    assert record["status"] == "status_failed" and record["cleanup_confirmed"] is True


def test_entrypoint_delegates_ordinary_commands_and_dispatches_bounded_before_parsing(monkeypatch):
    ordinary = []
    bounded = []
    fake_cli = types.ModuleType("bundleInspector.cli")
    fake_cli.main = lambda **kwargs: ordinary.append(kwargs)
    monkeypatch.setitem(sys.modules, "bundleInspector.cli", fake_cli)
    monkeypatch.setattr(entrypoint.bounded_command, "main", lambda **kwargs: bounded.append(kwargs))
    entrypoint.main(["analyze", "input.js", "--quiet"])
    assert ordinary == [{"args": ["analyze", "input.js", "--quiet"], "prog_name": "bundleInspector"}]
    monkeypatch.setitem(sys.modules, "bundleInspector.cli", None)
    entrypoint.main(["bounded", "--help"])
    assert bounded == [{"args": ["--help"], "prog_name": "bundleInspector bounded"}]


def test_literal_option_values_and_short_clusters_do_not_select_config_or_job_id(wrapper, monkeypatch):
    runner, arguments, status = wrapper
    arguments[7] = "scan"
    arguments.extend([
        "--header", "--config=missing.json", "-vH--job-id=header-value",
        "--bearer-token", "--job-id", "-qc", "--config", "--", "--config=positional.js",
    ])
    seen = []

    def run(argv, _limit, *, on_preflight):
        seen.append(argv)
        child, failure = _preflight(argv, on_preflight)
        assert failure is None
        assert child == ("scan", "--job-id", "bounded-unit", *arguments[8:])
        return CommandOutcome("process_exited", 0, 42, None, True)

    monkeypatch.setattr(command_envelope, "run_command", run)
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 0, result.output
    assert seen == [(sys.executable, "-m", "bundleInspector.bounded_child", "bounded-unit", "scan", *arguments[8:])]
    assert json.loads(status.read_bytes())["status"] == "process_exited"


def test_last_actual_config_wins_and_parameter_callbacks_are_not_invoked(wrapper, monkeypatch):
    from bundleInspector.cli import analyze

    runner, arguments, status = wrapper
    config_path = status.parent / "effective.json"
    cache = status.parent / "effective-cache"
    cache.mkdir()
    config_path.write_text(json.dumps({"cache_dir": str(cache)}), encoding="utf-8")
    for parameter in analyze.params:
        monkeypatch.setattr(parameter, "callback", lambda *_args: pytest.fail("parameter callback invoked"))
    monkeypatch.setattr(analyze, "callback", lambda *_args, **_kwargs: pytest.fail("child command invoked"))
    preflights = []

    def run(argv, _limit, *, on_preflight):
        preflights.append(argv)
        _child, failure = _preflight(argv, on_preflight)
        assert failure is not None, "analysis was released before status validation"
        return failure

    monkeypatch.setattr(command_envelope, "run_command", run)
    arguments[5] = str(cache / "new-status.json")
    arguments.extend([
        "--config=missing.json", "--output", "--config=also-missing.json", "--config", str(config_path),
        "--locale", "not-a-valid-locale", "--", "--job-id=positional.js",
    ])
    result = runner.invoke(entrypoint.bounded_command, arguments)
    assert result.exit_code == 1 and "command_status_failed" in result.output
    assert list(cache.iterdir()) == [] and not status.exists()
    assert len(preflights) == 1
