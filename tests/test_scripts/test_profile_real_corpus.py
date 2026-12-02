"""Owned local profile bookkeeping; all command and benchmark execution is mocked."""

import hashlib
import json
import linecache
import os
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundleInspector.core.command_envelope import CommandOutcome
from scripts import profile_real_corpus as profile


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    root.mkdir()
    source = root / "input.js"
    source.write_bytes(b'fetch("/PRIVATE_SOURCE_CANARY");')
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps({"private": "PRIVATE_PROVENANCE", "files": [{
        "path": "input.js", "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "bytes": source.stat().st_size,
    }]}), encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"auth": {"headers": {"X-Test": "PRIVATE_CONFIG_CANARY"}}}), encoding="utf-8")
    monkeypatch.setattr(profile, "_identity", lambda paths, config: {
        "candidate_sha256": "a" * 64, "runtime_sha256": "b" * 64,
        "inputs": [{"sha256": profile._file_digest(path), "bytes": path.stat().st_size} for path in paths],
        "effective_policy_sha256": profile._digest(config),
    })
    monkeypatch.setattr(profile.threading, "active_count", lambda: 1)
    monkeypatch.setattr(profile.sys, "platform", "win32")
    return manifest, config, tmp_path / "results", source


def _outcome(status="process_exited", *, cleanup=True, code=None):
    return CommandOutcome(status, 0 if status == "process_exited" else None, 42, 4096, cleanup, code)


def _observation():
    return {
        "native_analysis_complete": True,
        "terminal": dict.fromkeys(("collection", "analysis", "publication", "output"), "completed"),
        "observer_cleanup_confirmed": True, "runner_code_count": 0,
        "memory_sampling_status": "FAIL", "peak_sampled_tree_bytes": 123,
    }


def test_freezes_private_inputs_before_owned_launch_and_restores_environment(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    original_environment = dict(os.environ)
    calls = []

    def launch(argv, limit_bytes, *, timeout_s):
        public = json.loads((output / "plan.json").read_bytes())
        child_path = Path(argv[-1])
        child = json.loads(child_path.read_bytes())
        inherited = profile._expected_child_environment(dict(os.environ))
        with profile._child_environment(inherited):
            private, parsed, paths = profile._private_plan(child_path)
        assert parsed == child and len(paths) == 1
        effective = json.loads((private / "config.json").read_bytes())
        assert effective["resume"] is False and effective["job_id"] == "real-corpus-profile"
        assert effective["performance"]["execution"] == "legacy"
        assert effective["performance"]["workers"] == 1
        assert not Path(effective["cache_dir"]).exists()
        assert Path(effective["cache_dir"]).parent == private
        assert os.environ["TEMP"] == os.environ["TMP"] == str(private / "temp")
        assert profile._digest(dict(os.environ)) == child["launch_environment_sha256"]
        assert profile._digest(inherited) == child["environment_sha256"]
        assert argv[1:5] == ("-B", "-m", "scripts.profile_real_corpus", "--child")
        assert limit_bytes == 4096 * 1024 * 1024 and timeout_s == 120
        assert public["stack_delay_seconds"] == 90 and public["stack_dump_count"] == 1
        assert public["child_plan_sha256"] == profile._file_digest(child_path)
        calls.append(argv)
        return _outcome()

    monkeypatch.setattr(profile, "run_command", launch)
    monkeypatch.setattr(profile, "_observation", lambda _path: _observation())
    monkeypatch.setattr(profile, "_profile_projection", lambda _path: {"status": "present", "functions": []})
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert len(calls) == 1 and dict(os.environ) == original_environment
    assert result["analysis_complete"] and result["profile_usable"]
    assert result["observation"]["memory_sampling_status"] == "FAIL"
    assert result["outcome"]["peak_committed_bytes"] == 4096
    assert result["semantic_parity"] == "NOT_ESTABLISHED" and not result["quality_claim"]
    for path in output.glob("*.json"):
        assert "PRIVATE_" not in path.read_text() and str(manifest) not in path.read_text()


@pytest.mark.parametrize("status,cleanup", [("timed_out", True), ("cleanup_failed", False)])
def test_timeout_or_unconfirmed_cleanup_never_retries_or_invents_observation(corpus, monkeypatch, status, cleanup):
    manifest, config, output, _source = corpus
    calls = []

    def launch(*_args, **_kwargs):
        calls.append(1)
        (output / "private" / "stack.txt").write_text("PRIVATE_STACK_CANARY", encoding="utf-8")
        return _outcome(status, cleanup=cleanup, code="command_timeout" if cleanup else "command_cleanup_failed")

    monkeypatch.setattr(profile, "run_command", launch)
    monkeypatch.setattr(profile, "_observation", lambda _path: None)
    monkeypatch.setattr(profile, "_profile_projection", lambda _path: pytest.fail("read unflushed profile"))
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert len(calls) == 1 and result["retries"] == 0
    assert result["censored"] is (status == "timed_out")
    assert result["outcome"]["cleanup_confirmed"] is cleanup
    assert result["observation"] is None and not result["analysis_complete"]
    assert result["stack"]["status"] == "present" and not result["profile_usable"]
    assert "PRIVATE_" not in json.dumps(result)


def test_backend_exception_restores_environment_and_records_unknown_cleanup(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    environment = dict(os.environ)

    def fail(*_args, **_kwargs):
        raise RuntimeError("PRIVATE_EXCEPTION_CANARY")

    monkeypatch.setattr(profile, "run_command", fail)
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert dict(os.environ) == environment
    assert result["outcome"]["status"] == "unobserved"
    assert not result["outcome"]["cleanup_confirmed"]
    assert "PRIVATE_" not in json.dumps(result)


def test_windows_native_environment_freeze_removes_empty_values_and_restores_them(corpus, monkeypatch):
    manifest, config, output, _source = corpus
    monkeypatch.setenv("PROFILE_EMPTY_CANARY", "")
    original_environment = dict(os.environ)

    def launch(argv, *_args, **_kwargs):
        # Model Windows native inheritance, which omits empty CRT values.
        inherited = {name: value for name, value in os.environ.items() if value != ""}
        plan = json.loads(Path(argv[-1]).read_bytes())
        assert "PROFILE_EMPTY_CANARY" not in os.environ
        assert profile._digest(inherited) == plan["launch_environment_sha256"]
        with profile._child_environment(profile._expected_child_environment(inherited)):
            profile._private_plan(argv[-1])
        return _outcome()

    monkeypatch.setattr(profile, "run_command", launch)
    profile.run_profile(manifest, config_file=config, output_dir=output)
    assert dict(os.environ) == original_environment
    assert os.environ["PROFILE_EMPTY_CANARY"] == ""


@pytest.mark.parametrize("failure", ["environment", "unknown"])
def test_child_startup_failure_records_only_fixed_code_without_traceback(corpus, monkeypatch, failure):
    manifest, config, output, _source = corpus

    def launch(argv, *_args, **_kwargs):
        if failure == "environment":
            inherited = profile._expected_child_environment(dict(os.environ))
            with profile._child_environment({**inherited, "PROFILE_DIFFERENT": "1"}):
                assert profile.main(["--child", argv[-1]]) == 1
        else:
            def fail(_path):
                raise ValueError("PRIVATE_EXCEPTION_CANARY")

            monkeypatch.setattr(profile, "_profile_child", fail)
            assert profile.main(["--child", argv[-1]]) == 1
        return CommandOutcome("process_exited", 1, 42, 4096, True)

    monkeypatch.setattr(profile, "run_command", launch)
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert result["child_failure"] == {
        "status": "present", "code": "profile_child_environment_changed" if failure == "environment" else "profile_child_failed",
    }
    record = json.loads((output / "private" / "child-failure.json").read_bytes())
    assert set(record) == {"schema", "code"} and "PRIVATE_" not in json.dumps(record)
    assert not result["analysis_complete"] and result["observation"] is None
    assert result["stack"]["status"] == "missing"


def test_expected_child_home_requires_windows_venv_executable_relationship(tmp_path, monkeypatch):
    prefix = tmp_path / "venv"
    scripts = prefix / "Scripts"
    scripts.mkdir(parents=True)
    executable = scripts / "python.exe"
    executable.write_bytes(b"fixture")
    state = SimpleNamespace(platform="win32", prefix=str(prefix), base_prefix="frozen-base-prefix",
                            executable=str(executable))
    monkeypatch.setattr(profile, "sys", state)
    assert profile._expected_child_environment({"KEEP": "value"}) == {
        "KEEP": "value", "PYTHONHOME": "frozen-base-prefix",
    }
    state.platform = "linux"
    assert profile._expected_child_environment({"KEEP": "value"}) == {"KEEP": "value"}
    state.platform, state.prefix = "win32", state.base_prefix
    assert profile._expected_child_environment({"KEEP": "value"}) == {"KEEP": "value"}
    state.prefix = str(tmp_path)
    assert profile._expected_child_environment({"KEEP": "value"}) == {"KEEP": "value"}


def test_child_rejects_wrong_launcher_home_without_ignoring_it(corpus, monkeypatch):
    manifest, config, output, _source = corpus

    def launch(argv, *_args, **_kwargs):
        inherited = profile._expected_child_environment(dict(os.environ))
        with profile._child_environment({**inherited, "PYTHONHOME": "PRIVATE_WRONG_HOME"}):
            with pytest.raises(ValueError, match="^profile_child_environment_changed$"):
                profile._private_plan(argv[-1])
        return _outcome("start_failed")

    monkeypatch.setattr(profile, "run_command", launch)
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert not result["analysis_complete"]


def test_input_drift_invalidates_normally_completed_profile(corpus, monkeypatch):
    manifest, config, output, source = corpus

    def launch(*_args, **_kwargs):
        source.write_bytes(b"changed")
        return _outcome()

    monkeypatch.setattr(profile, "run_command", launch)
    monkeypatch.setattr(profile, "_observation", lambda _path: _observation())
    monkeypatch.setattr(profile, "_profile_projection", lambda _path: {"status": "present", "functions": []})
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert not result["identity_matches"] and not result["profile_usable"]
    assert not result["analysis_complete"]


@pytest.mark.parametrize("fault", ["platform", "deadline", "memory", "threads", "custom_rules", "profile_flag"])
def test_unsupported_policy_fails_before_creating_output(corpus, monkeypatch, fault):
    manifest, config, output, _source = corpus
    options = {}
    if fault == "platform":
        monkeypatch.setattr(profile.sys, "platform", "linux")
    elif fault == "deadline":
        options["deadline"] = 601
    elif fault == "memory":
        options["memory_limit_mib"] = 4097
    elif fault == "threads":
        monkeypatch.setattr(profile.threading, "active_count", lambda: 2)
    elif fault == "profile_flag":
        options["profile_enabled"] = 0
    else:
        config.write_text(json.dumps({"rules": {"custom_rules_file": "PRIVATE_CONFIG_CANARY"}}))
    monkeypatch.setattr(profile, "run_command", lambda *_args, **_kwargs: pytest.fail("launched"))
    with pytest.raises(ValueError):
        profile.run_profile(manifest, config_file=config, output_dir=output, **options)
    assert not output.exists()


def test_child_plan_rejects_extra_fields_before_benchmark(corpus, monkeypatch):
    manifest, config, output, _source = corpus

    def launch(argv, *_args, **_kwargs):
        path = Path(argv[-1])
        plan = json.loads(path.read_bytes())
        plan["injected"] = "PRIVATE_SOURCE_CANARY"
        path.write_text(json.dumps(plan))
        with pytest.raises(ValueError, match="profile_child_plan_invalid"):
            profile._private_plan(path)
        return _outcome("start_failed")

    monkeypatch.setattr(profile, "run_command", launch)
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert not result["identity_matches"]


@pytest.mark.parametrize("profile_enabled", [True, False])
@pytest.mark.parametrize("fails", [False, True])
def test_child_arms_one_delayed_dump_before_benchmark_and_flushes_on_orderly_exit(tmp_path, monkeypatch, profile_enabled, fails):
    events = []
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.setattr(profile, "_private_plan", lambda _path: (private, {"stack_delay_seconds": 90, "profile_enabled": profile_enabled}, (tmp_path / "input.js",)))
    monkeypatch.setattr(profile.sys, "addaudithook", lambda hook: events.append(("audit", hook)))

    class Sampler:
        def __init__(self, path, delay):
            self.path, self.delay = path, delay

        def start(self):
            events.append(("stack", self.delay, self.path))

        def close(self):
            events.append(("cancel",))

    monkeypatch.setattr(profile, "_PythonStackSampler", Sampler)

    class Profiler:
        def enable(self):
            events.append(("enable",))

        def disable(self):
            events.append(("disable",))

        def dump_stats(self, path):
            events.append(("dump", path))

    def benchmark(paths, **options):
        events.append(("benchmark", paths, options))
        if fails:
            raise RuntimeError("PRIVATE_BENCHMARK_EXCEPTION")
        return {"cli": {"exit_code": 0}}

    monkeypatch.setattr(profile.cProfile, "Profile", Profiler if profile_enabled else lambda: pytest.fail("profiler created"))
    monkeypatch.setitem(profile.sys.modules, "scripts.benchmark_pipeline", SimpleNamespace(run_local_cli_benchmark=benchmark))
    if fails:
        with pytest.raises(RuntimeError, match="PRIVATE_BENCHMARK_EXCEPTION"):
            profile._profile_child("unused")
    else:
        assert profile._profile_child("unused") == 0
    assert [event[0] for event in events] == (
        ["audit", "stack", "enable", "benchmark", "disable", "cancel", "dump"] if profile_enabled
        else ["audit", "stack", "benchmark", "cancel"]
    )
    assert events[1][1] == 90 and events[1][2] == private / "stack.txt"
    benchmark = next(event for event in events if event[0] == "benchmark")
    assert benchmark[2]["telemetry"] == "diagnostic" and benchmark[2]["memory_observer"] == "isolated"
    if profile_enabled:
        assert Path(events[-1][1]) == private / "profile.pstats"
    else:
        assert not (private / "profile.pstats").exists()


def test_python_sampler_cancels_and_joins_before_deadline(tmp_path, monkeypatch):
    monkeypatch.setattr(profile, "_bounded_python_stack", lambda _cancel: pytest.fail("cancelled sample ran"))
    sampler = profile._PythonStackSampler(tmp_path / "stack.txt", 90)
    sampler.start()
    assert sampler.thread.daemon
    sampler.close()
    assert not sampler.thread.is_alive()
    assert (tmp_path / "stack.txt").read_bytes() == b""


def test_python_sampler_runs_once_and_handles_short_writes(tmp_path, monkeypatch):
    sampled = threading.Event()
    calls = []

    def snapshot(_cancel):
        calls.append(1)
        sampled.set()
        return b"metadata only\n"

    native_write = os.write
    monkeypatch.setattr(profile, "_bounded_python_stack", snapshot)
    monkeypatch.setattr(profile.os, "write", lambda descriptor, data: native_write(descriptor, data[:3]))
    sampler = profile._PythonStackSampler(tmp_path / "stack.txt", 0)
    sampler.start()
    assert sampled.wait(2)
    sampler.thread.join(2)
    sampler.close()
    assert calls == [1] and not sampler.thread.is_alive()
    assert (tmp_path / "stack.txt").read_bytes() == b"metadata only\n"


def test_python_sampler_fault_is_fixed_and_never_prints_private_traceback(tmp_path, monkeypatch, capsys):
    def fail(_cancel):
        raise RuntimeError("PRIVATE_SAMPLER_EXCEPTION")

    monkeypatch.setattr(profile, "_bounded_python_stack", fail)
    sampler = profile._PythonStackSampler(tmp_path / "stack.txt", 0)
    try:
        sampler.start()
    except ValueError as error:
        assert str(error) == "profile_stack_sampler_failed"
    sampler.thread.join(2)
    with pytest.raises(ValueError, match="^profile_stack_sampler_failed$"):
        sampler.close()
    assert not sampler.thread.is_alive()
    assert capsys.readouterr().err == ""


def test_python_sampler_never_overwrites_existing_private_stack(tmp_path):
    path = tmp_path / "stack.txt"
    path.write_bytes(b"existing private stack")
    sampler = profile._PythonStackSampler(path, 90)
    with pytest.raises(ValueError, match="^profile_stack_sampler_failed$"):
        sampler.start()
    with pytest.raises(ValueError, match="^profile_stack_sampler_failed$"):
        sampler.close()
    assert not sampler.thread.is_alive() and path.read_bytes() == b"existing private stack"


def test_join_timeout_retains_worker_descriptor_ownership(tmp_path, monkeypatch):
    calls = []
    sampler = profile._PythonStackSampler(tmp_path / "stack.txt", 90)
    sampler.thread = SimpleNamespace(
        ident=1, join=lambda timeout: calls.append(timeout), is_alive=lambda: True,
    )
    monkeypatch.setattr(profile.os, "close", lambda _descriptor: pytest.fail("parent closed worker descriptor"))
    with pytest.raises(ValueError, match="^profile_stack_sampler_cleanup_failed$"):
        sampler.close()
    assert sampler.cancel.is_set() and calls == [profile._STACK_SAMPLER_JOIN_SECONDS]


def _mock_frames(monkeypatch, *, threads=5, depth=6, filename="fixture.py"):
    heads = {}
    for identity in range(1, threads + 1):
        frame = None
        for line in range(depth, 0, -1):
            frame = SimpleNamespace(
                f_code=SimpleNamespace(co_filename=filename, co_name=f"frame_{line}"),
                f_lineno=line, f_back=frame,
            )
        heads[identity] = frame
    monkeypatch.setattr(profile.sys, "_current_frames", lambda: heads)
    monkeypatch.setattr(profile.threading, "main_thread", lambda: SimpleNamespace(ident=threads))
    monkeypatch.setattr(profile.threading, "get_ident", lambda: -1)
    return heads


def test_python_frame_snapshot_pins_bounded_frames_and_prioritizes_main_thread(monkeypatch):
    heads = _mock_frames(monkeypatch)
    monkeypatch.setattr(profile, "_STACK_SAMPLE_THREADS", 2)
    monkeypatch.setattr(profile, "_STACK_SAMPLE_FRAMES", 2)
    payload = profile._bounded_python_stack(threading.Event()).decode("ascii")
    assert payload.index("Thread 5:") < payload.index("Thread 1:")
    assert "Thread 2:" not in payload and payload.count("  File ") == 4
    assert "frame_3" not in payload
    assert payload.count("... frame limit") == 2 and "... thread limit" in payload
    assert heads == {}  # All snapshot frame pins are released on return.


def test_python_frame_snapshot_byte_cap_and_metadata_field_bounds(monkeypatch):
    _mock_frames(monkeypatch, filename="한" * 5000 + "\nPRIVATE_TRAILING_FILENAME")
    monkeypatch.setattr(profile, "_STACK_SAMPLE_BYTES", 256)
    payload = profile._bounded_python_stack(threading.Event())
    assert len(payload) <= 256 and payload.endswith(b"... stack output limit\n")
    assert b"PRIVATE_TRAILING_FILENAME" not in payload


def test_python_frame_snapshot_never_reads_source_or_local_values(monkeypatch):
    private_local = "PRIVATE_LOCAL_AND_SOURCE_CANARY"
    monkeypatch.setattr(linecache, "getline", lambda *_args: pytest.fail("source line read"))
    monkeypatch.setattr(profile.threading, "get_ident", lambda: -1)
    payload = profile._bounded_python_stack(threading.Event())
    assert b"test_python_frame_snapshot_never_reads_source_or_local_values" in payload
    assert private_local.encode() not in payload


def test_cancelled_python_snapshot_avoids_frame_enumeration(monkeypatch):
    cancel = threading.Event()
    cancel.set()
    monkeypatch.setattr(profile.sys, "_current_frames", lambda: pytest.fail("cancelled enumeration"))
    assert profile._bounded_python_stack(cancel) == b""


def test_analysis_only_freezes_mode_and_explicit_longer_deadline_and_returns_cli_success(corpus, monkeypatch, capsys):
    manifest, config, output, _source = corpus

    def launch(argv, limit_bytes, *, timeout_s):
        child = json.loads(Path(argv[-1]).read_bytes())
        plan = json.loads((output / "plan.json").read_bytes())
        assert child["profile_enabled"] is False and plan["profile_enabled"] is False
        assert child["stack_delay_seconds"] == 90 and timeout_s == plan["deadline_seconds"] == 600
        assert limit_bytes == 4096 * 1024 * 1024
        with profile._child_environment(profile._expected_child_environment(dict(os.environ))):
            profile._private_plan(argv[-1])
        return _outcome()

    monkeypatch.setattr(profile, "run_command", launch)
    monkeypatch.setattr(profile, "_observation", lambda _path: _observation())
    monkeypatch.setattr(profile, "_profile_projection", lambda _path: pytest.fail("read disabled profile"))
    assert profile.main(["--corpus-manifest", str(manifest), "--config", str(config),
                         "--output-dir", str(output), "--deadline", "600", "--no-profile"]) == 0
    result = json.loads((output / "summary.json").read_bytes())
    assert result["analysis_complete"] and result["identity_matches"]
    assert result["profile"] == {"status": "disabled", "functions": []}
    assert result["profile_enabled"] is False and not result["profile_usable"]
    assert not result["quality_claim"] and capsys.readouterr().err == ""


def test_private_child_plan_rejects_nonboolean_profile_flag(corpus, monkeypatch):
    manifest, config, output, _source = corpus

    def launch(argv, *_args, **_kwargs):
        path = Path(argv[-1])
        plan = json.loads(path.read_bytes())
        plan["profile_enabled"] = 0
        path.write_text(json.dumps(plan))
        with pytest.raises(ValueError, match="^profile_child_plan_invalid$"):
            profile._private_plan(path)
        return _outcome("start_failed")

    monkeypatch.setattr(profile, "run_command", launch)
    result = profile.run_profile(manifest, config_file=config, output_dir=output)
    assert not result["identity_matches"] and not result["analysis_complete"]


def test_network_guard_allows_numeric_loopback_but_never_external_resolution_or_connection():
    for event, arguments in (("socket.getaddrinfo", ("127.0.0.1", 80)),
                             ("socket.connect", (None, ("::1", 80, 0, 0))),
                             ("socket.sendto", (None, b"data", ("127.0.0.1", 80)))):
        profile._network_guard(event, arguments)
    for event, arguments in (("socket.getaddrinfo", ("PRIVATE_SOURCE_CANARY.invalid", 80)),
                             ("socket.connect", (None, ("192.0.2.1", 443))),
                             ("socket.sendto", (None, b"data", ("192.0.2.1", 80)))):
        with pytest.raises(RuntimeError, match="^profile_external_network_denied$"):
            profile._network_guard(event, arguments)


def test_profile_projection_omits_external_paths_callers_and_raw_function_values(tmp_path, monkeypatch):
    raw = tmp_path / "profile.pstats"
    raw.write_bytes(b"mock profile")
    stats = SimpleNamespace(stats={
        (str(profile._ROOT / "scripts" / "profile_real_corpus.py"), 1, "run_profile"): (2, 3, 0.5, 1.5, {"PRIVATE_CALLER": 1}),
        (str(tmp_path / "PRIVATE_SOURCE_CANARY.py"), 2, "external"): (1, 1, 2.0, 3.0, {}),
        (str(profile._ROOT / "scripts" / "profile_real_corpus.py"), 3, "PRIVATE RAW VALUE"): (1, 1, 2.0, 3.0, {}),
    }, total_calls=5, prim_calls=4, total_tt=2.5)
    monkeypatch.setattr(profile.pstats, "Stats", lambda *_args, **_kwargs: stats)
    result = profile._profile_projection(raw)
    assert result["status"] == "present" and result["project_function_count"] == 1
    assert result["functions"][0]["file"] == "scripts/profile_real_corpus.py"
    assert result["functions"][0]["cumulative_seconds"] == 1.5
    assert "PRIVATE_" not in json.dumps(result) and str(tmp_path) not in json.dumps(result)


def test_child_failure_and_parent_validation_print_no_private_exception(tmp_path, monkeypatch, capsys):
    def fail(_path):
        raise RuntimeError("PRIVATE_EXCEPTION_CANARY")

    monkeypatch.setattr(profile, "_profile_child", fail)
    assert profile.main(["--child", "PRIVATE_PATH_CANARY"]) == 1
    assert profile.main(["--corpus-manifest", str(tmp_path / "missing"),
                         "--config", str(tmp_path / "config"), "--output-dir", str(tmp_path / "out")]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.strip() == "real_corpus_profile_rejected"
