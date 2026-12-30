"""Startup output reports the effective policy used by the executor."""
import json
from io import StringIO

import pytest
from click.testing import CliRunner
from rich.console import Console

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import execution_policy


def _header(monkeypatch, config, remote=False):
    output = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=output, width=1000, color_system=None))
    cli._print_runtime_context(mode="Remote scan" if remote else "Local analysis", target_count=1,
                               config=config, debug=False)
    return output.getvalue()


@pytest.mark.parametrize("remote,workers,timeout", [(False, 1, "none"), (True, 3, "7s")])
def test_legacy_header_reports_actual_mode_and_ignores_isolated_flags(monkeypatch, remote, workers, timeout):
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "3")
    monkeypatch.setattr(execution_policy, "effective_cpu_count", lambda: 2)
    config = Config(parser={"analysis_worker_timeout": 7}, performance={
        "workers": 8, "parse_cache_enabled": True, "ir_cache_enabled": True, "static_cache_enabled": True,
        "worker_memory_limit_mib": 256,
    })
    text = _header(monkeypatch, config, remote)
    assert f"workers={workers}" in text and f"work_timeout={timeout}" in text
    assert "execution=legacy" in text and "parse_cache=off" in text and "ir_cache=off" in text
    assert "static_cache=off" in text
    assert "admission_memory=" not in text and "worker_memory_limit=" not in text


@pytest.mark.parametrize("memory,expected", [(1024, 2), (768, 1), (512, 0)])
def test_isolated_header_reports_cpu_memory_clamp_and_active_timeouts(monkeypatch, memory, expected):
    monkeypatch.setattr(execution_policy, "effective_cpu_count", lambda: 3)
    config = Config(parser={"analysis_worker_timeout": 7}, performance={
        "execution": "isolated", "workers": 8, "job_memory_mib": memory,
        "controller_reserve_mib": 512, "worker_reserve_mib": 256,
        "parse_cache_enabled": True, "static_cache_enabled": True, "worker_memory_limit_mib": 128,
    })
    text = _header(monkeypatch, config)
    assert f"workers={expected}" in text and "cpu_limit=3" in text and "work_timeout=7s" in text
    assert f"admission_memory={memory}MiB" in text and "worker_memory_limit=128MiB" in text
    assert "parse_cache=eligible" in text and "ir_cache=off" in text
    assert "static_cache=eligible" in text
    assert "startup_timeout=60s" in text and "result_timeout=60s" in text and "commit_timeout=120s" in text


def _command(tmp_path, performance, *options):
    (tmp_path / "app.js").write_text('fetch("/api/x");', encoding="utf-8")
    config = tmp_path / "config.yml"
    config.write_text(json.dumps({"performance": performance, "cache_dir": str(tmp_path / "cache")}), encoding="utf-8")
    result = CliRunner().invoke(cli.main, [
        "analyze", str(tmp_path / "app.js"), "--config", str(config), "--format", "json",
        "--output", str(tmp_path / "report.json"), *options,
    ])
    return result.exit_code, " ".join(result.output.split())


def test_a_worker_limit_that_does_nothing_is_disclosed(tmp_path):
    legacy = {"execution": "legacy", "worker_memory_limit_mib": 512}
    code, text = _command(tmp_path, legacy)
    assert code == 0 and (tmp_path / "report.json").is_file()
    assert "worker_memory_limit_mib works only with performance.execution: isolated" in text
    assert "'bundleInspector bounded --memory-limit-mib 512'" in text
    assert "works only with" not in _command(tmp_path, {})[1]
    assert "works only with" not in _command(tmp_path, legacy, "--quiet")[1]


@pytest.mark.parametrize("settings, name, needed, available, raised", [
    ({"job_memory_mib": 8192, "worker_memory_limit_mib": 7681}, "worker_memory_limit_mib", 7681, 7680, 8193),
    ({"job_memory_mib": 8192, "worker_memory_limit_mib": 16384}, "worker_memory_limit_mib", 16384, 7680, 16896),
    ({"job_memory_mib": 600}, "worker_reserve_mib", 256, 88, 768),
    ({"job_memory_mib": 100, "worker_memory_limit_mib": 64}, "worker_reserve_mib", 256, 0, 768),
])
def test_memory_settings_without_a_worker_are_refused(tmp_path, settings, name, needed, available, raised):
    code, text = _command(tmp_path, {"execution": "isolated", **settings}, "--quiet")
    assert code == 2 and not (tmp_path / "report.json").exists()
    assert f"performance.{name} is {needed} MiB" in text and f"leaves {available} MiB" in text
    assert f"Raise performance.job_memory_mib to at least {raised}" in text
    fixed = Config(performance={"execution": "isolated", **settings, "job_memory_mib": raised})
    assert execution_policy.resolve_execution_plan(fixed).effective_workers == 1
