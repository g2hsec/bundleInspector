"""Startup output reports the effective policy used by the executor."""
from io import StringIO

import pytest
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
    assert "startup_timeout=15s" in text and "result_timeout=15s" in text and "commit_timeout=30s" in text
