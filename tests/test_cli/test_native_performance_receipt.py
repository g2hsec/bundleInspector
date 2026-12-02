"""Ordinary receipt requests observe the native command tree without a harness."""

import builtins
import json
from types import SimpleNamespace

import pytest

from bundleInspector.config import Config
from bundleInspector.core import performance_cli
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector


def test_normal_receipt_samples_the_command_tree_without_claiming_a_cap(tmp_path):
    path = tmp_path / "receipt.json"
    command = performance_cli.performance_receipt_options(lambda: 27)
    assert command(performance_receipt=path) == 27
    receipt = json.loads(path.read_text(encoding="utf-8"))
    assert receipt["memory"]["sample_count"] > 0
    assert receipt["memory"]["peak_process_tree_rss_bytes"] > 0
    assert receipt["memory"]["cap_bytes"] is None
    assert "memory_cap_unobserved" in receipt["invalid_reasons"]


def test_fresh_config_records_non_resume_without_claiming_cache_warmth():
    collector = PerformanceCollector()
    with activate_collector(collector):
        performance_cli.bind_local_identity(Config(), "a" * 64)
    assert collector.finish()["metadata"]["cache_mode"] == "non-resume"


@pytest.mark.parametrize("platform,expected", [
    ("linux", "linux_rss_bytes"), ("darwin", "unsupported"),
])
def test_native_backend_selection_is_available_without_windows_short_circuit(monkeypatch, platform, expected):
    from bundleInspector.core import process_tree_observer as observation

    monkeypatch.setattr(observation, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(observation, "sys", SimpleNamespace(platform=platform))
    assert observation.NativeProcessBackend().metric == expected


def test_optional_sampler_import_failure_preserves_command_result(tmp_path, monkeypatch):
    original = builtins.__import__

    def failed_import(name, *args, **kwargs):
        if name == "bundleInspector.core.process_tree_observer":
            raise MemoryError("private import error")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", failed_import)
    path = tmp_path / "receipt.json"
    command = performance_cli.performance_receipt_options(lambda: 27)
    assert command(performance_receipt=path) == 27
    receipt = json.loads(path.read_text(encoding="utf-8"))
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private import error" not in path.read_text(encoding="utf-8")
