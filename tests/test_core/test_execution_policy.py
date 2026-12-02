"""Actual execution ceilings under affinity and container CPU bandwidth limits."""

import pytest

from bundleInspector.config import Config
from bundleInspector.core import execution_policy as policy


def test_python312_affinity_and_process_count_both_constrain_auto(monkeypatch):
    monkeypatch.setattr(policy.os, "cpu_count", lambda: 32)
    monkeypatch.delattr(policy.os, "process_cpu_count", raising=False)
    monkeypatch.setattr(policy.os, "sched_getaffinity", lambda _: {7}, raising=False)
    monkeypatch.setattr(policy, "_linux_quota_cpu_count", lambda: None)
    config = Config(performance={"execution": "isolated", "workers": "auto"})
    assert policy.resolve_execution_plan(config).effective_workers == 1
    monkeypatch.setattr(policy.os, "sched_getaffinity", lambda _: set(range(8)))
    monkeypatch.setattr(policy.os, "process_cpu_count", lambda: 2, raising=False)
    assert policy.resolve_execution_plan(config).effective_workers == 2


@pytest.mark.parametrize("unified", [True, False])
def test_quota_mount_root_mapping_and_tighter_ancestor(monkeypatch, unified):
    filesystem = "cgroup2 cgroup rw" if unified else "cgroup cgroup rw,cpu,cpuacct"
    files = {
        "/proc/self/cgroup": "0::/tenant/job\n" if unified else "4:cpu,cpuacct:/tenant/job\n",
        "/proc/self/mountinfo": f"21 20 0:25 /tenant /cg\\040mount rw - {filesystem}\n",
    }
    for path, quota in (("/cg mount/job", "350000"), ("/cg mount", "150000")):
        if unified:
            files[f"{path}/cpu.max"] = f"{quota} 100000"
        else:
            files[f"{path}/cpu.cfs_quota_us"] = quota
            files[f"{path}/cpu.cfs_period_us"] = "100000"
    reads = []

    def read(path, limit=65536):
        key = str(path).replace("\\", "/")
        reads.append(key)
        return files.get(key, "")

    monkeypatch.setattr(policy, "_read_text", read)
    assert policy._linux_quota_cpu_count() == 2
    assert not any(path.startswith("/cpu.") for path in reads)


def test_unlimited_and_invalid_quota_use_other_ceilings(monkeypatch):
    files = {
        "/proc/self/cgroup": "0::/job\n",
        "/proc/self/mountinfo": "21 20 0:25 / /cg rw - cgroup2 cgroup rw\n",
        "/cg/job/cpu.max": "max 100000",
        "/cg/cpu.max": "200000 0",
    }
    monkeypatch.setattr(policy, "_read_text", lambda path, limit=65536: files.get(str(path).replace("\\", "/"), ""))
    assert policy._linux_quota_cpu_count() is None
    files["/cg/job/cpu.max"] = "20000 100000"
    assert policy._linux_quota_cpu_count() == 1


def test_explicit_workers_memory_and_legacy_are_displayed_as_executed(monkeypatch):
    monkeypatch.setattr(policy, "effective_cpu_count", lambda: 2)
    config = Config(performance={
        "execution": "isolated", "workers": 8, "worker_memory_limit_mib": 1024,
        "job_memory_mib": 1536, "controller_reserve_mib": 512, "parse_cache_enabled": True,
    })
    plan = policy.resolve_execution_plan(config)
    assert (plan.requested_workers, plan.effective_workers, plan.worker_memory_limit_bytes) == (8, 1, 1024**3)
    assert plan.parse_cache_enabled and plan.per_asset_timeout_seconds == config.parser.analysis_worker_timeout
    config.performance.job_memory_mib = 512
    assert policy.resolve_execution_plan(config).effective_workers == 0
    config.performance.execution = "legacy"
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "auto")
    assert policy.resolve_execution_plan(config, remote=True).effective_workers == 2
    local = policy.resolve_execution_plan(config)
    assert local.effective_workers == 1 and local.per_asset_timeout_seconds is None
    assert local.worker_memory_limit_bytes is None and not local.parse_cache_enabled


def test_bounded_missing_cpu_file_is_optional(tmp_path):
    assert policy._read_text(tmp_path / "missing") == ""
    path = tmp_path / "cpu.max"
    path.write_text("x" * 129, encoding="utf-8")
    assert policy._read_text(path, 128) == ""


def test_windows_affinity_provider_is_used_on_python312(monkeypatch):
    monkeypatch.setattr(policy.sys, "platform", "win32")
    monkeypatch.setattr(policy.os, "cpu_count", lambda: 32)
    monkeypatch.delattr(policy.os, "process_cpu_count", raising=False)
    monkeypatch.delattr(policy.os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(policy, "_windows_affinity_cpu_count", lambda: 3)
    assert policy.effective_cpu_count() == 3
