"""Actual execution ceilings under affinity and container CPU bandwidth limits."""

import subprocess
import sys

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


_GIB = 1024**3


@pytest.mark.parametrize("total, available, budget", [
    (4, 4, 2),  # half of a small machine
    (8, 8, 4),
    (16, 16, 12),
    (32, 32, 24),
    (128, 128, 96),
    (16, 5, 4.5),  # no more than is free now
    (None, None, 4),
])
def test_the_automatic_budget_follows_the_memory_of_the_machine(monkeypatch, total, available, budget):
    sizes = tuple(None if value is None else value * _GIB for value in (total, available))
    monkeypatch.setattr(policy, "machine_memory", lambda: sizes)
    plan = policy.resolve_execution_plan(Config(performance={"execution": "isolated"}))
    assert plan.job_memory_bytes == budget * _GIB
    assert plan.input_memory_multiplier == policy.AUTOMATIC_INPUT_MULTIPLIER


def test_a_machine_without_free_memory_still_gets_one_worker(monkeypatch):
    monkeypatch.setattr(policy, "machine_memory", lambda: (2 * _GIB, 0))
    for limit in (None, 1024):
        config = Config(performance={"execution": "isolated", "worker_memory_limit_mib": limit})
        plan = policy.resolve_execution_plan(config)
        assert plan.effective_workers >= 1
        # One worker's reserve leaves room for an input beside the controller's.
        workers = plan.effective_workers * config.performance.worker_reserve_mib
        assert plan.job_memory_bytes // 1024**2 >= config.performance.controller_reserve_mib + workers


def test_a_configured_budget_keeps_its_own_estimate(monkeypatch):
    monkeypatch.setattr(policy, "machine_memory", lambda: (8 * _GIB, 8 * _GIB))
    plan = policy.resolve_execution_plan(Config(performance={"execution": "isolated", "job_memory_mib": 2048}))
    assert (plan.job_memory_bytes, plan.input_memory_multiplier) == (2 * _GIB, 32)
    plan = policy.resolve_execution_plan(Config(performance={"input_memory_multiplier": 700}))
    assert plan.input_memory_multiplier == 700


@pytest.mark.parametrize("unified", [True, False])
def test_a_container_limit_is_the_memory_of_the_machine(monkeypatch, unified):
    names = ("memory.max", "memory.current") if unified else ("memory.limit_in_bytes", "memory.usage_in_bytes")
    files = {
        "/proc/meminfo": "MemTotal:       65536000 kB\nMemAvailable:   32768000 kB\n",
        "/proc/self/cgroup": "0::/job\n" if unified else "9:memory:/job\n",
        "/proc/self/mountinfo": "21 20 0:25 / /cg rw - " + (
            "cgroup2 cgroup rw\n" if unified else "cgroup cgroup rw,memory\n"
        ),
        f"/cg/job/{names[0]}": str(3 * _GIB),
        f"/cg/job/{names[1]}": str(_GIB),
        f"/cg/{names[0]}": "max" if unified else str(2**63 - 4096),
    }
    monkeypatch.setattr(policy, "_read_text", lambda path, limit=65536: files.get(str(path).replace("\\", "/"), ""))
    monkeypatch.setattr(policy.sys, "platform", "linux")
    monkeypatch.setattr(
        policy.os, "sysconf", {"SC_PHYS_PAGES": 16 * _GIB // 4096, "SC_PAGE_SIZE": 4096}.__getitem__, raising=False,
    )
    assert policy.machine_memory() == (3 * _GIB, 2 * _GIB)
    del files[f"/cg/job/{names[0]}"]
    assert policy.machine_memory() == (16 * _GIB, 32768000 * 1024)


def test_the_memory_of_this_machine_is_read():
    total, available = policy.machine_memory()
    assert total is not None and total > 256 * 1024**2
    assert available is None or 0 <= available <= total


@pytest.mark.parametrize("settings, sizes, mode", [
    ({}, None, "isolated"),  # a remote scan
    ({}, [], "legacy"),
    ({}, [5_000_000], "legacy"),  # one file has nothing to run beside it
    ({}, [5_000_000, 1_000], "legacy"),
    ({}, [5_000_000, 40_000, 30_000], "isolated"),
    ({"workers": 1}, [5_000_000, 5_000_000], "legacy"),
    ({"workers": 1}, None, "isolated"),
    ({"execution": "legacy"}, None, "legacy"),
    ({"execution": "isolated"}, [1], "isolated"),
    ({"worker_memory_limit_mib": 512}, [1], "isolated"),
    ({"parse_cache_enabled": True}, [1], "isolated"),
])
def test_a_command_chooses_workers_where_they_help(monkeypatch, settings, sizes, mode):
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    monkeypatch.setattr(policy, "effective_cpu_count", lambda: 4)
    monkeypatch.setattr(policy, "machine_memory", lambda: (32 * _GIB, 32 * _GIB))
    config = Config(performance=settings)
    assert policy.automatic_execution(config, input_sizes=sizes) == mode
    # Until a command chooses, analysis runs in the calling process.
    if "execution" not in settings:
        assert policy.resolve_execution_plan(config).execution_mode == "legacy"


@pytest.mark.parametrize("total, limit", [
    (4, 2), (8, 4), (16, 12), (32, 24), (128, 64), (None, None),
])
def test_the_automatic_worker_limit_follows_the_memory_of_the_machine(monkeypatch, total, limit):
    memory = None if total is None else total * _GIB
    # What is free now does not matter: a limit that changes while others work would be arbitrary.
    monkeypatch.setattr(policy, "machine_memory", lambda: (memory, 0))
    expected = None if limit is None else limit * _GIB
    assert policy.automatic_worker_memory_limit() == expected
    plan = policy.resolve_execution_plan(Config(performance={"execution": "isolated"}))
    assert plan.worker_memory_limit_bytes == expected
    unlimited = Config(performance={"execution": "isolated", "worker_memory_limit_mib": None})
    assert policy.resolve_execution_plan(unlimited).worker_memory_limit_bytes is None
    # An automatic limit takes no worker away.
    assert policy.resolve_execution_plan(unlimited).effective_workers == plan.effective_workers
    assert policy.resolve_execution_plan(Config()).worker_memory_limit_bytes is None  # no worker


@pytest.mark.parametrize("cpus, workers", [(1, "auto"), (4, 1), (4, "auto")])
def test_a_local_file_that_may_not_fit_gets_a_worker_with_a_limit(monkeypatch, cpus, workers):
    monkeypatch.setattr(policy, "effective_cpu_count", lambda: cpus)
    monkeypatch.setattr(policy, "machine_memory", lambda: (8 * _GIB, 8 * _GIB))
    fits = 4 * _GIB // policy.AUTOMATIC_INPUT_MULTIPLIER
    config = Config(performance={"workers": workers})
    assert policy.automatic_execution(config, input_sizes=[fits]) == "legacy"
    assert policy.automatic_execution(config, input_sizes=[10, fits + 1]) == "isolated"
    config.performance.worker_memory_limit_mib = None
    assert policy.automatic_execution(config, input_sizes=[fits + 1]) == "legacy"
    config.performance.execution = "legacy"
    assert policy.automatic_execution(config, input_sizes=[fits + 1]) == "legacy"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows jobs")
def test_the_limit_of_a_job_is_the_memory_of_the_machine():
    """`bounded`, services and some terminals start the process in a job with its own limit."""
    script = (
        "from bundleInspector.core.execution_policy import machine_memory\n"
        "from bundleInspector.core.worker_memory import WindowsMemoryJob, join_memory_job\n"
        "job = WindowsMemoryJob(1 << 30)\n"
        "join_memory_job(job.spec)\n"
        "total, available = machine_memory()\n"
        "print(total, available <= total)\n"
    )
    shown = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)
    assert (shown.stdout.split(), shown.returncode) == ([str(1 << 30), "True"], 0), shown.stderr


def test_one_cpu_and_the_former_pool_setting_are_respected(monkeypatch):
    monkeypatch.setattr(policy, "effective_cpu_count", lambda: 1)
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    assert policy.automatic_execution(Config(), input_sizes=[10**6, 10**6]) == "legacy"
    assert policy.automatic_execution(Config()) == "isolated"
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "3")
    assert policy.automatic_execution(Config()) == "legacy"


def test_scans_that_run_together_divide_what_is_automatic(monkeypatch):
    monkeypatch.setattr(policy, "effective_cpu_count", lambda: 16)
    monkeypatch.setattr(policy, "machine_memory", lambda: (32 * _GIB, 32 * _GIB))
    automatic = Config(performance={"execution": "isolated"})
    configured = Config(performance={"execution": "isolated", "workers": 3, "job_memory_mib": 4096})
    with policy.concurrent_scans(2):
        plan = policy.resolve_execution_plan(automatic)
        assert (plan.effective_workers, plan.job_memory_bytes) == (2, 12 * _GIB)
        plan = policy.resolve_execution_plan(configured)
        assert (plan.effective_workers, plan.job_memory_bytes) == (3, 4 * _GIB)
    assert policy.resolve_execution_plan(automatic).job_memory_bytes == 24 * _GIB
