from pathlib import PurePosixPath

import pytest
from pydantic import ValidationError

from bundleInspector.config import Config, PerformanceConfig
from bundleInspector.core import execution_policy
from bundleInspector.core.asset_executor import configured_worker_count
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_remote_resume_signature,
)


def test_the_machine_decides_by_default():
    settings = Config().performance
    assert (settings.execution, settings.workers) == ("auto", "auto")
    assert (settings.job_memory_mib, settings.input_memory_multiplier) == ("auto", "auto")
    assert Config().performance.worker_memory_limit_mib == "auto"
    assert Config().performance.worker_cgroup_parent is None
    assert Config().performance.parse_cache_enabled is False
    assert Config().performance.ir_cache_enabled is False
    assert Config().performance.static_cache_enabled is False


@pytest.mark.parametrize("value", [False, True, 0, -1, 65, 1.5, "2", "invalid", None])
def test_worker_count_is_strict(value):
    with pytest.raises(ValidationError):
        PerformanceConfig(workers=value)


@pytest.mark.parametrize(
    "name",
    [
        "worker_start_timeout_s",
        "result_timeout_s",
        "commit_timeout_s",
        "cancel_grace_s",
        "checkpoint_interval_s",
    ],
)
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "15"])
def test_timeout_is_finite_strict_positive(name, value):
    with pytest.raises(ValidationError):
        PerformanceConfig(**{name: value})


def test_unsupported_proposals_rejected():
    with pytest.raises(ValidationError):
        PerformanceConfig(profile="full")


def test_assignment_validated():
    settings = PerformanceConfig()
    with pytest.raises(ValidationError):
        settings.workers = 0


@pytest.mark.parametrize(
    "name",
    [
        "job_memory_mib",
        "controller_reserve_mib",
        "worker_reserve_mib",
        "worker_memory_limit_mib",
        "input_memory_multiplier",
        "queue_body_mib",
        "ipc_message_kib",
        "serialized_payload_max_mib",
        "spill_max_mib",
        "parse_cache_entry_mib",
        "parse_cache_quota_mib",
        "parse_cache_max_entries",
    ],
)
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "64", float("inf"), 1048577])
def test_resource_limits_are_strict_bounded_integers(name, value):
    with pytest.raises(ValidationError):
        PerformanceConfig(**{name: value})


def test_resource_limits_change_isolated_resume_identity_only():
    def signature(config):
        return build_local_resume_signature(config, recursive=False, include_json=False)

    assert signature(Config(performance={"queue_body_mib": 1})) == signature(Config())
    first = Config(performance={"execution": "isolated"})
    second = Config(performance={"execution": "isolated", "queue_body_mib": 1})
    assert signature(first) != signature(second)


@pytest.mark.parametrize("value", [0, 1, "true", None])
@pytest.mark.parametrize("name", ["parse_cache_enabled", "ir_cache_enabled", "static_cache_enabled"])
def test_parse_cache_enable_requires_a_boolean(value, name):
    with pytest.raises(ValidationError):
        PerformanceConfig(**{name: value})


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_parse_cache_settings_bind_isolated_resume_identity(mode):
    def signature(config):
        if mode == "remote":
            return build_remote_resume_signature(config)
        return build_local_resume_signature(config, recursive=False, include_json=False)

    baseline = signature(Config())
    isolated = signature(Config(performance={"execution": "isolated"}))
    for name, value in {
        "parse_cache_enabled": True,
        "ir_cache_enabled": True,
        "static_cache_enabled": True,
        "parse_cache_entry_mib": 8,
        "parse_cache_quota_mib": 128,
        "parse_cache_max_entries": 256,
    }.items():
        assert signature(Config(performance={name: value})) == baseline
        assert signature(Config(performance={"execution": "isolated", name: value})) != isolated


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_worker_memory_cap_is_part_of_isolated_resume_identity(mode):
    def signature(config):
        if mode == "remote":
            return build_remote_resume_signature(config)
        return build_local_resume_signature(config, recursive=False, include_json=False)

    assert signature(Config(performance={"worker_memory_limit_mib": 256})) == signature(Config())
    assert signature(
        Config(performance={"execution": "isolated", "worker_memory_limit_mib": 256})
    ) != signature(Config(performance={"execution": "isolated"}))


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_the_computed_memory_limit_is_no_part_of_the_resume_identity(mode, monkeypatch):
    """A scan can be continued on another machine, or after its memory changed."""
    def signature():
        config = Config(performance={"execution": "isolated"})
        if mode == "remote":
            return build_remote_resume_signature(config)
        return build_local_resume_signature(config, recursive=False, include_json=False)

    signatures = set()
    for total in (4, 64):
        monkeypatch.setattr(execution_policy, "machine_memory", lambda total=total: (total << 30, None))
        signatures.add(signature())
    assert len(signatures) == 1


@pytest.mark.parametrize("value", ["AUTO", "", "512", 0, -1, 65537, True, 1.5])
def test_the_memory_limit_is_a_number_auto_or_nothing(value):
    with pytest.raises(ValidationError):
        PerformanceConfig(worker_memory_limit_mib=value)
    for accepted in ("auto", None, 1, 65536):
        assert PerformanceConfig(worker_memory_limit_mib=accepted).worker_memory_limit_mib == accepted


@pytest.mark.parametrize(
    "value",
    [
        True,
        1,
        b"/delegated/jobs",
        PurePosixPath("/delegated/jobs"),
        "",
        "delegated/jobs",
        "/",
        "//delegated/jobs",
        "/delegated//jobs",
        "/delegated/./jobs",
        "/delegated/../jobs",
        "/delegated/jobs/",
        "C:\\delegated\\jobs",
        "/delegated\\jobs",
        "/delegated/jobs\n",
        "/delegated/jobs\x85",
    ],
)
def test_worker_cgroup_parent_requires_explicit_canonical_posix_path(value):
    with pytest.raises(ValidationError):
        PerformanceConfig(worker_cgroup_parent=value)


def test_worker_cgroup_parent_roundtrip_and_assignment_are_platform_independent():
    parent = "/delegated mounts/검사"
    settings = PerformanceConfig(worker_cgroup_parent=parent)
    assert PerformanceConfig.model_validate_json(settings.model_dump_json()).worker_cgroup_parent == parent
    with pytest.raises(ValidationError):
        settings.worker_cgroup_parent = "/delegated/../changed"
    assert settings.worker_cgroup_parent == parent
    settings.worker_cgroup_parent = None
    assert settings.worker_cgroup_parent is None


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_worker_cgroup_parent_binds_resume_only_with_isolated_cap(mode, monkeypatch):
    from bundleInspector.core import resume_policy

    monkeypatch.setattr(resume_policy, "_analysis_engine_fingerprint", lambda: "fixture-engine")

    def signature(**settings):
        config = Config(performance=settings)
        if mode == "remote":
            return build_remote_resume_signature(config)
        return build_local_resume_signature(config, recursive=False, include_json=False)

    parent = {"worker_cgroup_parent": "/delegated/jobs"}
    cap = {"worker_memory_limit_mib": 256}
    assert signature(**parent, **cap) == signature()
    assert signature(execution="isolated", **parent) == signature(execution="isolated")
    capped = signature(execution="isolated", **cap)
    assert signature(execution="isolated", **parent, **cap) != capped
    assert signature(execution="isolated", **parent, **cap) != signature(
        execution="isolated", worker_cgroup_parent="/delegated/other", **cap
    )


def test_auto_capped_and_explicit_workers_take_priority(monkeypatch):
    import bundleInspector.core.asset_executor as executor

    monkeypatch.setattr(executor.os, "process_cpu_count", lambda: 128, raising=False)
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "64")
    assert configured_worker_count(Config(performance={"workers": "auto"})) == 4
    assert configured_worker_count(Config(performance={"workers": 2})) == 2


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_execution_policy_changes_resume_identity_but_unused_legacy_options_do_not(mode):
    def signature(config):
        if mode == "remote":
            return build_remote_resume_signature(config)
        return build_local_resume_signature(config, recursive=False, include_json=False)

    baseline = signature(Config())
    assert signature(Config(performance={"workers": 4})) == baseline
    isolated = Config(performance={"execution": "isolated"})
    assert signature(isolated) != baseline
    previous = signature(isolated)
    isolated.performance.result_timeout_s = 42
    assert signature(isolated) != previous


def test_what_the_machine_offers_never_enters_the_configuration_or_the_resume_identity(monkeypatch):
    isolated = Config(performance={"execution": "isolated"})
    seen = set()
    for cpus, memory in ((2, 4), (64, 512)):
        monkeypatch.setattr(execution_policy, "effective_cpu_count", lambda value=cpus: value)
        monkeypatch.setattr(execution_policy, "machine_memory", lambda value=memory: (value << 30, value << 30))
        execution_policy.resolve_execution_plan(isolated)
        dumped = isolated.to_report_dict()["performance"]
        assert (dumped["workers"], dumped["job_memory_mib"], dumped["input_memory_multiplier"]) == ("auto",) * 3
        seen.add(str(build_remote_resume_signature(isolated)))
    assert len(seen) == 1
