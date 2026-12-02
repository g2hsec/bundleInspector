"""Release configurations bind exact runtime inputs, never declarations alone."""

from __future__ import annotations

import copy
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from bundleInspector.core.resume_policy import _hash_resume_payload
from bundleInspector.validation import release_evidence as release
from tests.test_validation.test_release_evidence import engine_identity, plan, source, wheel


def _write(path: Path, value: dict) -> str:
    path.write_text(json.dumps(value), encoding="utf-8")
    return release.file_sha256(path)


def _inputs(tmp_path):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    return {"wheel": artifact, "source_root": root, "plan_path": plan_path}


def _rewrite_configuration(tmp_path, value, *, config=None, runtime=None):
    entry = value["configurations"][0]
    if config is not None:
        entry["resolved_config"]["sha256"] = _write(tmp_path / "resolved.json", config)
    if runtime is not None:
        entry["runtime_receipt"]["sha256"] = _write(tmp_path / "runtime.json", runtime)
    _write(tmp_path / "plan.json", value)


def _complete_runtime(tmp_path):
    runtime = release.read_json(tmp_path / "runtime.json")
    runtime.update(valid=True, invalid_reasons=[], incomplete_codes=[])
    return runtime


def test_exact_runtime_configuration_binds_without_disclosing_values(tmp_path):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    config["auth"]["bearer_token"] = "fixture-credential-must-not-be-exported"
    config["scope"]["allowed_domains"] = ["private-config.example.invalid"]
    semantic = _hash_resume_payload(config)
    value["configurations"][0]["semantic_config_sha256"] = semantic
    runtime = _complete_runtime(tmp_path)
    runtime["metadata"]["config_fingerprint"] = semantic
    value["configurations"][0]["activated_features"] = ["isolated_executor", "parse_cache"]
    _rewrite_configuration(tmp_path, value, config=config, runtime=runtime)

    receipt = release.assemble_release_receipt(**inputs)
    bound = receipt["configurations"][0]
    assert receipt["schema"] == "ReleaseReceipt/v2"
    assert bound["semantic_config_sha256"] == semantic
    assert bound["resolved_config_sha256"] == release.file_sha256(tmp_path / "resolved.json")
    assert bound["runtime_receipt_sha256"] == release.file_sha256(tmp_path / "runtime.json")
    assert bound["activated_features"] == ["isolated_executor", "parse_cache"]
    assert bound["feature_observations"]["parse_cache"]["status"] == "ACTIVE"
    assert receipt["status"] == receipt["quality_approval"] == "UNAPPROVED"
    rendered = json.dumps(receipt)
    assert "fixture-credential" not in rendered
    assert "private-config" not in rendered
    assert "resolved.json" not in rendered
    assert str(tmp_path) not in rendered


@pytest.mark.parametrize("mutation,reason", [
    ("invented_digest", "configuration_digest_mismatch"),
    ("runtime_mismatch", "runtime_configuration_binding_mismatch"),
    ("changed_config", "configuration_digest_mismatch"),
    ("changed_default", "runtime_configuration_binding_mismatch"),
    ("missing_default", "resolved_configuration_incomplete"),
    ("sparse_config", "resolved_configuration_incomplete"),
    ("redacted_config", "resolved_configuration_incomplete"),
    ("invented_configured_feature", "configured_features_mismatch"),
    ("omitted_configured_feature", "configured_features_mismatch"),
    ("invented_activated_feature", "activated_features_mismatch"),
    ("disabled_active_feature", "activated_features_mismatch"),
    ("invalid_telemetry_active", "activated_features_mismatch"),
    ("partial_telemetry_active", "activated_features_mismatch"),
    ("duplicate_configuration", "duplicate_configuration_id"),
    ("reused_runtime", "duplicate_runtime_receipt"),
    ("no_configurations", "invalid_configurations"),
    ("stale_config_file_hash", "evidence_hash_mismatch"),
    ("stale_runtime_file_hash", "evidence_hash_mismatch"),
])
def test_configuration_claims_fail_closed(tmp_path, mutation, reason):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    entry = value["configurations"][0]
    config = release.read_json(tmp_path / "resolved.json")
    runtime = release.read_json(tmp_path / "runtime.json")
    if mutation == "invented_digest":
        entry["semantic_config_sha256"] = "0" * 64
    elif mutation == "runtime_mismatch":
        runtime["metadata"]["config_fingerprint"] = "0" * 64
    elif mutation in {"changed_config", "changed_default"}:
        config["parser"]["tolerant"] = not config["parser"]["tolerant"]
        if mutation == "changed_default":
            entry["semantic_config_sha256"] = _hash_resume_payload(config)
    elif mutation in {"missing_default", "sparse_config", "redacted_config"}:
        if mutation == "missing_default":
            del config["performance"]["parse_cache_enabled"]
        elif mutation == "sparse_config":
            config = {"performance": {"execution": "isolated"}}
        else:
            config["auth"] = {"auth_configured": False, "types": []}
        entry["semantic_config_sha256"] = _hash_resume_payload(config)
        runtime["metadata"]["config_fingerprint"] = _hash_resume_payload(config)
    elif mutation == "invented_configured_feature":
        entry["configured_features"].append("windows_native_host")
    elif mutation == "omitted_configured_feature":
        entry["configured_features"] = []
    elif mutation in {"invented_activated_feature", "disabled_active_feature"}:
        entry["activated_features"] = [
            "windows_native_host" if mutation == "invented_activated_feature" else "ir_cache",
        ]
    elif mutation in {"invalid_telemetry_active", "partial_telemetry_active"}:
        entry["activated_features"] = ["isolated_executor", "parse_cache"]
        if mutation == "partial_telemetry_active":
            runtime = _complete_runtime(tmp_path)
            runtime["terminal"]["analysis"] = "partial"
    elif mutation in {"duplicate_configuration", "reused_runtime"}:
        extra = copy.deepcopy(entry)
        if mutation == "reused_runtime":
            extra["id"] = "bounded"
        value["configurations"].append(extra)
    elif mutation == "no_configurations":
        value["configurations"] = []
    elif mutation == "stale_config_file_hash":
        config["quiet"] = not config["quiet"]
        _write(tmp_path / "resolved.json", config)
        config = None
    elif mutation == "stale_runtime_file_hash":
        runtime["valid"] = True
        _write(tmp_path / "runtime.json", runtime)
        runtime = None
    if mutation != "no_configurations":
        _rewrite_configuration(tmp_path, value, config=config, runtime=runtime)
    else:
        _write(inputs["plan_path"], value)
    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.assemble_release_receipt(**inputs)


@pytest.mark.parametrize("mutation", [
    "no_worker", "worker_bool", "no_executor", "wrong_scope", "no_cache", "public_cache",
    "zero_cache", "bypass_only", "boolean_cache", "duplicate_cache", "wrong_family",
])
def test_configured_features_need_positive_native_producers(tmp_path, mutation):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    runtime = _complete_runtime(tmp_path)
    active = ["isolated_executor", "parse_cache"]
    if mutation == "no_worker":
        runtime["resources"]["max_workers"] = 0
    elif mutation == "worker_bool":
        runtime["resources"]["max_workers"] = True
    elif mutation == "no_executor":
        runtime["executor_observations"] = None
    elif mutation == "wrong_scope":
        runtime["executor_observations"]["scope"] = "unverified"
    elif mutation == "no_cache":
        runtime["counter_observations"] = []
    elif mutation == "public_cache":
        runtime["counter_observations"][0]["scope"] = "public_static_analysis.cache"
    elif mutation in {"zero_cache", "bypass_only"}:
        runtime["counter_observations"][0]["values"] = {
            "hits": 0, "misses": 0, "reuses": 0, "bypasses": 1 if mutation == "bypass_only" else 0,
        }
    elif mutation == "boolean_cache":
        runtime["counter_observations"][0]["values"] = {"hits": True, "misses": 0, "reuses": 0}
    elif mutation == "duplicate_cache":
        runtime["counter_observations"] *= 2
    elif mutation == "wrong_family":
        runtime["counter_observations"][0]["family"] = "budget"
    if mutation in {"no_worker", "worker_bool", "no_executor", "wrong_scope"}:
        active = []
    else:
        active = ["isolated_executor"]
    value["configurations"][0]["activated_features"] = active
    _rewrite_configuration(tmp_path, value, runtime=runtime)
    bound = release.assemble_release_receipt(**inputs)["configurations"][0]
    assert bound["configured_features"] == ["isolated_executor", "parse_cache"]
    assert bound["activated_features"] == active
    assert bound["feature_observations"]["parse_cache"]["status"] == "UNKNOWN"


def test_package_and_host_labels_do_not_establish_activation(tmp_path):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    config["performance"]["report_package_enabled"] = True
    runtime = _complete_runtime(tmp_path)
    runtime["report_package_enabled"] = runtime["windows_native_host"] = True
    runtime["metadata"]["worker_policy"] = "windows-native-host-package"
    semantic = _hash_resume_payload(config)
    runtime["metadata"]["config_fingerprint"] = semantic
    entry = value["configurations"][0]
    entry.update(semantic_config_sha256=semantic,
                 configured_features=["isolated_executor", "parse_cache", "report_package"],
                 activated_features=["isolated_executor", "parse_cache"])
    _rewrite_configuration(tmp_path, value, config=config, runtime=runtime)
    bound = release.assemble_release_receipt(**inputs)["configurations"][0]
    assert bound["feature_observations"]["report_package"]["status"] == "UNKNOWN"
    assert "windows_native_host" not in bound["activated_features"]


@pytest.mark.parametrize("feature", ["parse_cache", "ir_cache", "static_cache"])
def test_protected_cache_activation_requires_its_own_config_and_scope(tmp_path, feature):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    for candidate in ("parse_cache", "ir_cache", "static_cache"):
        config["performance"][candidate + "_enabled"] = candidate == feature
    semantic = _hash_resume_payload(config)
    runtime = _complete_runtime(tmp_path)
    runtime["metadata"]["config_fingerprint"] = semantic
    runtime["counter_observations"][0]["scope"] = "protected_" + feature + ".cache"
    runtime["counter_observations"][0]["values"] = {"hits": 0, "misses": 1, "reuses": 0}
    expected = sorted(["isolated_executor", feature])
    value["configurations"][0].update(semantic_config_sha256=semantic,
                                     configured_features=expected, activated_features=expected)
    _rewrite_configuration(tmp_path, value, config=config, runtime=runtime)
    bound = release.assemble_release_receipt(**inputs)["configurations"][0]
    assert bound["activated_features"] == expected
    assert bound["feature_observations"][feature]["basis"] == "protected_" + feature + ".cache"


@pytest.mark.parametrize("missing", ["invalid_reasons", "incomplete_codes", "terminal"])
def test_valid_flag_cannot_override_incomplete_observations(tmp_path, missing):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    runtime = _complete_runtime(tmp_path)
    if missing == "terminal":
        runtime["terminal"]["publication"] = None
    else:
        runtime[missing] = ["incomplete_instrumentation"]
    _rewrite_configuration(tmp_path, value, runtime=runtime)
    bound = release.assemble_release_receipt(**inputs)["configurations"][0]
    assert bound["activated_features"] == []
    assert bound["feature_observations"]["isolated_executor"]["status"] == "UNKNOWN"


@pytest.mark.parametrize("contradiction", ["disabled_cache", "legacy_executor"])
@pytest.mark.parametrize("complete", [False, True])
def test_positive_producers_cannot_contradict_resolved_flags(tmp_path, contradiction, complete):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    entry = value["configurations"][0]
    config = release.read_json(tmp_path / "resolved.json")
    if contradiction == "disabled_cache":
        config["performance"]["parse_cache_enabled"] = False
        entry["configured_features"] = ["isolated_executor"]
    else:
        config["performance"]["execution"] = "legacy"
        entry["configured_features"] = ["parse_cache"]
    semantic = _hash_resume_payload(config)
    entry["semantic_config_sha256"] = semantic
    runtime = _complete_runtime(tmp_path) if complete else release.read_json(tmp_path / "runtime.json")
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, value, config=config, runtime=runtime)
    if complete:
        with pytest.raises(release.ReleaseEvidenceError, match="runtime_feature_configuration_mismatch"):
            release.assemble_release_receipt(**inputs)
    else:
        bound = release.assemble_release_receipt(**inputs)["configurations"][0]
        assert bound["activated_features"] == []
        assert all(bound["feature_observations"][name]["status"] == "UNKNOWN"
                   for name in entry["configured_features"])


@pytest.mark.parametrize("mutation,reason", [
    ("unknown_gate_config", "unknown_configuration_id"),
    ("unknown_metric_config", "unknown_configuration_id"),
    ("cross_config_metric", "invalid_metric_binding"),
    ("implicit_gate_config", "unexpected_object_fields"),
    ("implicit_metric_config", "unexpected_object_fields"),
])
def test_gate_and_metric_references_cannot_cross_configuration(tmp_path, mutation, reason):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    evidence = tmp_path / "counts.json"
    evidence_sha = _write(evidence, {"counts": 3})
    reference = {"path": evidence.name, "sha256": evidence_sha, "configuration_id": "ordinary"}
    metric = {"metric": "wall_seconds", "value": 2, "unit": "seconds",
              "evidence_sha256": evidence_sha, "configuration_id": "ordinary"}
    if mutation == "unknown_gate_config":
        reference["configuration_id"] = "missing"
    elif mutation == "unknown_metric_config":
        metric["configuration_id"] = "missing"
    elif mutation == "cross_config_metric":
        metric["configuration_id"] = None
    elif mutation == "implicit_gate_config":
        del reference["configuration_id"]
    else:
        del metric["configuration_id"]
    value["gates"] = [{"gate": "e2e_release", "status": "INSUFFICIENT", "evidence": [reference]}]
    value["performance_metrics"] = [metric]
    _write(inputs["plan_path"], value)
    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.assemble_release_receipt(**inputs)


def test_distinct_ordinary_bounded_and_explicit_independent_evidence(tmp_path):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    bounded = copy.deepcopy(value["configurations"][0])
    bounded["id"] = "bounded"
    config = release.read_json(tmp_path / "resolved.json")
    config["performance"]["job_memory_mib"] = 1024
    config["job_id"] = "bounded-fixture"
    semantic = _hash_resume_payload(config)
    runtime = release.read_json(tmp_path / "runtime.json")
    runtime["metadata"]["config_fingerprint"] = semantic
    bounded.update(semantic_config_sha256=semantic,
                   resolved_config={"path": "bounded.json", "sha256": _write(tmp_path / "bounded.json", config)},
                   runtime_receipt={"path": "bounded-runtime.json", "sha256": _write(tmp_path / "bounded-runtime.json", runtime)})
    value["configurations"].append(bounded)
    proof = tmp_path / "proof.json"
    proof_sha = _write(proof, {"independent": True})
    value["gates"] = [{"gate": "e2e_release", "status": "INSUFFICIENT", "evidence": [
        {"path": proof.name, "sha256": proof_sha, "configuration_id": config_id}
        for config_id in ("ordinary", "bounded", None)
    ]}]
    value["performance_metrics"] = [
        {"metric": "wall_seconds", "value": 2, "unit": "seconds",
         "evidence_sha256": proof_sha, "configuration_id": config_id}
        for config_id in ("ordinary", "bounded")
    ]
    _write(inputs["plan_path"], value)
    receipt = release.assemble_release_receipt(**inputs)
    assert [item["id"] for item in receipt["configurations"]] == ["ordinary", "bounded"]
    assert [item["configuration_id"] for item in receipt["performance_metrics"]] == ["ordinary", "bounded"]
    assert receipt["gates"]["e2e_release"]["evidence_bindings"] == [
        {"sha256": proof_sha, "configuration_id": config_id} for config_id in ("ordinary", "bounded", None)
    ]


def test_v1_plan_cannot_assemble_unbound_configuration_claims(tmp_path):
    inputs = _inputs(tmp_path)
    value = release.read_json(inputs["plan_path"])
    value.update(schema="ReleasePlan/v1", semantic_config_sha256="0" * 64,
                 activated_features=["invented_native_host"])
    del value["configurations"]
    previous_sha = _write(inputs["plan_path"], value)
    with pytest.raises(release.ReleaseEvidenceError, match="invalid_release_plan_schema"):
        release.assemble_release_receipt(**inputs)
    assert release.file_sha256(inputs["plan_path"]) == previous_sha


@pytest.mark.parametrize("field,value", [
    ("workers", -7), ("checkpoint_interval_s", 100000.0), ("admission_profile", {}),
    ("worker_memory_limit_mib", 65537),
])
def test_impossible_native_resolved_configurations_rejected(tmp_path, field, value):
    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    runtime = _complete_runtime(tmp_path)
    config["performance"][field] = value
    entry = declaration["configurations"][0]
    entry["activated_features"] = ["isolated_executor", "parse_cache"]
    if field != "workers":
        entry["configured_features"] = sorted(entry["configured_features"] + [{
            "checkpoint_interval_s": "checkpoint_interval", "admission_profile": "admission_profile",
            "worker_memory_limit_mib": "worker_memory_limit",
        }[field]])
    semantic = _hash_resume_payload(config)
    declaration["configurations"][0]["semantic_config_sha256"] = semantic
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, declaration, config=config, runtime=runtime)
    with pytest.raises(release.ReleaseEvidenceError, match="invalid_resolved_configuration"):
        release.assemble_release_receipt(**inputs)


@pytest.mark.parametrize("section,field,value", [
    ("scope", "include_subdomains", 1), ("output", "min_severity", " HIGH "),
    (None, "verbose", "false"), (None, "cache_dir", ""),
    ("performance", "admission_profile", {
        "evidence_sha256": "0" * 64, "fixed_worker_overhead_bytes": 0,
        "buckets": [{"input_max_bytes": 100, "observed_peak_bytes": 200, "samples": 1}],
    }),
    (None, "cache_dir", None), (None, "cache_dir", 123),
    ("output", "output_file", {"path": "private"}),
])
def test_input_coercion_and_nested_default_insertion_are_not_resolved_snapshots(tmp_path, section, field, value):
    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    runtime = release.read_json(tmp_path / "runtime.json")
    (config[section] if section else config)[field] = value
    if field == "admission_profile":
        declaration["configurations"][0]["configured_features"] = [
            "admission_profile", "isolated_executor", "parse_cache",
        ]
    semantic = _hash_resume_payload(config)
    declaration["configurations"][0]["semantic_config_sha256"] = semantic
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, declaration, config=config, runtime=runtime)
    with pytest.raises(release.ReleaseEvidenceError, match="invalid_resolved_configuration"):
        release.assemble_release_receipt(**inputs)


@pytest.mark.parametrize("paths", [
    ("/private/run/cache", "/private/run/temp", "/private/run/rules.json", "/private/run/out.json", "/private/run/output"),
    (r"C:\private\cache", r"C:\private\temp", r"C:\private\rules.json", r"C:\private\out.json", r"C:\private\output"),
])
def test_foreign_platform_paths_are_preserved_without_directory_side_effects(tmp_path, monkeypatch, paths):
    from bundleInspector.config import Config

    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    runtime = release.read_json(tmp_path / "runtime.json")
    config.update(cache_dir=paths[0], temp_dir=paths[1])
    config["rules"]["custom_rules_file"] = paths[2]
    config["output"].update(output_file=paths[3], output_dir=paths[4])
    semantic = _hash_resume_payload(config)
    declaration["configurations"][0]["semantic_config_sha256"] = semantic
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, declaration, config=config, runtime=runtime)

    def unexpected_io(*args, **kwargs):
        raise AssertionError("resolved configuration validation performed directory I/O")

    monkeypatch.setattr(Config, "ensure_dirs", unexpected_io)
    monkeypatch.setattr(Config, "from_file", unexpected_io)
    monkeypatch.setattr(Path, "mkdir", unexpected_io)
    for method in ("stat", "lstat", "open", "resolve"):
        native = getattr(Path, method)
        protected = {str(Path(path)) for path in paths}

        def guarded(path, *args, _native=native, _protected=protected, **kwargs):
            if str(path) in _protected:
                unexpected_io()
            return _native(path, *args, **kwargs)

        monkeypatch.setattr(Path, method, guarded)
    receipt = release.assemble_release_receipt(**inputs)
    assert receipt["configurations"][0]["semantic_config_sha256"] == semantic
    assert all(path not in json.dumps(receipt) for path in paths)


@pytest.mark.parametrize("complete", [False, True])
@pytest.mark.parametrize("revision", [None, "0" * 64, "not-a-digest"])
def test_runtime_engine_identity_is_required_and_matches_candidate(tmp_path, revision, complete):
    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    runtime = _complete_runtime(tmp_path) if complete else release.read_json(tmp_path / "runtime.json")
    if complete:
        declaration["configurations"][0]["activated_features"] = ["isolated_executor", "parse_cache"]
    if revision is None:
        del runtime["metadata"]["engine_revision"]
    else:
        runtime["metadata"]["engine_revision"] = revision
    _rewrite_configuration(tmp_path, declaration, runtime=runtime)
    with pytest.raises(release.ReleaseEvidenceError, match="runtime_engine_binding_mismatch"):
        release.assemble_release_receipt(**inputs)


def test_engine_binding_uses_native_algorithm_over_exact_candidate_payload(tmp_path, monkeypatch):
    from bundleInspector.core import resume_policy

    artifact = wheel(tmp_path, extra_files={
        "bundleInspector/rules/fixture_engine.py": b"ANSWER = 42\n",
        "bundleInspector/reporter/fixture_not_engine.py": b"IGNORED = 1\n",
        "bundleInspector/core/fixture.dat": b"not python",
    })
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    monkeypatch.setattr(resume_policy, "__file__", str(root / "src/bundleInspector/core/resume_policy.py"))
    expected = resume_policy._analysis_engine_fingerprint()
    assert engine_identity(artifact) == expected
    assert expected != release.file_sha256(artifact)
    receipt = release.assemble_release_receipt(wheel=artifact, source_root=root, plan_path=plan_path)
    assert receipt["configurations"][0]["engine_revision"] == expected
    assert receipt["status"] == "UNAPPROVED"


@pytest.mark.parametrize("module", [
    "config.py", "core/source_limits.py", "storage/identifiers.py", "utils/yaml_loader.py",
])
def test_native_schema_must_match_candidate_not_unrelated_import(module, tmp_path):
    package = Path(__file__).resolve().parents[2] / "src/bundleInspector"
    artifact = wheel(tmp_path, extra_files={
        "bundleInspector/" + module: (package / module).read_bytes() + b"\n# other candidate schema\n",
    })
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    with pytest.raises(release.ReleaseEvidenceError, match="candidate_configuration_schema_mismatch"):
        release.assemble_release_receipt(wheel=artifact, source_root=root, plan_path=plan_path)


def test_changed_candidate_engine_cannot_reuse_previous_runtime_receipt(tmp_path):
    artifact = wheel(tmp_path, extra_files={"bundleInspector/rules/fixture.py": b"VALUE = 1\n"})
    plan_path = plan(tmp_path, artifact)
    prior_engine = engine_identity(artifact)
    artifact = wheel(tmp_path, extra_files={"bundleInspector/rules/fixture.py": b"VALUE = 2\n"})
    assert engine_identity(artifact) != prior_engine
    root = source(tmp_path, artifact)
    identity = release.artifact_identity(artifact, root)
    declaration = release.read_json(plan_path)
    declaration.update(candidate_sha256=identity["wheel_sha256"], package_sha256=identity["package_sha256"])
    _write(plan_path, declaration)
    with pytest.raises(release.ReleaseEvidenceError, match="runtime_engine_binding_mismatch"):
        release.assemble_release_receipt(wheel=artifact, source_root=root, plan_path=plan_path)


def test_missing_candidate_schema_is_not_supplied_by_observer_defaults(tmp_path):
    artifact = wheel(tmp_path, omit_files=("bundleInspector/config.py",))
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    with pytest.raises(release.ReleaseEvidenceError, match="candidate_configuration_schema_mismatch"):
        release.assemble_release_receipt(wheel=artifact, source_root=root, plan_path=plan_path)


def test_schema_binding_failure_precedes_schema_import(tmp_path, monkeypatch):
    artifact = wheel(tmp_path, extra_files={"bundleInspector/utils/yaml_loader.py": b"raise RuntimeError('never run')\n"})
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)

    def unexpected_import(name):
        raise AssertionError("schema import occurred before candidate binding")

    monkeypatch.setattr(release.importlib, "import_module", unexpected_import)
    with pytest.raises(release.ReleaseEvidenceError, match="candidate_configuration_schema_mismatch"):
        release.assemble_release_receipt(wheel=artifact, source_root=root, plan_path=plan_path)


def test_loaded_schema_origin_must_match_its_verified_spec(tmp_path, monkeypatch):
    inputs = _inputs(tmp_path)
    module = importlib.import_module("bundleInspector.config")
    unrelated = tmp_path / "unrelated.py"
    unrelated.write_bytes(Path(module.__file__).read_bytes())
    monkeypatch.setattr(module, "__file__", str(unrelated))
    with pytest.raises(release.ReleaseEvidenceError, match="candidate_configuration_schema_mismatch"):
        release.assemble_release_receipt(**inputs)


def test_resolved_native_profile_defaults_and_optional_features_are_accepted(tmp_path):
    from bundleInspector.config import Config

    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    config["performance"].update(checkpoint_interval_s=0.5, worker_memory_limit_mib=16, admission_profile={
        "evidence_sha256": "1" * 64, "fixed_worker_overhead_bytes": 1024,
        "buckets": [{"input_max_bytes": 100, "observed_peak_bytes": 2048, "samples": 2}],
    })
    config = Config.model_validate(config).to_dict()
    runtime = release.read_json(tmp_path / "runtime.json")
    semantic = _hash_resume_payload(config)
    declaration["configurations"][0].update(
        semantic_config_sha256=semantic,
        configured_features=["admission_profile", "checkpoint_interval", "isolated_executor", "parse_cache", "worker_memory_limit"],
    )
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, declaration, config=config, runtime=runtime)
    receipt = release.assemble_release_receipt(**inputs)
    assert receipt["configurations"][0]["binding_status"] == "PASS"
    assert receipt["configurations"][0]["activated_features"] == []
    assert receipt["status"] == "UNAPPROVED"


def test_invalid_native_credentials_have_generic_api_and_cli_errors(tmp_path):
    inputs = _inputs(tmp_path)
    declaration = release.read_json(inputs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    config["auth"]["headers"] = {"PRIVATE-CREDENTIAL-NAME\r": "PRIVATE-CREDENTIAL-VALUE"}
    runtime = release.read_json(tmp_path / "runtime.json")
    semantic = _hash_resume_payload(config)
    declaration["configurations"][0]["semantic_config_sha256"] = semantic
    runtime["metadata"]["config_fingerprint"] = semantic
    _rewrite_configuration(tmp_path, declaration, config=config, runtime=runtime)
    with pytest.raises(release.ReleaseEvidenceError) as caught:
        release.assemble_release_receipt(**inputs)
    assert str(caught.value) == "invalid_resolved_configuration"
    assert caught.value.__suppress_context__ is True
    output = tmp_path / "must-not-exist.json"
    script = Path(__file__).resolve().parents[2] / "scripts/validate_release.py"
    completed = subprocess.run([
        sys.executable, "-I", "-B", str(script), "receipt", "--wheel", str(inputs["wheel"]),
        "--source-root", str(inputs["source_root"]), "--plan", str(inputs["plan_path"]), "--output", str(output),
    ], cwd=tmp_path, capture_output=True, text=True, timeout=20, check=False)
    assert completed.returncode == 2
    assert completed.stdout == ""
    assert completed.stderr.strip() == "release evidence error: invalid_resolved_configuration"
    assert "PRIVATE-CREDENTIAL" not in completed.stderr
    assert not output.exists()
