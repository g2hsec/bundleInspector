"""Release metrics and supplied identities bind the final effective candidate evidence."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from bundleInspector.validation import release_evidence as release
from tests.test_validation.test_release_evidence import plan, source, wheel


def _write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return release.file_sha256(path)


def _inputs(tmp_path):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    return {
        "wheel": artifact, "source_root": root, "plan_path": plan_path,
    }, release.artifact_identity(artifact, root)


def _identity(artifact):
    return {
        **artifact, "schema": "InstalledReleaseIdentity/v1", "status": "PASS",
        "python_version": "3.13.7", "implementation": "CPython", "platform": "win32",
        "executable_sha256": "1" * 64, "installed_record_sha256": "2" * 64,
        "import_origin": "installed_wheel", "observer_sha256": "3" * 64,
    }


def _rollback(artifact, *, source_binding="NOT_RUN"):
    candidate = {**artifact, "source_binding": source_binding}
    return {
        "schema": "RollbackRehearsal/v1", "status": "FAIL", "attempt_id": "rollback-fixture01",
        "candidate": candidate, "prior": {**candidate, "wheel_sha256": "4" * 64, "version": "0.9"},
        "probe_sha256": "5" * 64, "observer_sha256": "6" * 64, "steps": [],
        "cache_snapshots": {}, "preserved_cache_snapshots": {}, "old_reports_readable": False,
        "new_data_preserved": False, "new_reports_readable_by_prior": "NOT_RUN",
        "reason_codes": ["fixture_not_run"], "scope": "synthetic_fixture_only", "os_sandbox": False,
    }


def _gate(role):
    return "installed_runtime_identity" if role == "identity" else "rollback_rehearsal"


def _supply(tmp_path, kwargs, role, artifact):
    path = tmp_path / f"{role}.json"
    value = _identity(artifact) if role == "identity" else _rollback(artifact)
    _write(path, value)
    kwargs[f"{role}_path"] = path
    return path, value


def _metric(evidence_sha, configuration_id="ordinary"):
    return {
        "metric": "fixture_wall_time", "value": 1, "unit": "ms",
        "evidence_sha256": evidence_sha, "configuration_id": configuration_id,
    }


def _declare_metric(tmp_path, value, role):
    evidence = tmp_path / "metric-evidence.json"
    evidence_sha = _write(evidence, {"metric": "fixture_wall_time", "value": 1})
    ref = {"path": evidence.name, "sha256": evidence_sha, "configuration_id": "ordinary"}
    value["gates"] = [{"gate": _gate(role), "status": "PASS", "evidence": [ref]}]
    value["performance_metrics"] = [_metric(evidence_sha)]
    return ref


def _assert_metrics_bound(receipt):
    final_bindings = {
        (ref["sha256"], ref["configuration_id"])
        for gate in receipt["gates"].values() for ref in gate["evidence_bindings"]
    }
    assert all(
        (item["evidence_sha256"], item["configuration_id"]) in final_bindings
        for item in receipt["performance_metrics"]
    )
    assert receipt["status"] == receipt["quality_approval"] == receipt["default_transition"] == "UNAPPROVED"


@pytest.mark.parametrize("role", ["identity", "rollback"])
def test_replaced_gate_cannot_leave_dangling_metric_evidence(tmp_path, role):
    kwargs, artifact = _inputs(tmp_path)
    value = release.read_json(kwargs["plan_path"])
    _declare_metric(tmp_path, value, role)
    _supply(tmp_path, kwargs, role, artifact)
    _write(kwargs["plan_path"], value)

    with pytest.raises(release.ReleaseEvidenceError, match="^invalid_metric_binding$"):
        release.assemble_release_receipt(**kwargs)


@pytest.mark.parametrize("role", ["identity", "rollback"])
@pytest.mark.parametrize("retained_other_gate", [False, True])
def test_metric_evidence_surviving_in_any_final_gate_remains_valid(tmp_path, role, retained_other_gate):
    kwargs, artifact = _inputs(tmp_path)
    value = release.read_json(kwargs["plan_path"])
    ref = _declare_metric(tmp_path, value, role)
    if retained_other_gate:
        _supply(tmp_path, kwargs, role, artifact)
        value["gates"].append({"gate": "e2e_release", "status": "PASS", "evidence": [ref]})
    _write(kwargs["plan_path"], value)

    receipt = release.assemble_release_receipt(**kwargs)
    _assert_metrics_bound(receipt)
    assert receipt["performance_metrics"] == value["performance_metrics"]


@pytest.mark.parametrize("role", ["identity", "rollback"])
@pytest.mark.parametrize("configuration_id", [None, "ordinary"])
def test_supplied_final_observation_metric_requires_its_independent_binding(tmp_path, role, configuration_id):
    kwargs, artifact = _inputs(tmp_path)
    path, supplied = _supply(tmp_path, kwargs, role, artifact)
    value = release.read_json(kwargs["plan_path"])
    # There is no external declaration: this reference exists only after the
    # supplied observation has become the final gate evidence.
    value["performance_metrics"] = [_metric(release.file_sha256(path), configuration_id)]
    _write(kwargs["plan_path"], value)

    if configuration_id is not None:
        with pytest.raises(release.ReleaseEvidenceError, match="^invalid_metric_binding$"):
            release.assemble_release_receipt(**kwargs)
        return
    receipt = release.assemble_release_receipt(**kwargs)
    _assert_metrics_bound(receipt)
    gate = receipt["gates"][_gate(role)]
    assert gate["declared_status"] == supplied["status"]
    assert gate["status"] == ("UNAPPROVED" if role == "identity" else "FAIL")
    assert gate["evidence_bindings"] == [{"sha256": release.file_sha256(path), "configuration_id": None}]


@pytest.mark.parametrize("field", [
    "wheel_sha256", "version", "record_sha256", "package_sha256", "package_file_count", "source_binding",
])
def test_supplied_identity_matches_all_verified_candidate_facts(tmp_path, field):
    kwargs, artifact = _inputs(tmp_path)
    path, supplied = _supply(tmp_path, kwargs, "identity", artifact)
    supplied[field] = (
        supplied[field] + 1 if field == "package_file_count"
        else "9.9" if field == "version"
        else "NOT_RUN" if field == "source_binding" else "0" * 64
    )
    _write(path, supplied)

    with pytest.raises(release.ReleaseEvidenceError, match="^identity_receipt_binding_mismatch$"):
        release.assemble_release_receipt(**kwargs)


@pytest.mark.parametrize("field", [
    "wheel_sha256", "version", "record_sha256", "package_sha256", "package_file_count",
])
def test_supplied_rollback_matches_all_verified_candidate_artifact_facts(tmp_path, field):
    kwargs, artifact = _inputs(tmp_path)
    path, supplied = _supply(tmp_path, kwargs, "rollback", artifact)
    candidate = supplied["candidate"]
    candidate[field] = (
        candidate[field] + 1 if field == "package_file_count" else "9.9" if field == "version" else "0" * 64
    )
    _write(path, supplied)

    with pytest.raises(release.ReleaseEvidenceError, match="^rollback_receipt_binding_mismatch$"):
        release.assemble_release_receipt(**kwargs)


@pytest.mark.parametrize("source_binding", ["NOT_RUN", "PASS"])
def test_rollback_source_binding_is_independent_of_assembly_source_verification(tmp_path, source_binding):
    kwargs, artifact = _inputs(tmp_path)
    supplied = _rollback(artifact, source_binding=source_binding)
    path = tmp_path / "rollback.json"
    _write(path, supplied)
    kwargs["rollback_path"] = path

    receipt = release.assemble_release_receipt(**kwargs)
    assert artifact["source_binding"] == receipt["artifact"]["source_binding"] == "PASS"
    assert supplied["candidate"]["source_binding"] == source_binding
    assert receipt["gates"]["rollback_rehearsal"]["status"] == "FAIL"
    assert receipt["status"] == "UNAPPROVED"


@pytest.mark.parametrize("mutation,reason", [
    ("engine", "runtime_engine_binding_mismatch"), ("partial", "activated_features_mismatch"),
])
def test_candidate_engine_and_complete_activation_guards_remain(tmp_path, mutation, reason):
    kwargs, _artifact = _inputs(tmp_path)
    value = release.read_json(kwargs["plan_path"])
    runtime = release.read_json(tmp_path / "runtime.json")
    runtime.update(valid=True, invalid_reasons=[], incomplete_codes=[])
    if mutation == "engine":
        runtime["metadata"]["engine_revision"] = "0" * 64
    else:
        runtime["terminal"]["analysis"] = "partial"
    entry = value["configurations"][0]
    entry["runtime_receipt"]["sha256"] = _write(tmp_path / "runtime.json", runtime)
    entry["activated_features"] = ["isolated_executor", "parse_cache"]
    _write(kwargs["plan_path"], value)

    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.assemble_release_receipt(**kwargs)


def test_native_configuration_error_stays_private_on_receipt_cli(tmp_path):
    kwargs, _artifact = _inputs(tmp_path)
    value = release.read_json(kwargs["plan_path"])
    config = release.read_json(tmp_path / "resolved.json")
    config["auth"]["headers"] = {"PRIVATE_HEADER_SENTINEL\n": "PRIVATE_VALUE_SENTINEL"}
    value["configurations"][0]["resolved_config"]["sha256"] = _write(tmp_path / "resolved.json", config)
    _write(kwargs["plan_path"], value)
    output = tmp_path / "receipt.json"
    command = Path(__file__).resolve().parents[2] / "scripts/validate_release.py"
    completed = subprocess.run([
        sys.executable, "-I", "-B", str(command), "receipt", "--wheel", str(kwargs["wheel"]),
        "--source-root", str(kwargs["source_root"]), "--plan", str(kwargs["plan_path"]), "--output", str(output),
    ], cwd=tmp_path, capture_output=True, text=True, timeout=20, check=False)

    assert completed.returncode == 2
    assert completed.stdout == ""
    assert completed.stderr == "release evidence error: invalid_resolved_configuration\n"
    assert "PRIVATE_" not in completed.stdout + completed.stderr
    assert not output.exists()
