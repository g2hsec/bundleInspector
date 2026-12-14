"""Offline release evidence contracts; no wheel build or installation is performed."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundleInspector.config import Config
from bundleInspector.core.resume_policy import _ENGINE_FINGERPRINT_PATHS, _hash_resume_payload
from bundleInspector.validation import release_evidence as release


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def wheel(
    tmp_path: Path, version: str = "1.0", content: bytes = b"VERSION = '1.0'\n",
    *, extra_files: dict[str, bytes] | None = None, omit_files: tuple[str, ...] = (),
) -> Path:
    directory = tmp_path / version
    directory.mkdir(exist_ok=True)
    path = directory / f"bundleinspector-{version}-py3-none-any.whl"
    info = f"bundleinspector-{version}.dist-info"
    files = {
        "bundleInspector/__init__.py": content,
        "bundleInspector/reader.py": b"def read(): return 'fixture'\n",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: bundleInspector\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    package_root = Path(__file__).resolve().parents[2] / "src/bundleInspector"
    for name in ("config.py", "core/source_limits.py", "storage/identifiers.py", "utils/yaml_loader.py"):
        files["bundleInspector/" + name] = (package_root / name).read_bytes()
    files.update(extra_files or {})
    for name in omit_files:
        del files[name]
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in files.items():
        hashed = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow((name, "sha256=" + hashed, len(data)))
    writer.writerow((f"{info}/RECORD", "", ""))
    files[f"{info}/RECORD"] = output.getvalue().encode()
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


def engine_identity(artifact: Path) -> str:
    """Independent fixture projection of the native engine fingerprint contract."""
    with zipfile.ZipFile(artifact) as archive:
        members = {
            name.removeprefix("bundleInspector/"): archive.read(name)
            for name in archive.namelist() if name.startswith("bundleInspector/")
        }
    result = hashlib.sha256()
    for name in sorted(members):
        if name in _ENGINE_FINGERPRINT_PATHS or any(
            name.startswith(prefix + "/") and name.endswith(".py")
            for prefix in _ENGINE_FINGERPRINT_PATHS
        ):
            result.update(name.encode() + b"\0" + members[name] + b"\0")
    return result.hexdigest()


def source(tmp_path: Path, artifact: Path) -> Path:
    root = tmp_path / "source"
    with zipfile.ZipFile(artifact) as archive:
        for name in archive.namelist():
            if name.startswith("bundleInspector/"):
                path = root / "src" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(archive.read(name))
    return root


def plan(tmp_path: Path, artifact: Path) -> Path:
    identity = release.artifact_identity(artifact)
    resolved = Config(job_id="release-fixture", cache_dir=tmp_path / "fixture-cache").to_dict()
    resolved["performance"].update(execution="isolated", parse_cache_enabled=True)
    config = tmp_path / "resolved.json"
    config.write_text(json.dumps(resolved), encoding="utf-8")
    runtime = tmp_path / "runtime.json"
    runtime.write_text(json.dumps({
        "schema": "RunPerformanceReceipt/v1",
        "metadata": {"schema_revision": 1, "config_fingerprint": _hash_resume_payload(resolved),
                     "engine_revision": engine_identity(artifact)},
        "valid": False, "invalid_reasons": ["memory_unobserved"], "incomplete_codes": [],
        "terminal": dict.fromkeys(("collection", "analysis", "publication", "output"), "completed"),
        "resources": {"max_workers": 1},
        "executor_observations": {"scope": "isolated_slots"},
        "counter_observations": [{
            "scope": "protected_parse_cache.cache", "family": "cache",
            "values": {"hits": 1, "misses": 0, "reuses": 1},
        }],
    }), encoding="utf-8")
    value = {
        "schema": "ReleasePlan/v2", "candidate_sha256": identity["wheel_sha256"],
        "package_sha256": identity["package_sha256"],
        "configurations": [{
            "id": "ordinary",
            "resolved_config": {"path": config.name, "sha256": release.file_sha256(config)},
            "runtime_receipt": {"path": runtime.name, "sha256": release.file_sha256(runtime)},
            "semantic_config_sha256": _hash_resume_payload(resolved),
            "configured_features": ["isolated_executor", "parse_cache"],
            "activated_features": [],
        }],
        "gates": [], "performance_metrics": [],
        "migration_procedure": None, "rollback_procedure": None,
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def installed(tmp_path: Path, artifact: Path, monkeypatch):
    # Production invokes the observer standalone in a fresh installed process.
    for name in tuple(sys.modules):
        if name == "bundleInspector" or name.startswith("bundleInspector."):
            monkeypatch.delitem(sys.modules, name)
    root = tmp_path / "runtime"
    with zipfile.ZipFile(artifact) as archive:
        archive.extractall(root)
    info = next(root.glob("*.dist-info"))
    provenance = {"archive_info": {"hashes": {"sha256": release.file_sha256(artifact)}}}
    distribution = SimpleNamespace(
        version=info.name.split("-")[1].removesuffix(".dist"),
        locate_file=lambda name: root / name,
        read_text=lambda name: json.dumps(provenance) if name == "direct_url.json" else None,
    )
    monkeypatch.setattr(release.importlib.metadata, "distribution", lambda name: distribution)
    monkeypatch.setattr(release.importlib, "import_module", lambda name: SimpleNamespace(
        __file__=str(root / "bundleInspector/__init__.py")
    ))
    monkeypatch.setattr(sys, "prefix", str(root))
    return root, provenance


def test_artifact_source_binding_and_record(tmp_path):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    observed = release.artifact_identity(artifact, root)
    assert observed["source_binding"] == "PASS"
    assert observed["package_file_count"] == 6
    assert observed["wheel_sha256"] == digest(artifact.read_bytes())
    (root / "src/bundleInspector/reader.py").write_bytes(b"changed")
    with pytest.raises(release.ReleaseEvidenceError, match="source_binding_mismatch"):
        release.artifact_identity(artifact, root)


@pytest.mark.parametrize("mutation", ["payload", "record_inventory", "record_hash"])
def test_corrupt_wheel_record_rejected(tmp_path, mutation):
    artifact = wheel(tmp_path)
    with zipfile.ZipFile(artifact) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    record = next(name for name in files if name.endswith("/RECORD"))
    if mutation == "payload":
        files["bundleInspector/reader.py"] = b"tampered"
    elif mutation == "record_inventory":
        files["bundleInspector/unrecorded.py"] = b"not recorded"
    else:
        files[record] = files[record].replace(b"sha256=", b"sha512=", 1)
    with zipfile.ZipFile(artifact, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(release.ReleaseEvidenceError, match="record_"):
        release.artifact_identity(artifact)


def test_installed_identity_binds_record_origin_and_source(tmp_path, monkeypatch):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    installed(tmp_path, artifact, monkeypatch)
    observed = release.installed_runtime_identity(artifact, root)
    assert observed["status"] == "PASS"
    assert observed["import_origin"] == "installed_wheel"
    assert observed["source_binding"] == "PASS"
    assert str(tmp_path) not in json.dumps(observed)


@pytest.mark.parametrize("mutation,reason", [
    ("payload", "installed_package_payload_mismatch"),
    ("record", "record_hash_mismatch"),
    ("editable", "editable_install_not_allowed"),
    ("provenance", "installed_artifact_provenance_mismatch"),
    ("origin", "import_origin_mismatch"),
    ("prefix", "distribution_outside_runtime_prefix"),
    ("extra_module", "installed_package_inventory_mismatch"),
    ("bytecode", "installed_bytecode_not_admitted"),
])
def test_installed_identity_rejects_mismatch(tmp_path, monkeypatch, mutation, reason):
    artifact = wheel(tmp_path)
    root, provenance = installed(tmp_path, artifact, monkeypatch)
    if mutation == "payload":
        (root / "bundleInspector/reader.py").write_bytes(b"wrong bytes")
    elif mutation == "record":
        record = next(root.glob("*.dist-info/RECORD"))
        record.write_bytes(record.read_bytes().replace(b"sha256=", b"sha512=", 1))
    elif mutation == "editable":
        provenance["dir_info"] = {"editable": True}
    elif mutation == "provenance":
        provenance["archive_info"]["hashes"]["sha256"] = "0" * 64
    elif mutation == "origin":
        monkeypatch.setattr(release.importlib, "import_module", lambda name: SimpleNamespace(
            __file__=str(tmp_path / "source/bundleInspector/__init__.py")
        ))
    elif mutation == "extra_module":
        (root / "bundleInspector/extra.py").write_bytes(b"unrecorded = True")
    elif mutation == "bytecode":
        (root / "bundleInspector/__pycache__").mkdir()
        (root / "bundleInspector/__pycache__/__init__.pyc").write_bytes(b"unverified code")
    else:
        monkeypatch.setattr(sys, "prefix", str(tmp_path / "other"))
    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.installed_runtime_identity(artifact)


def test_missing_gates_and_approval_stay_unmet(tmp_path):
    artifact = wheel(tmp_path)
    observed = release.assemble_release_receipt(
        wheel=artifact, source_root=source(tmp_path, artifact), plan_path=plan(tmp_path, artifact),
    )
    assert observed["status"] == "UNAPPROVED"
    assert set(observed["gates"]) == set(release.REQUIRED_GATES)
    assert {gate["status"] for gate in observed["gates"].values()} == {"NOT_RUN"}
    assert "default_transition:UNAPPROVED" in observed["unmet_criteria"]
    configuration = observed["configurations"][0]
    assert configuration["configured_features"] == ["isolated_executor", "parse_cache"]
    assert configuration["activated_features"] == []
    assert configuration["feature_observations"]["parse_cache"]["status"] == "UNKNOWN"


def test_declared_equal_counts_cannot_approve_quality(tmp_path):
    artifact = wheel(tmp_path)
    plan_path = plan(tmp_path, artifact)
    evidence = tmp_path / "counts.json"
    evidence.write_text('{"before": 1, "after": 1}', encoding="utf-8")
    evidence_sha = release.file_sha256(evidence)
    value = release.read_json(plan_path)
    value["gates"] = [{
        "gate": gate, "status": "PASS", "evidence": [{
            "path": evidence.name, "sha256": evidence_sha, "configuration_id": "ordinary",
        }],
    } for gate in release.REQUIRED_GATES]
    value["performance_metrics"] = [{
        "metric": "wall_seconds", "value": 1.25, "unit": "seconds",
        "evidence_sha256": evidence_sha, "configuration_id": "ordinary",
    }]
    value["rollback_procedure"] = {"path": evidence.name, "sha256": evidence_sha}
    plan_path.write_text(json.dumps(value), encoding="utf-8")
    observed = release.assemble_release_receipt(
        wheel=artifact, source_root=source(tmp_path, artifact), plan_path=plan_path,
    )
    assert {gate["status"] for gate in observed["gates"].values()} == {"UNAPPROVED"}
    assert observed["quality_approval"] == "UNAPPROVED"
    assert observed["performance_metrics"][0]["value"] == 1.25
    assert "before" not in json.dumps(observed)
    assert "counts.json" not in json.dumps(observed)


@pytest.mark.parametrize("mutation,reason", [
    ("candidate", "plan_artifact_binding_mismatch"),
    ("source", "plan_artifact_binding_mismatch"),
    ("unknown", "unexpected_object_fields"),
    ("gate", "gate_evidence_required"),
    ("metric", "invalid_metric_binding"),
    ("traversal", "invalid_relative_path"),
    ("hash", "evidence_hash_mismatch"),
])
def test_release_plan_fail_closed(tmp_path, mutation, reason):
    artifact = wheel(tmp_path)
    plan_path = plan(tmp_path, artifact)
    value = release.read_json(plan_path)
    if mutation == "candidate":
        value["candidate_sha256"] = "0" * 64
    elif mutation == "source":
        value["package_sha256"] = "0" * 64
    elif mutation == "unknown":
        value["release_approved"] = True
    elif mutation == "gate":
        value["gates"] = [{"gate": "component_quality_privacy", "status": "PASS", "evidence": []}]
    elif mutation == "metric":
        value["performance_metrics"] = [{
            "metric": "elapsed", "value": True, "unit": "seconds",
            "evidence_sha256": "0" * 64, "configuration_id": "ordinary",
        }]
    else:
        value["rollback_procedure"] = {
            "path": "../outside.json" if mutation == "traversal" else "plan.json",
            "sha256": "0" * 64,
        }
    plan_path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.assemble_release_receipt(
            wheel=artifact, source_root=source(tmp_path, artifact), plan_path=plan_path,
        )


def test_receipts_never_overwrite_previous_attempt(tmp_path):
    path = tmp_path / "receipt.json"
    release.write_receipt(path, {"status": "FAIL"})
    with pytest.raises(FileExistsError):
        release.write_receipt(path, {"status": "PASS"})
    assert release.read_json(path) == {"status": "FAIL"}


@pytest.mark.parametrize("payload", ['{"same":1,"same":2}', '{"value":NaN}'])
def test_ambiguous_json_rejected(tmp_path, payload):
    path = tmp_path / "evidence.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError):
        release.read_json(path)


def rollback_inputs(tmp_path):
    candidate = wheel(tmp_path, "2.0", b"VERSION = '2.0'\n")
    prior = wheel(tmp_path)
    probe = tmp_path / "trusted-probe.py"
    probe.write_text("# fixture protocol implementation is simulated in unit tests\n", encoding="utf-8")
    workspace = tmp_path / "private"
    workspace.mkdir()
    return {
        "candidate_wheel": candidate, "prior_wheel": prior,
        "candidate_sha256": release.file_sha256(candidate), "prior_sha256": release.file_sha256(prior),
        "probe_script": probe, "probe_sha256": release.file_sha256(probe), "workspace": workspace,
    }


def simulate(monkeypatch, *, failure: str | None = None):
    calls = []

    def execute(command, cwd, env, timeout):
        calls.append((command, cwd, env, timeout))
        assert cwd.name.startswith("rollback-")
        assert Path(env["HOME"]).is_relative_to(cwd)
        assert Path(env["XDG_CACHE_HOME"]).is_relative_to(cwd)
        assert env["PIP_NO_INDEX"] == "1"
        assert timeout <= 60
        if len(command) > 4 and command[4] == release._OFFLINE_PIP_BOOTSTRAP:
            assert "--no-index" in command
            assert "--only-binary=:all:" in command
            assert "--no-cache-dir" in command
            if failure == "install":
                return {"status": "FAIL", "exit_code": 1}
        if len(command) > 4 and "installed_runtime_identity" in command[4]:
            artifact = Path(command[-2])
            release.write_receipt(Path(command[-1]), {
                "schema": "InstalledReleaseIdentity/v1", "status": "PASS",
                **release.artifact_identity(artifact),
                "python_version": "3.13.7", "implementation": "CPython", "platform": "win32",
                "executable_sha256": "1" * 64, "installed_record_sha256": "2" * 64,
                "import_origin": "installed_wheel", "observer_sha256": "3" * 64,
            })
        if len(command) > 4 and command[4] == release._PROBE_BOOTSTRAP:
            phase, cache, output = command[-3:]
            cache = Path(cache)
            if failure == "process_timeout" and phase == "prior_after":
                return {"status": "FAIL", "reason": "process_timeout"}
            old_reports = {"old_report": digest(b"old semantic projection")}
            new_reports = {}
            if phase == "prior_seed":
                (cache / "old-report.json").write_bytes(b"old stored report")
                (cache / "checkpoint.json").write_bytes(b"old checkpoint")
            if phase == "candidate_extend":
                (cache / "new-report.json").write_bytes(b"new stored report")
            if phase in {"candidate_extend", "candidate_read"}:
                new_reports = {"new_report": digest(b"new semantic projection")}
            if phase == "prior_after" and failure == "mutate_new":
                (cache / "new-report.json").write_bytes(b"truncated")
            if phase == "candidate_extend" and failure == "mutate_old":
                (cache / "old-report.json").write_bytes(b"changed old")
            if phase == "prior_read" and failure == "read_write":
                (cache / "reader-side-effect").write_bytes(b"written")
            if phase == "prior_after" and failure == "semantics":
                old_reports["old_report"] = "0" * 64
            if phase == "candidate_read" and failure == "new_semantics":
                new_reports["new_report"] = "0" * 64
            if phase == "candidate_extend" and failure == "no_new_data":
                (cache / "new-report.json").unlink()
            release.write_receipt(Path(output), {
                "schema": "RollbackProbe/v1", "phase": phase,
                "existing_reports": old_reports, "new_reports": new_reports,
            })
        return {"status": "PASS", "exit_code": 0}

    monkeypatch.setattr(release, "_execute", execute)
    return calls


def test_rollback_preserves_new_and_old_data_without_user_cache(tmp_path, monkeypatch):
    args = rollback_inputs(tmp_path)
    unrelated = tmp_path / "user-cache"
    unrelated.mkdir()
    sentinel = unrelated / "sentinel"
    sentinel.write_bytes(b"user cache never accepted")
    calls = simulate(monkeypatch)
    observed = release.rehearse_rollback(**args)
    assert observed["status"] == "PASS"
    assert observed["old_reports_readable"] is True
    assert observed["new_data_preserved"] is True
    assert observed["new_reports_readable_by_prior"] == "NOT_RUN"
    snapshots = observed["cache_snapshots"]
    assert snapshots["prior_seed"] == snapshots["prior_read"]
    assert snapshots["candidate_extend"] == snapshots["candidate_read"] == snapshots["prior_after"]
    assert snapshots["prior_seed"]["sha256"] != snapshots["prior_after"]["sha256"]
    attempt = args["workspace"] / observed["attempt_id"]
    assert (attempt / "fixture-cache/new-report.json").read_bytes() == b"new stored report"
    assert release.read_json(attempt / "rollback-receipt.json") == observed
    assert release._rollback_receipt(observed) == observed
    assert sentinel.read_bytes() == b"user cache never accepted"
    assert len(calls) == 11
    assert str(tmp_path) not in json.dumps(observed)
    assert "old stored report" not in json.dumps(observed)


@pytest.mark.parametrize("failure,reason", [
    ("mutate_new", "rollback_reader_modified_data"),
    ("mutate_old", "candidate_modified_existing_data"),
    ("read_write", "prior_reader_modified_fixture"),
    ("semantics", "old_report_semantic_mismatch"),
    ("new_semantics", "new_report_semantic_mismatch"),
    ("no_new_data", "candidate_new_data_required"),
    ("process_timeout", "prior_after_failed"),
    ("install", "prior_install_failed"),
])
def test_rollback_failure_retains_attempt_and_never_claims_pass(tmp_path, monkeypatch, failure, reason):
    args = rollback_inputs(tmp_path)
    simulate(monkeypatch, failure=failure)
    observed = release.rehearse_rollback(**args)
    assert observed["status"] == "FAIL"
    assert reason in observed["reason_codes"]
    assert not observed["new_data_preserved"]
    attempt = args["workspace"] / observed["attempt_id"]
    assert attempt.is_dir()
    assert release.read_json(attempt / "rollback-receipt.json")["status"] == "FAIL"
    if failure == "mutate_new":
        assert (attempt / "preserved-candidate/new-report.json").read_bytes() == b"new stored report"
    if failure == "mutate_old":
        assert (attempt / "preserved-baseline/old-report.json").read_bytes() == b"old stored report"


@pytest.mark.parametrize("mutation,reason", [
    ("prior", "rehearsal_input_binding_mismatch"),
    ("probe", "rehearsal_input_binding_mismatch"),
    ("same", "distinct_prior_artifact_required"),
    ("timeout", "invalid_process_timeout"),
])
def test_rollback_rejects_missing_provenance_before_work(tmp_path, monkeypatch, mutation, reason):
    args = rollback_inputs(tmp_path)
    if mutation == "prior":
        args["prior_sha256"] = "0" * 64
    elif mutation == "probe":
        args["probe_sha256"] = "0" * 64
    elif mutation == "same":
        args["prior_wheel"] = args["candidate_wheel"]
        args["prior_sha256"] = args["candidate_sha256"]
    else:
        args["timeout"] = 61
    calls = simulate(monkeypatch)
    with pytest.raises(release.ReleaseEvidenceError, match=reason):
        release.rehearse_rollback(**args)
    assert not calls
    assert not list(args["workspace"].iterdir())


def test_receipt_cli_loads_trusted_native_schema_and_keeps_unapproved_exit(tmp_path):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    output = tmp_path / "receipt.json"
    script = Path(__file__).resolve().parents[2] / "scripts/validate_release.py"
    completed = subprocess.run([
        sys.executable, "-I", str(script), "receipt", "--wheel", str(artifact),
        "--source-root", str(root), "--plan", str(plan_path), "--output", str(output),
    ], cwd=tmp_path, capture_output=True, text=True, timeout=20, check=False)
    assert completed.returncode == 1, completed.stderr
    assert completed.stdout.strip() == "ReleaseReceipt/v2: UNAPPROVED"
    assert release.read_json(output)["status"] == "UNAPPROVED"


def test_native_storage_probe_roundtrips_real_report_fixture(tmp_path):
    """Exercise the adapter on current source, not a prior-wheel rollback claim."""
    probe = tmp_path / "native-probe.py"
    assert release.write_native_storage_probe(probe) == release.file_sha256(probe)
    cache = tmp_path / "synthetic-cache"
    cache.mkdir()
    snapshots = {}
    results = {}
    for phase in ("prior_seed", "prior_read", "candidate_extend", "candidate_read", "prior_after"):
        output = tmp_path / f"{phase}.json"
        outcome = release._execute([
            sys.executable, "-I", "-B", "-c", release._PROBE_BOOTSTRAP,
            str(probe), phase, str(cache), str(output),
        ], tmp_path, dict(os.environ), 20)
        assert outcome["status"] == "PASS", (phase, outcome)
        results[phase] = release._probe_result(output, phase)
        snapshots[phase] = release._inventory(cache)
    assert snapshots["prior_seed"] == snapshots["prior_read"]
    assert snapshots["candidate_extend"] == snapshots["candidate_read"] == snapshots["prior_after"]
    assert len(snapshots["candidate_extend"]) > len(snapshots["prior_seed"])
    assert results["prior_seed"]["existing_reports"] == results["prior_after"]["existing_reports"]
    assert results["candidate_extend"]["new_reports"] == results["candidate_read"]["new_reports"]


def test_probe_guard_blocks_external_connections_without_attempt(tmp_path):
    probe = tmp_path / "external-probe.py"
    probe.write_text("import socket\nsocket.socket().connect(('192.0.2.1', 443))\n", encoding="utf-8")
    outcome = release._execute([
        sys.executable, "-I", "-B", "-c", release._PROBE_BOOTSTRAP,
        str(probe), "prior_seed", str(tmp_path), str(tmp_path / "result.json"),
    ], tmp_path, dict(os.environ), 10)
    assert outcome["status"] == "FAIL"
    assert not (tmp_path / "result.json").exists()


@pytest.mark.parametrize("receipt_kind", ["identity", "rollback"])
def test_minimal_forged_receipt_cannot_be_promoted(tmp_path, receipt_kind):
    artifact = wheel(tmp_path)
    plan_path = plan(tmp_path, artifact)
    sha = release.file_sha256(artifact)
    forged = tmp_path / "forged.json"
    value = {"schema": "RollbackRehearsal/v1", "status": "PASS", "candidate": {"wheel_sha256": sha}}
    if receipt_kind == "identity":
        value = {"schema": "InstalledReleaseIdentity/v1", "status": "PASS", "wheel_sha256": sha}
    forged.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError, match="unexpected_object_fields"):
        release.assemble_release_receipt(
            wheel=artifact, source_root=source(tmp_path, artifact), plan_path=plan_path,
            **{f"{receipt_kind}_path": forged},
        )


def test_imported_identity_is_unapproved_and_cannot_copy_arbitrary_text(tmp_path, monkeypatch):
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    with monkeypatch.context() as identity_patch:
        installed(tmp_path, artifact, identity_patch)
        identity = release.installed_runtime_identity(artifact, root)
    identity_path = tmp_path / "identity.json"
    release.write_receipt(identity_path, identity)
    plan_path = plan(tmp_path, artifact)
    observed = release.assemble_release_receipt(
        wheel=artifact, source_root=root, plan_path=plan_path, identity_path=identity_path,
    )
    gate = observed["gates"]["installed_runtime_identity"]
    assert gate["status"] == "UNAPPROVED"
    assert gate["declared_status"] == "PASS"
    identity["python_version"] = {"private_source": "not source-free"}
    identity_path.write_text(json.dumps(identity), encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError, match="invalid_identity_receipt"):
        release.assemble_release_receipt(
            wheel=artifact, source_root=root, plan_path=plan_path, identity_path=identity_path,
        )


def test_imported_rollback_requires_invariants_and_review(tmp_path, monkeypatch):
    args = rollback_inputs(tmp_path)
    simulate(monkeypatch)
    rollback = release.rehearse_rollback(**args)
    artifact = args["candidate_wheel"]
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    receipt = tmp_path / "rollback.json"
    release.write_receipt(receipt, rollback)
    observed = release.assemble_release_receipt(
        wheel=artifact, source_root=root, plan_path=plan_path, rollback_path=receipt,
    )
    assert observed["gates"]["rollback_rehearsal"]["status"] == "UNAPPROVED"
    rollback["new_data_preserved"] = False
    receipt.write_text(json.dumps(rollback), encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError, match="rollback_pass_invariants_missing"):
        release.assemble_release_receipt(
            wheel=artifact, source_root=root, plan_path=plan_path, rollback_path=receipt,
        )


def test_offline_installer_guard_blocks_url_resolution_before_network(tmp_path):
    # Run the actual bootstrap while substituting only pip's module entry point.
    prelude = (
        "import runpy, socket\n"
        "def fake_pip(*args, **kwargs):\n"
        "    socket.getaddrinfo('example.invalid', 443)\n"
        "runpy.run_module = fake_pip\n"
    )
    completed = subprocess.run([
        sys.executable, "-I", "-B", "-c", prelude + release._OFFLINE_PIP_BOOTSTRAP,
    ], cwd=tmp_path, capture_output=True, text=True, timeout=10, check=False)
    assert completed.returncode != 0
    assert "offline_install_external_io_denied" in completed.stderr


@pytest.mark.parametrize("field,value", [
    ("status", []), ("source_binding", {}), ("implementation", []), ("platform", {}),
])
def test_identity_receipt_invalid_types_fail_closed(tmp_path, monkeypatch, field, value):
    artifact = wheel(tmp_path)
    installed(tmp_path, artifact, monkeypatch)
    identity = release.installed_runtime_identity(artifact)
    identity[field] = value
    with pytest.raises(release.ReleaseEvidenceError):
        release._identity_receipt(identity)


@pytest.mark.parametrize("metric_value", [10**400, float("inf")])
def test_out_of_range_metrics_do_not_crash_or_escape(tmp_path, metric_value):
    artifact = wheel(tmp_path)
    plan_path = plan(tmp_path, artifact)
    value = release.read_json(plan_path)
    value["performance_metrics"] = [{
        "metric": "elapsed", "value": metric_value, "unit": "seconds",
        "evidence_sha256": "0" * 64, "configuration_id": "ordinary",
    }]
    plan_path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(release.ReleaseEvidenceError):
        release.assemble_release_receipt(
            wheel=artifact, source_root=source(tmp_path, artifact), plan_path=plan_path,
        )


def test_installed_identity_rejects_preloaded_prior_package(tmp_path, monkeypatch):
    artifact = wheel(tmp_path)
    root, _ = installed(tmp_path, artifact, monkeypatch)
    monkeypatch.setitem(sys.modules, "bundleInspector", SimpleNamespace(
        __file__=str(root / "bundleInspector/__init__.py"), prior_code=True,
    ))
    with pytest.raises(release.ReleaseEvidenceError, match="requires_fresh_process"):
        release.installed_runtime_identity(artifact)


def test_installed_identity_rechecks_payload_after_import(tmp_path, monkeypatch):
    artifact = wheel(tmp_path)
    root, _ = installed(tmp_path, artifact, monkeypatch)

    def mutate_during_import(name):
        (root / "bundleInspector/reader.py").write_bytes(b"changed during import")
        return SimpleNamespace(__file__=str(root / "bundleInspector/__init__.py"))

    monkeypatch.setattr(release.importlib, "import_module", mutate_during_import)
    with pytest.raises(release.ReleaseEvidenceError, match="installed_package_payload_mismatch"):
        release.installed_runtime_identity(artifact)


def test_admitted_optional_keys_match_the_config_sparse_registries() -> None:
    """The two registries describe one fact and must not drift apart.

    `Config.to_dict()` omits an option whose value equals its default, so a resolved section may
    carry it and never has to. `release_evidence._OPTIONAL_RESOLVED_KEYS` is what the release gate
    will tolerate in a resolved section. If an option is added to one registry and not the other,
    every run that sets it fails release-evidence validation -- which is how
    `auth.share_across_targets` shipped broken.

    `rules` is absent here on purpose: `base64_rescan` is dropped by a whole-section
    `exclude_defaults` dump in `Config.to_dict()` rather than by a sparse key set, so it has no
    counterpart to compare against.
    """
    from bundleInspector import config as config_module
    from bundleInspector.validation.release_evidence import _OPTIONAL_RESOLVED_KEYS

    sparse_registries = {
        "auth": config_module._SPARSE_AUTH_OPTIONS,
        "crawler": config_module._SPARSE_CRAWLER_OPTIONS,
        "parser": config_module._SPARSE_PARSER_OPTIONS,
    }
    for section, sparse in sparse_registries.items():
        assert _OPTIONAL_RESOLVED_KEYS[section] == sparse, section
    assert set(_OPTIONAL_RESOLVED_KEYS) == set(sparse_registries) | {"rules"}
