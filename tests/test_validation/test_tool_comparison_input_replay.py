"""Frozen input transport fixtures are replayed separately from vendor execution."""

import json
from pathlib import Path

import pytest

from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation import tool_input_adapters as adapters
from tests.test_validation.test_tool_comparison_evidence import SOURCE, _pack, _rebind
from tests.test_validation.test_tool_comparison_lanes import (
    _collection_pack,
    _linkfinder_pack,
    _secret_pack,
)


def _artifact(root, digest):
    return json.loads((root / (digest + ".artifact")).read_bytes())


def _freeze_inputs(value, pack, root, put):
    implementation = put(Path(adapters.__file__).read_bytes())
    for name in ("candidate", "comparator"):
        side = value[name]
        output_fixture = _artifact(root, side["output_adapter"]["synthetic_fixture_manifest_sha256"])
        inputs = _artifact(root, output_fixture["input_manifest_sha256"])
        cases = []
        for sample in inputs["samples"]:
            expected = [{
                "filename": item["filename"], "sha256": item["sha256"],
                "byte_count": len((root / (item["sha256"] + ".artifact")).read_bytes()),
            } for item in sorted(sample["files"], key=lambda item: item["filename"])]
            cases.append({"sample_id": sample["sample_id"],
                          "expected_files_sha256": evidence.evidence_digest(expected)})
        fixtures = put({
            "schema_revision": "comparison-input-adapter-fixtures-v1",
            "adapter_revision": adapters.LOCAL_FILES_IDENTITY_ADAPTER, "tool_revision": side["revision"],
            "input_manifest_sha256": output_fixture["input_manifest_sha256"], "cases": cases,
        })
        receipt = put({
            "schema_revision": "comparison-adapter-receipt-v1",
            "adapter_revision": adapters.LOCAL_FILES_IDENTITY_ADAPTER,
            "implementation_sha256": implementation, "fixture_manifest_sha256": fixtures,
            "replay_result_sha256": evidence.evidence_digest([case["expected_files_sha256"] for case in cases]),
        })
        side["input_adapter"] = {
            "revision": adapters.LOCAL_FILES_IDENTITY_ADAPTER, "implementation_sha256": implementation,
            "synthetic_fixture_manifest_sha256": fixtures, "validation_receipt_sha256": receipt,
        }
    _rebind(value, pack)


@pytest.mark.parametrize("vendor", ["jsluice", "linkfinder", "secretfinder", "trufflehog"])
def test_supported_local_input_replay_removes_only_its_specific_blocker(tmp_path, vendor):
    build = _pack if vendor == "jsluice" else _linkfinder_pack if vendor == "linkfinder" else _secret_pack
    args = (vendor,) if vendor in {"secretfinder", "trufflehog"} else ()
    value, pack, root, put = build(tmp_path, *args)
    _freeze_inputs(value, pack, root, put)
    receipt = evidence.validate_comparison_evidence(value, pack, root, scratch_root=tmp_path)
    assert all(item["status"] == "REPLAY_VERIFIED" for item in receipt["input_adapters"].values())
    assert all(item["scope"] == "local_file_staging" and item["sample_count"] == item["file_count"] == 1
               for item in receipt["input_adapters"].values())
    assert receipt["input_adapters"]["candidate"]["evaluated_inputs_sha256"] == (
        receipt["input_adapters"]["comparator"]["evaluated_inputs_sha256"]
    )
    assert "INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED" not in receipt["blockers"]
    assert {"EXECUTION_PROVENANCE_NOT_ATTESTED", "LABEL_INDEPENDENCE_NOT_ATTESTED",
            "SYNTHETIC_EVIDENCE_ONLY"} <= set(receipt["blockers"])
    assert not receipt["execution_authorized"] and not receipt["release_approved"]
    assert SOURCE.decode() not in json.dumps(receipt)
    assert "input.js" not in json.dumps(receipt) and "fixture.js" not in json.dumps(receipt)
    assert list(tmp_path.iterdir()) == [root]


@pytest.mark.parametrize("fault", ["unknown_input_revision", "implementation", "unknown_vendor"])
def test_one_unverified_side_retains_input_blocker(tmp_path, fault):
    value, pack, root, put = _pack(tmp_path)
    _freeze_inputs(value, pack, root, put)
    side = value["comparator"]
    if fault == "unknown_input_revision":
        side["input_adapter"]["revision"] = "unimplemented-transform-v1"
    elif fault == "implementation":
        side["input_adapter"]["implementation_sha256"] = put(b"different implementation")
    else:
        side["revision"] = "unknown-vendor-revision"
    _rebind(value, pack)
    receipt = evidence.validate_comparison_evidence(value, pack, root, scratch_root=tmp_path)
    assert receipt["input_adapters"]["candidate"]["status"] == "REPLAY_VERIFIED"
    assert receipt["input_adapters"]["comparator"]["status"] == "UNSUPPORTED"
    assert "INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED" in receipt["blockers"]


@pytest.mark.parametrize("fault", [
    "tool_revision", "adapter_revision", "fixture_result", "receipt_result", "receipt_identity",
    "duplicate_case", "population", "overlap", "unsafe_filename",
])
def test_known_input_adapter_rejects_frozen_fixture_drift(tmp_path, fault):
    value, pack, root, put = _pack(tmp_path)
    _freeze_inputs(value, pack, root, put)
    declaration = value["comparator"]["input_adapter"]
    fixtures = _artifact(root, declaration["synthetic_fixture_manifest_sha256"])
    receipt = _artifact(root, declaration["validation_receipt_sha256"])
    if fault in {"tool_revision", "adapter_revision"}:
        fixtures[fault] = "different-revision"
    elif fault == "fixture_result":
        fixtures["cases"][0]["expected_files_sha256"] = "0" * 64
    elif fault == "receipt_result":
        receipt["replay_result_sha256"] = "0" * 64
    elif fault == "receipt_identity":
        receipt["implementation_sha256"] = "0" * 64
    elif fault == "duplicate_case":
        fixtures["cases"].append(dict(fixtures["cases"][0]))
    elif fault == "population":
        fixtures["cases"][0]["sample_id"] = "missing-sample"
    else:
        fixture_inputs = _artifact(root, fixtures["input_manifest_sha256"])
        item = fixture_inputs["samples"][0]["files"][0]
        if fault == "overlap":
            evaluated = _artifact(root, value["candidate"]["run"]["input_manifest_sha256"])
            item["sha256"] = evaluated["samples"][0]["files"][0]["sha256"]
        else:
            item["filename"] = "../outside.js"
        fixtures["input_manifest_sha256"] = put(fixture_inputs)
    declaration["synthetic_fixture_manifest_sha256"] = put(fixtures)
    receipt["fixture_manifest_sha256"] = declaration["synthetic_fixture_manifest_sha256"]
    declaration["validation_receipt_sha256"] = put(receipt)
    _rebind(value, pack)
    with pytest.raises(ValueError, match="input_adapter_"):
        evidence.validate_comparison_evidence(value, pack, root, scratch_root=tmp_path)
    assert list(tmp_path.iterdir()) == [root]
    assert not (tmp_path.parent / "outside.js").exists()


def test_collection_uri_transport_is_not_claimed_as_identity_file_staging(tmp_path):
    value, pack, root, put = _collection_pack(tmp_path)
    _freeze_inputs(value, pack, root, put)
    receipt = evidence.validate_comparison_evidence(value, pack, root, scratch_root=tmp_path)
    assert all(item["status"] == "UNSUPPORTED" for item in receipt["input_adapters"].values())
    assert "INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED" in receipt["blockers"]
    assert list(tmp_path.iterdir()) == [root]


def test_legacy_unimplemented_input_declarations_remain_unsupported(tmp_path):
    value, pack, root, _put = _pack(tmp_path)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert all(item["status"] == "UNSUPPORTED" for item in receipt["input_adapters"].values())
    assert "INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED" in receipt["blockers"]
