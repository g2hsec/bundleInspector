"""Supplied lane artifacts reach provider/coverage statistics without granting claims."""

import hashlib
import json

import pytest

from bundleInspector.validation import tool_comparison as declaration
from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation.tool_comparison_statistics import COLLECTION_COVERAGE_METRICS
from tests.test_validation.test_tool_comparison_evidence import _json, _rebind
from tests.test_validation.test_tool_comparison_lanes import (
    _collection_pack,
    _native_collection_output,
    _native_secret_output,
    _secret_pack,
    _vendor_secret_output,
)
from tests.test_validation.test_tool_comparison_statistics import _protocol


def _measured_lane_pack(tmp_path, lane, *, regressed=False, freeze_margins=True):
    value, pack, root, put = _secret_pack(tmp_path) if lane == "B-SECRET" else _collection_pack(tmp_path)
    samples, labels, outputs, pairs = [], [], {}, []
    for group in range(30):
        sample_id = f"sample-{group}"
        if lane == "B-SECRET":
            values = [f"synthetic-stripe-{group}-{index}" for index in range(27)]
            source = put(("const values=" + json.dumps(values)).encode())
            files = [{"filename": "input.js", "sha256": source}]
            labels.extend({"sample_id": sample_id, "source_sha256": source, "provider": "stripe",
                           "value_sha256": hashlib.sha256(token.encode()).hexdigest(),
                           "is_secret": index < 7, "public_config": index >= 7}
                          for index, token in enumerate(values))
            native = _native_secret_output("input.js", source, values[0])
            native["findings"] = [
                _native_secret_output("input.js", source, token)["findings"][0]
                for token in values[:6 if regressed else 7]
            ]
            outputs[sample_id] = {
                "candidate": put(native),
                "comparator": put(b"".join(_vendor_secret_output("trufflehog", "input.js", token)
                                           for token in values[:7])),
            }
        else:
            files, native_assets, vendor_rows = [], [], []
            for index in range(7):
                url = f"http://127.0.0.1:8765/group-{group}/asset-{index}.js"
                body = f"globalThis.group{group}asset{index}=true;".encode()
                source = put(body)
                files.append({"filename": url, "sha256": source})
                labels.append({"sample_id": sample_id, "resource_sha256": source,
                               "url_sha256": hashlib.sha256(url.encode()).hexdigest(),
                               "expected_discovery": True, "is_asset": True,
                               "is_late_script": True, "expected_body_bytes": len(body)})
                if not regressed or index < 6:
                    native_assets.extend(_native_collection_output(url, body, "collection-standard")["assets"])
                vendor_rows.append(_json({"request": {"endpoint": url},
                                          "response": {"status_code": 200, "body": body.decode()}}))
            outputs[sample_id] = {
                "candidate": put({"completeness": {"status": "complete", "issues": []},
                                  "errors": [], "assets": native_assets}),
                "comparator": put(b"\n".join(vendor_rows)),
            }
        samples.append({"sample_id": sample_id, "group_id": f"group-{group}", "files": files})
        pairs.append({"pair_id": f"measured-{group}", "sample_id": sample_id, "phase": "measured"})
    pairs = [{"pair_id": f"warmup-{index}", "sample_id": "sample-0", "phase": "warmup"}
             for index in range(2)] + pairs
    inputs = put({"schema_revision": "comparison-inputs-v1", "samples": samples})
    for side in ("candidate", "comparator"):
        value[side]["run"]["input_manifest_sha256"] = inputs
    value["oracle_manifest_sha256"] = put({
        "schema_revision": "comparison-secret-oracle-v1" if lane == "B-SECRET" else "comparison-collection-oracle-v1",
        "input_manifest_sha256": inputs, "label_population": "development_visible",
        "author_ids": ["fixture-author"], "labels": labels,
    })
    protocol = _protocol(pairs).model_dump(mode="json")
    protocol.update(lane=lane, cohort_id=value["cohort_id"], input_manifest_sha256=inputs)
    if lane == "B-COLLECT" and freeze_margins:
        protocol["statistics"]["collection_noninferiority_margins"] = dict.fromkeys(COLLECTION_COVERAGE_METRICS, "0")
    value["sample_protocol_sha256"] = put(protocol)
    parsed = declaration.ToolComparisonManifestV1.model_validate(value)
    observer = put(b"synthetic-only lane observer")
    attempts = []
    for pair in protocol["pairs"]:
        for side in ("candidate", "comparator"):
            contract = evidence.evidence_digest(getattr(parsed, side))
            observation = put({
                "schema_revision": "comparison-observation-v1", "pair_id": pair["pair_id"], "side": side,
                "tool_contract_sha256": contract, "status": "completed", "wall_time_ms": 80 if side == "candidate" else 100,
                "process_tree_memory_peak_bytes": 1000, "wall_time_censored": False,
                "process_tree_sampling_complete": True, "observer_artifact_sha256": observer,
            })
            attempts.append({"pair_id": pair["pair_id"], "side": side, "tool_contract_sha256": contract,
                             "status": "completed", "reason_code": None,
                             "output_sha256": outputs[pair["sample_id"]][side], "observation_sha256": observation})
    pack["attempts"] = attempts
    _rebind(value, pack)
    return value, pack, root


@pytest.mark.parametrize("regressed", [False, True])
def test_provider_artifacts_drive_unique_populations_and_provider_regression_gate(tmp_path, regressed):
    value, pack, root = _measured_lane_pack(tmp_path, "B-SECRET", regressed=regressed)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    provider = receipt["statistics"]["provider_metrics"]["stripe"]
    assert provider["source_groups"] == 30
    assert provider["positive_opportunities"] == 210 and provider["negative_opportunities"] == 600
    assert provider["recall"]["candidate_minus_comparator_95_ci"] == ([-1 / 7, -1 / 7] if regressed else [0, 0])
    assert receipt["statistics"]["status"] == ("INFERIOR" if regressed else "SUPERIOR")
    assert receipt["unsupported_metrics"] == {"candidate": [], "comparator": []}
    assert receipt["claim_status"] == "INCONCLUSIVE"
    assert {"SYNTHETIC_EVIDENCE_ONLY", "EXECUTION_PROVENANCE_NOT_ATTESTED",
            "LABEL_INDEPENDENCE_NOT_ATTESTED"} <= set(receipt["blockers"])
    assert not receipt["execution_authorized"] and not receipt["release_approved"]
    assert "synthetic-stripe-" not in json.dumps(receipt)


@pytest.mark.parametrize("freeze_margins", [False, True])
def test_collection_artifacts_drive_coverage_intervals_and_preserve_unsupported_discovery(tmp_path, freeze_margins):
    value, pack, root = _measured_lane_pack(tmp_path, "B-COLLECT", freeze_margins=freeze_margins)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    coverage = receipt["statistics"]["collection_metrics"]
    for name in ("asset_coverage", "late_script_coverage"):
        assert coverage[name]["candidate_minus_comparator_95_ci"] == [0, 0]
        assert coverage[name]["decision"] == ("NONINFERIOR" if freeze_margins else "INCONCLUSIVE")
        assert coverage[name]["positive_opportunities"] == 210
    assert coverage["discovery_coverage"]["candidate_minus_comparator_95_ci"] is None
    assert ("QUALITY_CRITERIA_NOT_FROZEN" in receipt["blockers"]) is not freeze_margins
    assert receipt["unsupported_metrics"]["candidate"] == ["discovery_coverage", "request_count"]
    assert receipt["unsupported_metrics"]["comparator"] == ["request_count"]
    assert receipt["claim_status"] == "UNSUPPORTED" and not receipt["release_approved"]
