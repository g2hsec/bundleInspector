"""Offline vendor-format replay and retained attempts; no scanners or network."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from bundleInspector.validation import tool_comparison as declaration
from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation import tool_output_adapters as adapters
from scripts.compare_tools import main
from tests.test_validation.test_tool_comparison import manifest

SOURCE = b'fetch("/api/items?filter=active", {method: "POST"});'
SOURCE_HASH = hashlib.sha256(SOURCE).hexdigest()
JSLUICE_ROW = {
    "url": "/api/items?filter=active", "queryParams": ["filter"], "bodyParams": [],
    "method": "POST", "type": "fetch", "filename": "input.js",
    "source": SOURCE.decode(),
}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _pack(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()

    def put(value):
        data = value if isinstance(value, bytes) else _json(value)
        digest = hashlib.sha256(data).hexdigest()
        (root / (digest + ".artifact")).write_bytes(data)
        return digest

    value = manifest()
    value["comparator"].update(tool="jsluice", repository="BishopFox/jsluice",
                               revision=adapters.JSLUICE_REVISION)
    inputs = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "sample-1", "group_id": "group-1",
        "files": [{"filename": "input.js", "sha256": put(SOURCE)}],
    }]})
    native = {
        "completeness": {"status": "complete", "issues": []}, "errors": [],
        "findings": [{"category": "endpoint", "value_type": "api_endpoint",
                      "extracted_value": JSLUICE_ROW["url"],
                      "evidence": {"file_url": "input.js", "file_hash": SOURCE_HASH},
                      "metadata": {"method": "POST", "request_contract": {
                          "query_params": {"filter": "active"},
                      }}}],
    }
    outputs = {"candidate": put(native), "comparator": put(_json(JSLUICE_ROW) + b"\n")}
    fixture_source = put(b'fetch("/fixture/reference");')
    fixture_inputs = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "fixture", "group_id": "fixture-group",
        "files": [{"filename": "fixture.js", "sha256": fixture_source}],
    }]})
    implementation = put(Path(adapters.__file__).read_bytes())
    for name in ("candidate", "comparator"):
        side = value[name]
        for field in ("artifact_sha256", "dependency_manifest_sha256", "flags_manifest_sha256"):
            side[field] = put((name + ":" + field).encode())
        if name == "comparator":
            side["flags_manifest_sha256"] = put({
                "schema_revision": "jsluice-urls-flags-v1", "mode": "urls",
                "expression_placeholder": "EXPR", "resolve_paths": None,
                "unique": False, "ignore_strings": False, "include_source": True,
            })
        for field in ("work_contract_sha256", "environment_sha256"):
            side["run"][field] = put(field.encode())
        side["run"]["input_manifest_sha256"] = inputs
        for field in ("implementation_sha256", "synthetic_fixture_manifest_sha256",
                      "validation_receipt_sha256"):
            side["input_adapter"][field] = put(("input:" + field).encode())
        revision = adapters.NATIVE_ADAPTER if name == "candidate" else adapters.JSLUICE_ADAPTER
        if name == "candidate":
            fixture_output = copy.deepcopy(native)
            finding = fixture_output["findings"][0]
            finding["extracted_value"] = "/fixture/reference"
            finding["evidence"] = {"file_url": "fixture.js", "file_hash": fixture_source}
            finding["metadata"] = {"method": "GET"}
        else:
            fixture_output = _json({"url": "/fixture/reference", "queryParams": [],
                                    "bodyParams": [], "method": "GET", "type": "fetch",
                                    "filename": "fixture.js"})
        records_digest = evidence.evidence_digest([{
            "source_sha256": fixture_source, "url": "/fixture/reference",
            "semantic_kind": "request_candidate", "producer_kind": "api_endpoint" if name == "candidate" else "fetch",
            "method": "GET", "query_parameters": None if name == "candidate" else [],
            "body_parameters": None if name == "candidate" else [],
            "source_location": None,
        }])
        fixtures = put({
            "schema_revision": "comparison-adapter-fixtures-v1", "adapter_revision": revision,
            "tool_revision": side["revision"], "input_manifest_sha256": fixture_inputs,
            "cases": [{"sample_id": "fixture", "output_sha256": put(fixture_output),
                       "expected_records_sha256": records_digest}],
        })
        receipt = put({
            "schema_revision": "comparison-adapter-receipt-v1", "adapter_revision": revision,
            "implementation_sha256": implementation, "fixture_manifest_sha256": fixtures,
            "replay_result_sha256": evidence.evidence_digest([records_digest]),
        })
        side["output_adapter"] = {
            "revision": revision, "implementation_sha256": implementation,
            "synthetic_fixture_manifest_sha256": fixtures, "validation_receipt_sha256": receipt,
        }
    value["oracle_manifest_sha256"] = put({
        "schema_revision": "comparison-url-oracle-v1", "input_manifest_sha256": inputs,
        "label_population": "development_visible", "author_ids": ["label-author"],
        "labels": [{"sample_id": "sample-1", "source_sha256": SOURCE_HASH,
                    "url": JSLUICE_ROW["url"], "semantic_kind": "request_candidate", "is_endpoint": True}],
    })
    value["sample_protocol_sha256"] = put({
        "schema_revision": "comparison-sample-protocol-v1", "lane": "B-URL",
        "cohort_id": value["cohort_id"], "input_manifest_sha256": inputs,
        "pairs": [{"pair_id": "pair-1", "sample_id": "sample-1"}],
    })
    parsed = declaration.ToolComparisonManifestV1.model_validate(value)
    pack = {"schema_revision": "tool-comparison-evidence-v1",
            "manifest_sha256": hashlib.sha256(declaration.canonical_manifest_bytes(parsed)).hexdigest(),
            "attempts": [{"pair_id": "pair-1", "side": name,
                          "tool_contract_sha256": evidence.evidence_digest(getattr(parsed, name)),
                          "status": "completed", "reason_code": None,
                          "output_sha256": outputs[name], "observation_sha256": None}
                         for name in ("candidate", "comparator")]}
    return value, pack, root, put


def _rebind(value, pack):
    parsed = declaration.ToolComparisonManifestV1.model_validate(value)
    pack["manifest_sha256"] = hashlib.sha256(declaration.canonical_manifest_bytes(parsed)).hexdigest()
    for attempt in pack["attempts"]:
        attempt["tool_contract_sha256"] = evidence.evidence_digest(getattr(parsed, attempt["side"]))


def test_vendor_and_native_artifacts_are_replayed_without_losing_url_or_source(tmp_path):
    value, pack, root, _ = _pack(tmp_path)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["artifact_status"] == "HASH_VERIFIED"
    assert receipt["attempt_ledger_status"] == "COMPLETE_FOR_FROZEN_PROTOCOL"
    assert [row["quality"]["true_positives"] for row in receipt["attempts"]] == [1, 1]
    assert all(row["adapter_status"] == "SUPPORTED" for row in receipt["attempts"])
    assert "source_location_accuracy" in receipt["unsupported_metrics"]["comparator"]
    assert receipt["claim_status"] == "UNSUPPORTED"
    assert receipt["label_status"] == "DEVELOPMENT_LABELS"
    assert not receipt["execution_authorized"] and not receipt["release_approved"]
    assert SOURCE.decode() not in json.dumps(receipt) and JSLUICE_ROW["url"] not in json.dumps(receipt)
    record = adapters.adapt_jsluice_urls(_json(JSLUICE_ROW), {"input.js": SOURCE_HASH}).records[0]
    assert record.url == JSLUICE_ROW["url"] and record.method == "POST"
    assert record.query_parameters == ("filter",) and record.source_sha256 == SOURCE_HASH


def test_expression_and_unknown_producer_semantics_are_never_merged_with_literal_requests():
    records = adapters.adapt_jsluice_urls(b"\n".join(_json(row) for row in (
        dict(JSLUICE_ROW, url="/api/EXPR"),
        dict(JSLUICE_ROW, type="custom-a"), dict(JSLUICE_ROW, type="custom-b"),
    )), {"input.js": SOURCE_HASH})
    assert records.records[0].url == "/api/EXPR"
    assert records.records[0].semantic_kind == "ambiguous_expression:request_candidate"
    assert records.records[1].endpoint_key() != records.records[2].endpoint_key()
    assert set(records.unsupported_kinds) == {"ambiguous_expression_semantics", "unmapped_jsluice_kind"}


@pytest.mark.parametrize("status", ["failed", "timeout", "oom", "cancelled", "unsupported", "censored"])
def test_noncompleted_attempts_and_partial_outputs_remain_in_ledger_without_zero_scores(tmp_path, status):
    value, pack, root, put = _pack(tmp_path)
    failed = pack["attempts"][1]
    failed.update(status=status, reason_code="fixture-stop")
    failed["observation_sha256"] = put({
        "schema_revision": "comparison-observation-v1", "pair_id": "pair-1", "side": "comparator",
        "tool_contract_sha256": failed["tool_contract_sha256"], "status": status,
        "wall_time_ms": 100, "process_tree_memory_peak_bytes": None,
        "wall_time_censored": status in {"timeout", "censored"}, "process_tree_sampling_complete": False,
        "observer_artifact_sha256": put(b"synthetic observer"),
    })
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    row = receipt["attempts"][1]
    assert row["status"] == status and row["quality"] is None
    assert row["observation"]["wall_time_ms"] == 100
    assert row["observation"]["process_tree_memory_peak_bytes"] is None
    assert receipt["attempt_status_counts"][status] == 1
    assert "NONCOMPLETED_ATTEMPTS_RETAINED" in receipt["blockers"]


@pytest.mark.parametrize("fault", ["missing", "duplicate", "unplanned", "identity", "tamper", "fixture"])
def test_evidence_rejects_omitted_attempts_identity_drift_and_bad_artifacts(tmp_path, fault):
    value, pack, root, put = _pack(tmp_path)
    if fault == "missing":
        pack["attempts"].pop()
    elif fault == "duplicate":
        pack["attempts"].append(copy.deepcopy(pack["attempts"][0]))
    elif fault == "unplanned":
        pack["attempts"][0]["pair_id"] = "unplanned"
    elif fault == "identity":
        pack["attempts"][0]["tool_contract_sha256"] = "0" * 64
    elif fault == "tamper":
        (root / (SOURCE_HASH + ".artifact")).write_bytes(b"different source")
    else:
        side = value["comparator"]["output_adapter"]
        original = json.loads((root / (side["validation_receipt_sha256"] + ".artifact")).read_bytes())
        original["replay_result_sha256"] = "0" * 64
        side["validation_receipt_sha256"] = put(original)
        _rebind(value, pack)
    with pytest.raises(ValueError):
        evidence.validate_comparison_evidence(value, pack, root)


def test_unknown_vendor_revision_is_preserved_as_unsupported(tmp_path):
    value, pack, root, _ = _pack(tmp_path)
    value["comparator"]["revision"] = "unknown-revision"
    _rebind(value, pack)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["attempts"][1]["adapter_status"] == "UNSUPPORTED"
    assert receipt["attempts"][1]["quality"] is None
    assert receipt["claim_status"] == "UNSUPPORTED"


@pytest.mark.parametrize("side_name", ["candidate", "comparator"])
@pytest.mark.parametrize("stale_artifact", ["fixtures", "receipt", "both"])
def test_v2_adapter_rejects_v1_frozen_fixtures_and_receipts(tmp_path, side_name, stale_artifact):
    value, pack, root, put = _pack(tmp_path)
    adapter = value[side_name]["output_adapter"]
    assert adapter["revision"].endswith("-v2")
    stale_revision = adapter["revision"].removesuffix("-v2") + "-v1"
    fixtures = json.loads((root / (adapter["synthetic_fixture_manifest_sha256"] + ".artifact")).read_bytes())
    receipt = json.loads((root / (adapter["validation_receipt_sha256"] + ".artifact")).read_bytes())
    if stale_artifact in {"fixtures", "both"}:
        fixtures["adapter_revision"] = stale_revision
        adapter["synthetic_fixture_manifest_sha256"] = put(fixtures)
        receipt["fixture_manifest_sha256"] = adapter["synthetic_fixture_manifest_sha256"]
    if stale_artifact in {"receipt", "both"}:
        receipt["adapter_revision"] = stale_revision
    adapter["validation_receipt_sha256"] = put(receipt)
    _rebind(value, pack)
    with pytest.raises(ValueError, match="adapter_fixture_identity_mismatch"):
        evidence.validate_comparison_evidence(value, pack, root)


def test_unadjudicated_and_semantically_different_urls_are_not_silently_counted_as_false_positives(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    row = dict(JSLUICE_ROW, type="stringLiteral")
    pack["attempts"][1]["output_sha256"] = put(_json(row))
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    quality = receipt["attempts"][1]["quality"]
    assert quality["false_negatives"] == 1 and quality["unadjudicated_candidates"] == 1
    assert quality["true_positives"] == quality["false_positives"] == 0
    assert "OUTPUT_CANDIDATES_UNADJUDICATED" in receipt["blockers"]


def test_source_binding_and_duplicate_json_fields_are_rejected():
    with pytest.raises(ValueError, match="source_not_in_frozen_input"):
        adapters.adapt_jsluice_urls(_json(JSLUICE_ROW), {"different.js": SOURCE_HASH})
    with pytest.raises(ValueError, match="duplicate_manifest_key"):
        adapters.adapt_jsluice_urls(b'{"url":"a","url":"b"}', {"input.js": SOURCE_HASH})


def test_native_json_reporter_conforms_to_offline_candidate_adapter():
    from bundleInspector.reporter.json_reporter import JSONReporter
    from bundleInspector.storage.models import Evidence, Finding, Report

    report = Report(findings=[Finding(
        rule_id="endpoint-detector", category="endpoint", severity="info", confidence="high",
        title="Synthetic endpoint", extracted_value=JSLUICE_ROW["url"], value_type="api_endpoint",
        evidence=Evidence(file_url="input.js", file_hash=SOURCE_HASH, line=1),
        metadata={"method": "POST"},
    )])
    output = JSONReporter(mask_secrets=False).generate(report).encode()
    adapted = adapters.adapt_native_endpoints(output, {"input.js": SOURCE_HASH})
    vendor = adapters.adapt_jsluice_urls(_json(JSLUICE_ROW), {"input.js": SOURCE_HASH})
    assert adapted.records[0].endpoint_key() == vendor.records[0].endpoint_key()
    assert adapted.records[0].method == vendor.records[0].method == "POST"
    assert adapted.records[0].query_parameters is None  # Missing is not an empty observation.
    assert adapted.records[0].source_location is None  # Stock Evidence has no coordinate basis.
    assert "source_location_accuracy" not in adapted.metric_capabilities


def test_adapter_fixture_inputs_cannot_reuse_evaluation_sources(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    adapter = value["comparator"]["output_adapter"]
    fixtures = json.loads((root / (adapter["synthetic_fixture_manifest_sha256"] + ".artifact")).read_bytes())
    # Use a distinct manifest name but the same source bytes: content overlap still fails.
    fixtures["input_manifest_sha256"] = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "fixture", "group_id": "fixture-group",
        "files": [{"filename": "fixture.js", "sha256": SOURCE_HASH}],
    }]})
    adapter["synthetic_fixture_manifest_sha256"] = put(fixtures)
    receipt = json.loads((root / (adapter["validation_receipt_sha256"] + ".artifact")).read_bytes())
    receipt["fixture_manifest_sha256"] = adapter["synthetic_fixture_manifest_sha256"]
    adapter["validation_receipt_sha256"] = put(receipt)
    _rebind(value, pack)
    with pytest.raises(ValueError, match="fixtures_overlap_comparison_inputs"):
        evidence.validate_comparison_evidence(value, pack, root)


def test_independent_labels_require_nonoverlapping_review_provenance_without_granting_claims(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["label_population"] = "independent_declared"
    value.update(label_population="independent_declared", evidence_kind="declared",
                 oracle_manifest_sha256=put(oracle))
    review = {
        "schema_revision": "comparison-label-review-v1",
        "oracle_manifest_sha256": value["oracle_manifest_sha256"],
        "input_manifest_sha256": value["candidate"]["run"]["input_manifest_sha256"],
        "reviewer_ids": ["reviewer"], "tool_contributor_ids": ["developer"],
        "adapter_contributor_ids": ["adapter-author"], "disposition": "independent_declared",
    }
    value["independence_review_sha256"] = put(review)
    _rebind(value, pack)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["label_status"] == "INDEPENDENCE_DECLARATION_CHECKED_NOT_ATTESTED"
    assert "LABEL_INDEPENDENCE_NOT_ATTESTED" in receipt["blockers"]
    review["reviewer_ids"] = ["developer"]
    value["independence_review_sha256"] = put(review)
    _rebind(value, pack)
    with pytest.raises(ValueError, match="roles_overlap"):
        evidence.validate_comparison_evidence(value, pack, root)


def test_cli_evidence_mode_and_rejection_do_not_expose_artifact_content(tmp_path, capsys):
    value, pack, root, _ = _pack(tmp_path)
    declaration_path, evidence_path = tmp_path / "manifest.json", tmp_path / "evidence.json"
    declaration_path.write_bytes(_json(value))
    evidence_path.write_bytes(_json(pack))
    argv = ["--manifest", str(declaration_path), "--evidence", str(evidence_path), "--artifacts", str(root)]
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["attempt_status_counts"] == {"completed": 2}
    (root / (SOURCE_HASH + ".artifact")).write_bytes(b"PRIVATE_CANARY")
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    output = capsys.readouterr()
    assert "PRIVATE_CANARY" not in output.out + output.err
    assert main(["--evidence-schema"]) == 0
    assert json.loads(capsys.readouterr().out)["additionalProperties"] is False
