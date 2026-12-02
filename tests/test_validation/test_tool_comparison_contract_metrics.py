"""Only explicit adapter fields and adjudicated labels can score request details."""

import copy
import json

import pytest
from pydantic import ValidationError

from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation import tool_output_adapters as adapters
from tests.test_validation.test_tool_comparison_evidence import SOURCE_HASH, _json, _pack, _rebind
from tests.test_validation.test_tool_comparison_statistics import _measured_pack


def _location(**changes):
    return {"basis": "raw", "line_base": 1, "column_base": 0,
            "column_unit": "unicode_code_point", "line": 1, "column": 0, **changes}


def _contract_pack(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["labels"][0].update(method="POST", query_parameters=["filter"], body_parameters=[],
                               source_location=_location())
    value["oracle_manifest_sha256"] = put(oracle)
    attempt = pack["attempts"][0]
    native = json.loads((root / (attempt["output_sha256"] + ".artifact")).read_bytes())
    finding = native["findings"][0]
    finding["evidence"].update(line=1, column=0)
    finding["metadata"]["request_contract"]["body"] = {"kind": "none", "shape": {}}
    attempt["output_sha256"] = put(native)
    _rebind(value, pack)
    return value, pack, root, put, native, oracle


def test_explicit_method_parameters_are_scored_without_inventing_location_basis(tmp_path):
    value, pack, root, _put, _native, _oracle = _contract_pack(tmp_path)
    result = evidence.validate_comparison_evidence(value, pack, root)
    for metric in ("request_method_accuracy", "request_parameter_accuracy"):
        assert result["contract_metrics"]["candidate"][metric]["status"] == "ASSESSED"
        assert result["contract_metrics"]["candidate"][metric]["accuracy"] == 1
    for metric in ("request_method_accuracy", "request_parameter_accuracy"):
        assert result["contract_metrics"]["comparator"][metric]["accuracy"] == 1
    for side in ("candidate", "comparator"):
        location = result["contract_metrics"][side]["source_location_accuracy"]
        assert location["status"] == "UNSUPPORTED_OR_INCOMPLETE" and location["accuracy"] is None
        assert location["unknown_prediction"] == 1
    assert result["unsupported_metrics"]["candidate"] == ["process_tree_memory", "source_location_accuracy", "wall_time"]
    assert result["unsupported_metrics"]["comparator"] == ["process_tree_memory", "source_location_accuracy", "wall_time"]
    assert result["claim_status"] == "UNSUPPORTED" and not result["release_approved"]


@pytest.mark.parametrize("field", ["method", "query", "body", "line", "column"])
def test_missing_native_fields_remain_unknown_instead_of_becoming_success(tmp_path, field):
    value, pack, root, put, native, _oracle = _contract_pack(tmp_path)
    finding = native["findings"][0]
    if field == "method":
        finding["metadata"].pop("method")
        metric = "request_method_accuracy"
    elif field in {"query", "body"}:
        finding["metadata"]["request_contract"].pop("query_params" if field == "query" else "body")
        metric = "request_parameter_accuracy"
    else:
        finding["evidence"].pop(field)
        metric = "source_location_accuracy"
    pack["attempts"][0]["output_sha256"] = put(native)
    result = evidence.validate_comparison_evidence(value, pack, root)
    score = result["contract_metrics"]["candidate"][metric]
    assert score["unknown_prediction"] == 1 and score["accuracy"] is None
    assert metric in result["unsupported_metrics"]["candidate"]


@pytest.mark.parametrize("body", [
    {"kind": "json", "shape": {}}, {"kind": "form", "shape": {}},
    {"kind": "unknown", "shape": {}}, {"kind": "raw", "shape": {}},
    {"kind": "json", "shape": {"field": "string", "__truncated__": True}},
])
def test_unresolved_or_truncated_body_does_not_mean_no_parameters(tmp_path, body):
    value, pack, root, put, native, _oracle = _contract_pack(tmp_path)
    native["findings"][0]["metadata"]["request_contract"]["body"] = body
    pack["attempts"][0]["output_sha256"] = put(native)
    result = evidence.validate_comparison_evidence(value, pack, root)
    score = result["contract_metrics"]["candidate"]["request_parameter_accuracy"]
    assert score["unknown_prediction"] == 1 and score["accuracy"] is None


@pytest.mark.parametrize("field", ["method", "query", "body", "missing_endpoint"])
def test_known_mismatches_and_missing_endpoints_count_against_the_declared_opportunity(tmp_path, field):
    value, pack, root, put, native, _oracle = _contract_pack(tmp_path)
    finding = native["findings"][0]
    metric = "request_parameter_accuracy"
    if field == "method":
        finding["metadata"]["method"] = "DELETE"
        metric = "request_method_accuracy"
    elif field == "query":
        finding["metadata"]["request_contract"]["query_params"] = {"other": "value"}
    elif field == "body":
        finding["metadata"]["request_contract"]["body"] = {"kind": "json", "shape": {"extra": "string"}}
    else:
        native["findings"] = []
        metric = "request_method_accuracy"
    pack["attempts"][0]["output_sha256"] = put(native)
    result = evidence.validate_comparison_evidence(value, pack, root)
    score = result["contract_metrics"]["candidate"][metric]
    assert score["status"] == "ASSESSED" and score["accuracy"] == 0
    assert score["missing_prediction" if field == "missing_endpoint" else "incorrect"] == 1
    assert score["opportunities"] == 1


def test_conflicting_duplicate_contracts_do_not_pick_the_correct_prediction(tmp_path):
    value, pack, root, put, native, _oracle = _contract_pack(tmp_path)
    duplicate = copy.deepcopy(native["findings"][0])
    duplicate["metadata"]["method"] = "DELETE"
    native["findings"].append(duplicate)
    pack["attempts"][0]["output_sha256"] = put(native)
    result = evidence.validate_comparison_evidence(value, pack, root)
    method = result["contract_metrics"]["candidate"]["request_method_accuracy"]
    assert method["ambiguous_prediction"] == 1 and method["accuracy"] is None
    assert result["contract_metrics"]["candidate"]["request_parameter_accuracy"]["accuracy"] == 1


@pytest.mark.parametrize("annotation", ["method", "query_parameters", "body_parameters", "source_location"])
def test_unadjudicated_fields_stay_unsupported_even_when_prediction_is_present(tmp_path, annotation):
    value, pack, root, put, _native, oracle = _contract_pack(tmp_path)
    oracle["labels"][0].pop(annotation)
    value["oracle_manifest_sha256"] = put(oracle)
    _rebind(value, pack)
    metric = {"method": "request_method_accuracy", "source_location": "source_location_accuracy"}.get(
        annotation, "request_parameter_accuracy",
    )
    result = evidence.validate_comparison_evidence(value, pack, root)
    score = result["contract_metrics"]["candidate"][metric]
    assert score["unadjudicated_opportunities"] == 1 and score["accuracy"] is None
    assert metric in result["unsupported_metrics"]["candidate"]


def test_parameter_names_are_sets_and_stock_evidence_cannot_establish_line_only_locations(tmp_path):
    _value, _pack_used, _root, _put, native, oracle = _contract_pack(tmp_path)
    label = oracle["labels"][0]
    label.update(query_parameters=["other", "filter"], body_parameters=["name"])
    label["source_location"].pop("column")
    finding = native["findings"][0]
    finding["metadata"]["request_contract"].update(
        query_params={"filter": "value", "other": "value"},
        body={"kind": "json", "shape": {"name": "string"}},
    )
    finding["evidence"].pop("column")
    adapted = adapters.adapt_native_endpoints(_json(native), {"input.js": SOURCE_HASH})
    scores = evidence._quality(adapted, [evidence.OracleLabelV1.model_validate(label)])["contract_metrics"]
    assert scores["request_parameter_accuracy"]["accuracy"] == 1
    assert scores["source_location_accuracy"]["accuracy"] is None
    assert scores["source_location_accuracy"]["unknown_prediction"] == 1


def _location_score(predicted, adjudicated):
    identity = {"source_sha256": SOURCE_HASH, "url": "/fixture",
                "semantic_kind": "request_candidate"}
    record = adapters.EndpointRecordV1(
        **identity, producer_kind="fetch", method=None, query_parameters=None,
        body_parameters=None, source_location=predicted,
    )
    label = evidence.OracleLabelV1(
        **identity, sample_id="sample", is_endpoint=True, source_location=adjudicated,
    )
    adapted = adapters.AdaptedEndpoints((record,), (), metric_capabilities=("source_location_accuracy",))
    return evidence._quality(adapted, [label])["contract_metrics"]["source_location_accuracy"]


@pytest.mark.parametrize("basis", ["raw", "normalized", "original"])
@pytest.mark.parametrize("base", [0, 1])
def test_explicit_matching_coordinate_systems_allow_location_comparison(basis, base):
    position = _location(basis=basis, line_base=base, column_base=base, line=base, column=base)
    score = _location_score(position, position)
    assert score["accuracy"] == 1 and score["status"] == "ASSESSED"


@pytest.mark.parametrize("change", [
    {"basis": "normalized"}, {"basis": "original"}, {"line_base": 0},
    {"column_base": 1}, {"column_unit": "utf8_byte"}, {"column_unit": "utf16_code_unit"},
])
def test_equal_numbers_in_different_coordinate_systems_remain_unknown(change):
    adjudicated = _location(line=2, column=3)
    score = _location_score({**adjudicated, **change}, adjudicated)
    assert score["accuracy"] is None and score["unknown_prediction"] == 1
    assert score["correct"] == score["incorrect"] == 0


@pytest.mark.parametrize("change", [{"line": 2}, {"column": 1}])
def test_numeric_mismatch_in_an_explicit_matching_coordinate_system_is_incorrect(change):
    score = _location_score(_location(**change), _location())
    assert score["accuracy"] == 0 and score["incorrect"] == 1


def test_explicit_line_only_label_does_not_assume_a_column_but_column_label_requires_one():
    score = _location_score(_location(column=8), _location(column=None))
    assert score["accuracy"] == 1
    score = _location_score(_location(column=None), _location())
    assert score["accuracy"] is None and score["unknown_prediction"] == 1


def test_explicit_request_contract_method_is_used_but_conflicting_method_is_unknown(tmp_path):
    _value, _pack_used, _root, _put, native, _oracle = _contract_pack(tmp_path)
    metadata = native["findings"][0]["metadata"]
    metadata["request_contract"]["method"] = metadata.pop("method")
    assert adapters.adapt_native_endpoints(_json(native), {"input.js": SOURCE_HASH}).records[0].method == "POST"
    metadata["method"] = "DELETE"
    assert adapters.adapt_native_endpoints(_json(native), {"input.js": SOURCE_HASH}).records[0].method is None


@pytest.mark.parametrize("change", [
    {"method": ""}, {"query_parameters": ["same", "same"]},
    {"source_location": _location(line=True)}, {"source_location": _location(line=0)},
    {"source_location": {"line": 1, "column": 0}},
    {"source_location": _location(line_base=True)}, {"source_location": _location(column_base=0.0)},
    {"source_location": _location(basis="unknown")}, {"source_location": _location(column_unit="unknown")},
    {"is_endpoint": False, "method": "GET"}, {"semantic_kind": "literal_candidate", "method": "GET"},
])
def test_ambiguous_or_invalid_oracle_annotations_are_rejected(change):
    label = {"sample_id": "sample", "source_sha256": SOURCE_HASH, "url": "/fixture",
             "semantic_kind": "request_candidate", "is_endpoint": True, **change}
    with pytest.raises(ValidationError):
        evidence.OracleLabelV1.model_validate(label)


def _measured_contract_pack(tmp_path, *, regressed=False):
    value, pack, root, put = _measured_pack(tmp_path)
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    for label in oracle["labels"]:
        if label["is_endpoint"]:
            line = int(label["url"].rsplit("-", 1)[-1]) + 1
            label.update(method="GET", query_parameters=[], body_parameters=[],
                         source_location=_location(line=line))
    value["oracle_manifest_sha256"] = put(oracle)
    changed = {}
    for attempt in pack["attempts"]:
        if attempt["side"] != "candidate":
            continue
        original = attempt["output_sha256"]
        if original not in changed:
            native = json.loads((root / (original + ".artifact")).read_bytes())
            for index, finding in enumerate(native["findings"], 1):
                finding["evidence"].update(line=index, column=0)
                finding["metadata"].update(method="POST" if regressed else "GET", request_contract={
                    "query_params": {}, "body": {"kind": "none", "shape": {}},
                })
            changed[original] = put(native)
        attempt["output_sha256"] = changed[original]
    _rebind(value, pack)
    return value, pack, root


@pytest.mark.parametrize("regressed", [False, True])
def test_group_statistics_include_adjudicated_contracts_and_keep_missing_vendor_locations_blocked(tmp_path, regressed):
    value, pack, root = _measured_contract_pack(tmp_path, regressed=regressed)
    result = evidence.validate_comparison_evidence(value, pack, root)
    assert result["unsupported_metrics"]["candidate"] == ["source_location_accuracy"]
    assert result["unsupported_metrics"]["comparator"] == ["source_location_accuracy"]
    method = result["statistics"]["contract_metrics"]["request_method_accuracy"]
    assert method["candidate_minus_comparator_accuracy_95_ci"] == ([-1, -1] if regressed else [0, 0])
    assert method["decision"] == ("INFERIOR" if regressed else "NONINFERIOR")
    assert result["statistics"]["status"] == ("INFERIOR" if regressed else "SUPERIOR")
    assert result["contract_metrics"]["candidate"]["request_method_accuracy"]["opportunities"] == 210
    assert result["claim_status"] == "UNSUPPORTED" and not result["release_approved"]
    assert "SYNTHETIC_EVIDENCE_ONLY" in result["blockers"]
