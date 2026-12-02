"""Synthetic paired statistics cannot promote offline declarations into claims."""

import hashlib
import json

import pytest
from pydantic import ValidationError

from bundleInspector.validation import tool_comparison as declaration
from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation import tool_comparison_statistics as stats
from tests.test_validation.test_tool_comparison_evidence import _json, _pack, _rebind


def _protocol(pairs):
    settings = {"schema_revision": "comparison-statistics-protocol-v1", "seed": 71}
    for phase in ("warmup", "measured"):
        orders = stats.scheduled_execution_orders(
            (pair["pair_id"] for pair in pairs if pair["phase"] == phase), settings["seed"],
        )
        for pair in pairs:
            if pair["phase"] == phase:
                pair["execution_order"] = orders[pair["pair_id"]]
    return evidence.SampleProtocolV1.model_validate({
        "schema_revision": "comparison-sample-protocol-v1", "lane": "B-URL",
        "cohort_id": "fixture", "input_manifest_sha256": "0" * 64,
        "pairs": pairs, "statistics": settings,
    })


def _samples(*, groups=30, repeats=1, candidate_time=80):
    pairs, rows = [], []
    for index in range(groups * repeats + 2):
        warmup = index < 2
        sample = 0 if warmup else (index - 2) % groups
        pair_id = f"pair-{index}"
        pairs.append({"pair_id": pair_id, "sample_id": f"sample-{sample}",
                      "phase": "warmup" if warmup else "measured"})
        for side in ("candidate", "comparator"):
            rows.append({
                "pair_id": pair_id, "sample_id": f"sample-{sample}", "group_id": f"group-{sample}",
                "side": side, "status": "completed", "observation": {
                    "wall_time_ms": candidate_time if side == "candidate" else 100,
                    "wall_time_censored": False, "process_tree_memory_peak_bytes": 1000,
                    "process_tree_sampling_complete": True,
                }, "quality": {
                    "true_positives": 7, "false_positives": 0, "false_negatives": 0,
                    "unadjudicated_candidates": 0, "unsupported_semantics": [],
                    "candidate_set_sha256": hashlib.sha256(f"sample-{sample}".encode()).hexdigest(),
                },
            })
    return _protocol(pairs), rows


def _assess(protocol, rows, **options):
    return stats.assess_comparison_statistics(
        protocol, rows,
        opportunities=options.pop("opportunities", {"positive_opportunities": 210, "negative_opportunities": 600}),
        shared_source_groups=options.pop("shared_source_groups", False),
        budget=options.pop("budget", declaration.ComparisonBudgetV1(
            wall_time_ms=2000, process_tree_memory_bytes=2000, request_limit=0,
        )),
        **options,
    )


def test_frozen_paired_statistics_are_deterministic_and_exclude_warmup():
    protocol, rows = _samples()
    for row in rows[:4]:
        row["observation"]["wall_time_ms"] = 1000
    result = _assess(protocol, rows)
    assert result == _assess(protocol, list(reversed(rows)))
    assert result["status"] == "SUPERIOR" and result["scope"] == "SUPPLIED_ARTIFACTS_ONLY"
    assert result["samples"] == {"measured_pairs": 30, "warmup_pairs": 2, "source_groups": 30,
                                 "positive_opportunities": 210, "negative_opportunities": 600}
    assert result["protocol"]["bootstrap_repetitions"] == 10_000
    assert result["wall_time"]["candidate"] == {"count": 30, "median": 80.0, "p95": 80, "maximum": 80, "cv": 0.0}
    assert result["wall_time"]["candidate_minus_comparator_ms_95_ci"] == [-20, -20]
    assert result["wall_time"]["paired_speedup_95_ci"] == [1.25, 1.25]
    assert result["quality"]["precision_difference_95_ci"] == [0, 0]
    assert result["quality"]["recall_difference_95_ci"] == [0, 0]


@pytest.mark.parametrize("candidate_time,decision", [(90, "NONINFERIOR"), (100, "NONINFERIOR"), (120, "INFERIOR")])
def test_smaller_speedup_equal_time_and_regression_have_distinct_decisions(candidate_time, decision):
    assert _assess(*_samples(candidate_time=candidate_time))["status"] == decision


def test_quality_regression_cannot_be_hidden_by_faster_time():
    protocol, rows = _samples()
    for row in rows:
        if row["side"] == "candidate":
            row["quality"].update(true_positives=6, false_negatives=1)
    result = _assess(protocol, rows)
    assert result["wall_time"]["decision"] == "SUPERIOR"
    assert result["quality"]["decision"] == result["status"] == "INFERIOR"


def test_exact_noninferiority_margin_is_not_rejected_by_float_subtraction():
    protocol, rows = _samples()
    for row in rows:
        candidate = row["side"] == "candidate"
        row["quality"].update(true_positives=199 if candidate else 200,
                              false_positives=int(candidate), false_negatives=int(candidate))
    result = _assess(protocol, rows, opportunities={"positive_opportunities": 6000, "negative_opportunities": 600})
    assert result["quality"]["precision_difference_95_ci"] == [-0.005, -0.005]
    assert result["quality"]["decision"] == "NONINFERIOR"
    assert result["status"] == "SUPERIOR"
    json.dumps(result, allow_nan=False)


def test_exact_twenty_percent_threshold_cannot_round_a_slower_integer_up_to_pass():
    protocol, rows = _samples(candidate_time=7_205_759_403_792_793)
    for row in rows:
        if row["side"] == "comparator":
            row["observation"]["wall_time_ms"] = 9_007_199_254_740_991
    result = _assess(protocol, rows, budget=declaration.ComparisonBudgetV1(
        wall_time_ms=9_007_199_254_740_991, process_tree_memory_bytes=2000, request_limit=0,
    ))
    assert result["status"] == "NONINFERIOR"
    assert result["wall_time"]["decision"] == "NONINFERIOR"


def test_group_bootstrap_retains_pairing_and_repeat_duplication_does_not_narrow_ci():
    results = []
    for repeats in (1, 3):
        protocol, rows = _samples(repeats=repeats)
        for row in rows:
            if row["side"] == "candidate":
                low = int(row["group_id"].split("-")[1]) < 15
                row["observation"]["wall_time_ms"] = 78 if low else 82
                row["quality"].update(true_positives=6 if low else 7, false_negatives=1 if low else 0)
        results.append(_assess(protocol, rows))
    assert results[0]["wall_time"]["candidate_minus_comparator_ms_95_ci"] == [-22, -18]
    assert results[0]["wall_time"]["paired_speedup_95_ci"] == results[1]["wall_time"]["paired_speedup_95_ci"]
    assert results[0]["quality"] == results[1]["quality"]


@pytest.mark.parametrize("fault,blocker", [
    ("small", "INSUFFICIENT_SOURCE_GROUPS"),
    ("positive", "INSUFFICIENT_POSITIVE_OPPORTUNITIES"),
    ("negative", "INSUFFICIENT_NEGATIVE_OPPORTUNITIES"),
    ("shared", "SOURCE_CONTENT_CROSSES_GROUPS"),
    ("order", "EXECUTION_ORDER_PROTOCOL_MISMATCH"),
    ("warmup", "WARMUP_PAIR_COUNT_MISMATCH"),
    ("repeat", "QUALITY_REPEAT_DIVERGENCE"),
    ("zero_predictions", "QUALITY_RATE_DENOMINATOR_UNDEFINED"),
])
def test_invalid_or_insufficient_population_never_approves_numeric_superiority(fault, blocker):
    protocol, rows = _samples(groups=2 if fault == "small" else 30, repeats=2)
    options = {}
    if fault in {"positive", "negative"}:
        options["opportunities"] = {"positive_opportunities": 199 if fault == "positive" else 210,
                                    "negative_opportunities": 599 if fault == "negative" else 600}
    elif fault == "shared":
        options["shared_source_groups"] = True
    elif fault == "order":
        pairs = list(protocol.pairs)
        pairs[-1] = pairs[-1].model_copy(update={"execution_order": None})
        protocol = protocol.model_copy(update={"pairs": tuple(pairs)})
    elif fault == "warmup":
        protocol = protocol.model_copy(update={"pairs": protocol.pairs[2:]})
        rows = rows[4:]
    elif fault == "repeat":
        rows[-2]["quality"]["candidate_set_sha256"] = "0" * 64
    elif fault == "zero_predictions":
        for row in rows:
            row["quality"].update(true_positives=0, false_negatives=7)
    result = _assess(protocol, rows, **options)
    assert blocker in result["blockers"]
    assert result["status"] not in {"SUPERIOR", "NONINFERIOR"}


@pytest.mark.parametrize("fault", ["failed", "censored", "missing", "zero", "memory", "budget", "cv"])
def test_no_favorable_subset_is_selected_when_observations_are_unusable(fault):
    protocol, rows = _samples()
    row = rows[-1]
    if fault == "failed":
        row["status"] = "failed"
    elif fault == "censored":
        row["status"] = "censored"
        row["observation"]["wall_time_censored"] = True
    elif fault == "missing":
        row["observation"] = None
    elif fault == "zero":
        row["observation"]["wall_time_ms"] = 0
    elif fault == "memory":
        row["observation"]["process_tree_sampling_complete"] = False
    elif fault == "budget":
        row["observation"]["process_tree_memory_peak_bytes"] = 2001
    else:
        row["observation"]["wall_time_ms"] = 1000
    result = _assess(protocol, rows)
    assert result["status"] not in {"SUPERIOR", "NONINFERIOR"}
    if fault in {"failed", "censored", "missing", "zero"}:
        assert result["wall_time"] is None
    if fault == "censored":
        assert result["censored_speedup_lower_bounds"] == [{"pair_id": row["pair_id"], "strict_lower_bound": 1.25}]
    if fault == "cv":
        assert result["status"] == "INVALID_ENVIRONMENT"


@pytest.mark.parametrize("field,value", [
    ("seed", True), ("bootstrap_repetitions", 9999), ("percentile_method", "linear"),
    ("resampling_unit", "finding"), ("bootstrap_algorithm", "unfrozen"),
])
def test_statistics_contract_rejects_unfrozen_methods(field, value):
    with pytest.raises(ValidationError):
        stats.ComparisonStatisticsProtocolV1.model_validate({
            "schema_revision": "comparison-statistics-protocol-v1", "seed": 71, field: value,
        })


def _measured_pack(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    samples, labels, outputs, pairs = [], [], {}, []
    for group in range(30):
        sample_id = f"sample-{group}"
        urls = [f"/group-{group}/endpoint-{index}" for index in range(7)]
        source = "\n".join(f'fetch("{url}");' for url in urls).encode()
        source_hash = put(source)
        samples.append({"sample_id": sample_id, "group_id": f"group-{group}",
                        "files": [{"filename": "input.js", "sha256": source_hash}]})
        for index in range(27):
            labels.append({"sample_id": sample_id, "source_sha256": source_hash,
                           "url": urls[index] if index < 7 else f"/negative/{index}",
                           "semantic_kind": "request_candidate", "is_endpoint": index < 7})
        outputs[sample_id] = {
            "candidate": put({"completeness": {"status": "complete", "issues": []}, "errors": [],
                              "findings": [{"category": "endpoint", "value_type": "api_endpoint",
                                            "extracted_value": url, "metadata": {"method": "GET"},
                                            "evidence": {"file_url": "input.js", "file_hash": source_hash}}
                                           for url in urls]}),
            "comparator": put(b"\n".join(_json({"url": url, "queryParams": [], "bodyParams": [],
                                                  "method": "GET", "type": "fetch", "filename": "input.js"})
                                           for url in urls)),
        }
        pairs.append({"pair_id": f"measured-{group}", "sample_id": sample_id, "phase": "measured"})
    pairs = [{"pair_id": f"warmup-{index}", "sample_id": "sample-0", "phase": "warmup"}
             for index in range(2)] + pairs
    inputs = put({"schema_revision": "comparison-inputs-v1", "samples": samples})
    for side in ("candidate", "comparator"):
        value[side]["run"]["input_manifest_sha256"] = inputs
    value["oracle_manifest_sha256"] = put({
        "schema_revision": "comparison-url-oracle-v1", "input_manifest_sha256": inputs,
        "label_population": "development_visible", "author_ids": ["fixture-author"], "labels": labels,
    })
    protocol = _protocol(pairs).model_copy(update={
        "cohort_id": value["cohort_id"], "input_manifest_sha256": inputs,
    })
    value["sample_protocol_sha256"] = put(protocol.model_dump(mode="json"))
    parsed = declaration.ToolComparisonManifestV1.model_validate(value)
    observer = put(b"synthetic-only observer")
    attempts = []
    for pair in protocol.pairs:
        for side in ("candidate", "comparator"):
            contract = evidence.evidence_digest(getattr(parsed, side))
            observation = {"schema_revision": "comparison-observation-v1", "pair_id": pair.pair_id,
                           "side": side, "tool_contract_sha256": contract, "status": "completed",
                           "wall_time_ms": 80 if side == "candidate" else 100,
                           "process_tree_memory_peak_bytes": 1000, "wall_time_censored": False,
                           "process_tree_sampling_complete": True, "observer_artifact_sha256": observer}
            attempts.append({"pair_id": pair.pair_id, "side": side, "tool_contract_sha256": contract,
                             "status": "completed", "reason_code": None,
                             "output_sha256": outputs[pair.sample_id][side], "observation_sha256": put(observation)})
    pack["attempts"] = attempts
    _rebind(value, pack)
    return value, pack, root, put


def test_replayed_statistics_never_attest_synthetic_or_declared_comparison(tmp_path):
    value, pack, root, put = _measured_pack(tmp_path)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["statistics"]["status"] == "SUPERIOR"
    assert "PAIRED_GROUP_STATISTICS_NOT_IMPLEMENTED" not in receipt["blockers"]
    assert "SYNTHETIC_EVIDENCE_ONLY" in receipt["blockers"]
    for side in ("candidate", "comparator"):
        assert receipt["unsupported_metrics"][side] == [
            "request_method_accuracy", "request_parameter_accuracy", "source_location_accuracy",
        ]
    assert receipt["claim_status"] == "UNSUPPORTED"
    assert not receipt["execution_authorized"] and not receipt["release_approved"]
    assert "/group-" not in json.dumps(receipt)

    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["label_population"] = "independent_declared"
    value.update(label_population="independent_declared", evidence_kind="declared", oracle_manifest_sha256=put(oracle))
    value["independence_review_sha256"] = put({
        "schema_revision": "comparison-label-review-v1", "oracle_manifest_sha256": value["oracle_manifest_sha256"],
        "input_manifest_sha256": value["candidate"]["run"]["input_manifest_sha256"],
        "reviewer_ids": ["reviewer"], "tool_contributor_ids": ["developer"],
        "adapter_contributor_ids": ["adapter-author"], "disposition": "independent_declared",
    })
    _rebind(value, pack)
    declared = evidence.validate_comparison_evidence(value, pack, root)
    assert declared["statistics"] == receipt["statistics"]
    assert {"EXECUTION_PROVENANCE_NOT_ATTESTED", "LABEL_INDEPENDENCE_NOT_ATTESTED",
            "INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED"} <= set(declared["blockers"])
    assert declared["claim_status"] == "UNSUPPORTED" and not declared["release_approved"]


def test_legacy_evidence_remains_descriptive_and_artifact_schema_exposes_frozen_statistics(tmp_path):
    value, pack, root, _ = _pack(tmp_path)
    result = evidence.validate_comparison_evidence(value, pack, root)
    assert result["statistics"]["status"] == "NOT_ASSESSED"
    assert "STATISTICAL_PROTOCOL_MISSING" in result["blockers"]
    schema = evidence.comparison_artifact_schemas()["ComparisonStatisticsProtocolV1"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["bootstrap_repetitions"]["const"] == 10_000


def test_same_source_under_two_sample_ids_blocks_quality_weighting_even_inside_one_group(tmp_path):
    value, pack, root, put = _measured_pack(tmp_path)
    input_hash = value["candidate"]["run"]["input_manifest_sha256"]
    inputs = json.loads((root / (input_hash + ".artifact")).read_bytes())
    source = inputs["samples"][0]["files"][0]["sha256"]
    inputs["samples"][1]["files"][0]["sha256"] = source
    inputs["samples"][1]["group_id"] = inputs["samples"][0]["group_id"]
    input_hash = put(inputs)
    for side in ("candidate", "comparator"):
        value[side]["run"]["input_manifest_sha256"] = input_hash
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["input_manifest_sha256"] = input_hash
    for label in oracle["labels"]:
        if label["sample_id"] == "sample-1":
            label["source_sha256"] = source
    value["oracle_manifest_sha256"] = put(oracle)
    protocol = json.loads((root / (value["sample_protocol_sha256"] + ".artifact")).read_bytes())
    protocol["input_manifest_sha256"] = input_hash
    value["sample_protocol_sha256"] = put(protocol)
    attempt = next(item for item in pack["attempts"]
                   if item["pair_id"] == "measured-1" and item["side"] == "candidate")
    output = json.loads((root / (attempt["output_sha256"] + ".artifact")).read_bytes())
    for finding in output["findings"]:
        finding["evidence"]["file_hash"] = source
    attempt["output_sha256"] = put(output)
    _rebind(value, pack)
    for attempt in pack["attempts"]:
        observation = json.loads((root / (attempt["observation_sha256"] + ".artifact")).read_bytes())
        observation["tool_contract_sha256"] = attempt["tool_contract_sha256"]
        attempt["observation_sha256"] = put(observation)
    result = evidence.validate_comparison_evidence(value, pack, root)
    assert "SOURCE_CONTENT_REPEATED_ACROSS_SAMPLES" in result["blockers"]
    assert "SOURCE_CONTENT_CROSSES_GROUPS" not in result["blockers"]
    assert result["statistics"]["quality"] is None
    assert result["statistics"]["wall_time"] is not None


def test_all_failed_and_censored_attempts_stay_in_integrated_statistics(tmp_path):
    value, pack, root, _ = _measured_pack(tmp_path)
    failed = pack["attempts"][-1]
    failed.update(status="failed", reason_code="fixture-failed", observation_sha256=None)
    result = evidence.validate_comparison_evidence(value, pack, root)
    assert result["attempt_status_counts"] == {"completed": 63, "failed": 1}
    assert len(result["attempts"]) == 64
    assert result["statistics"]["wall_time"] is None
    assert result["statistics"]["status"] == "INCONCLUSIVE"
    assert "MEASURED_ATTEMPTS_NOT_COMPLETED" in result["blockers"]
    assert "wall_time" in result["unsupported_metrics"]["candidate"]


def test_mutated_pair_protocol_cannot_accidentally_reuse_successful_statistics(tmp_path):
    value, pack, root, put = _measured_pack(tmp_path)
    protocol = json.loads((root / (value["sample_protocol_sha256"] + ".artifact")).read_bytes())
    protocol["pairs"][-1]["execution_order"] = None
    value["sample_protocol_sha256"] = put(protocol)
    _rebind(value, pack)
    result = evidence.validate_comparison_evidence(value, pack, root)
    assert "EXECUTION_ORDER_PROTOCOL_MISMATCH" in result["blockers"]
    assert result["statistics"]["status"] == "INCONCLUSIVE"
