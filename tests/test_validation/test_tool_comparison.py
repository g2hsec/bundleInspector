import copy
import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from bundleInspector.validation import tool_comparison as comparison
from scripts.compare_tools import main

EXAMPLE = Path(__file__).parents[1] / "fixtures" / "tool_comparison_manifest.json"


def manifest():
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def lane_manifest(lane):
    value = manifest()
    value["lane"] = lane
    for side in (value["candidate"], value["comparator"]):
        side["reported_metrics"] = list(comparison.LANE_METRICS[lane])
    if lane == "B-SECRET":
        value["comparator"].update(tool="trufflehog", repository="trufflesecurity/trufflehog")
        for side in (value["candidate"], value["comparator"]):
            side["credential_verification"] = "disabled"
    elif lane == "B-COLLECT":
        value.update(input_kind="deterministic-loopback", allowed_trace_sha256="0" * 64)
        value["comparator"].update(tool="katana", repository="projectdiscovery/katana")
        for side in (value["candidate"], value["comparator"]):
            side["mode"] = "collection-headless"
            side["run"]["profile"] = "cold-browser"
            side["run"]["budget"]["request_limit"] = 10
    elif lane == "B-FULL":
        value["comparator"].update(tool="composite", repository="synthetic/full-pipeline")
        for side in (value["candidate"], value["comparator"]):
            side["mode"] = "full-pipeline"
    return value


@pytest.mark.parametrize("lane", comparison.LANE_METRICS)
def test_valid_declarations_cannot_become_measurements_or_approval(lane):
    value = lane_manifest(lane)
    receipt = comparison.comparison_preflight(value)
    assert receipt["claim_status"] == "INCONCLUSIVE"
    assert receipt["measurement_status"] == receipt["quality_status"] == "NOT_ASSESSED"
    assert receipt["execution_authorized"] is receipt["release_approved"] is False
    assert "SYNTHETIC_DECLARATIONS_ONLY" in receipt["blockers"]
    assert "INDEPENDENT_LABELS_NOT_DECLARED" in receipt["blockers"]
    assert lane in receipt["claim_scope"]
    assert value["cohort_id"] in receipt["claim_scope"]
    assert value["candidate"]["run"]["environment_sha256"] in receipt["claim_scope"]
    assert "No comparative performance or quality conclusion" in receipt["claim"]


@pytest.mark.parametrize("field", [
    "input_manifest_sha256", "work_contract_sha256", "environment_sha256", "profile", "budget",
])
def test_comparison_rejects_different_work_input_environment_profile_or_budget(field):
    value = manifest()
    value["comparator"]["run"][field] = {
        "profile": "warm-parse-cache",
        "budget": {"wall_time_ms": 1000, "process_tree_memory_bytes": 1, "request_limit": 0},
    }.get(field, "0" * 64)
    with pytest.raises(ValidationError, match="comparison_run_contract_mismatch"):
        comparison.comparison_preflight(value)


def test_missing_metric_support_is_disclosed_without_dropping_the_comparator():
    value = manifest()
    value["comparator"]["reported_metrics"].remove("request_method_accuracy")
    receipt = comparison.comparison_preflight(value)
    assert receipt["claim_status"] == "UNSUPPORTED"
    assert receipt["unsupported_metrics"] == {
        "candidate": [], "comparator": ["request_method_accuracy"],
    }
    assert "GerbenJavado/LinkFinder@synthetic-comparator" in receipt["claim_scope"]
    assert receipt["quality_status"] == "NOT_ASSESSED"


@pytest.mark.parametrize("verification", ["enabled", "not_applicable"])
def test_static_secret_lane_rejects_live_or_unspecified_verification(verification):
    value = lane_manifest("B-SECRET")
    value["comparator"]["credential_verification"] = verification
    with pytest.raises(ValidationError):
        comparison.comparison_preflight(value)


def test_katana_standard_and_headless_are_separate_contracts():
    value = lane_manifest("B-COLLECT")
    value["comparator"]["mode"] = "collection-standard"
    with pytest.raises(ValidationError, match="comparison_tool_mode_mismatch"):
        comparison.comparison_preflight(value)
    value["candidate"]["mode"] = "collection-standard"
    with pytest.raises(ValidationError, match="collection_profile_mode_mismatch"):
        comparison.comparison_preflight(value)
    for side in (value["candidate"], value["comparator"]):
        side["run"]["profile"] = "cold-application"
    assert comparison.comparison_preflight(value)["claim_status"] == "INCONCLUSIVE"


def test_static_and_loopback_lanes_cannot_silently_share_network_contracts():
    value = manifest()
    value["allowed_trace_sha256"] = "0" * 64
    with pytest.raises(ValidationError, match="local_lane_must_not_allow_network_trace"):
        comparison.comparison_preflight(value)
    value = lane_manifest("B-COLLECT")
    value["allowed_trace_sha256"] = None
    with pytest.raises(ValidationError, match="loopback_lane_requires_trace_and_request_budget"):
        comparison.comparison_preflight(value)


def test_jsfinder_repository_is_the_explicit_threezh1_implementation():
    value = manifest()
    value["comparator"].update(tool="jsfinder", repository="other/JSFinder")
    with pytest.raises(ValidationError, match="tool_repository_identity_mismatch"):
        comparison.comparison_preflight(value)


def test_independence_declarations_do_not_attest_label_truth_or_support():
    value = manifest()
    value.update(evidence_kind="declared", label_population="independent_declared")
    with pytest.raises(ValidationError, match="independent_label_declaration_requires_review_reference"):
        comparison.comparison_preflight(value)
    value["independence_review_sha256"] = "0" * 64
    receipt = comparison.comparison_preflight(value)
    assert receipt["claim_status"] == "INCONCLUSIVE"
    assert "LABEL_INDEPENDENCE_NOT_ATTESTED" in receipt["blockers"]
    assert receipt["quality_status"] == "NOT_ASSESSED"


@pytest.mark.parametrize("field", ["execution_authorized", "quality_pass", "superiority_claim"])
def test_manifest_cannot_supply_approval_or_measurement_results(field):
    value = manifest()
    value[field] = True
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        comparison.comparison_preflight(value)


def test_adapter_revision_and_fixture_references_are_required_and_bound():
    value = manifest()
    original = comparison.comparison_preflight(value)["manifest_sha256"]
    value["comparator"]["output_adapter"]["revision"] = "synthetic-output-v2"
    assert comparison.comparison_preflight(value)["manifest_sha256"] != original
    del value["comparator"]["output_adapter"]["synthetic_fixture_manifest_sha256"]
    with pytest.raises(ValidationError):
        comparison.comparison_preflight(value)


def test_canonical_manifest_is_immutable_and_reproducible():
    value = manifest()
    bound = comparison.ToolComparisonManifestV1.model_validate(value)
    canonical = comparison.canonical_manifest_bytes(bound)
    value["candidate"]["reported_metrics"].clear()
    assert comparison.canonical_manifest_bytes(bound) == canonical
    assert comparison.comparison_preflight(bound)["manifest_sha256"] == hashlib.sha256(canonical).hexdigest()
    with pytest.raises(ValidationError):
        bound.candidate.run.profile = "warm-parse-cache"
    reordered = dict(reversed(list(manifest().items())))
    assert comparison.canonical_manifest_bytes(
        comparison.ToolComparisonManifestV1.model_validate(reordered),
    ) == canonical


@pytest.mark.parametrize("kind", ["duplicate", "oversized"])
def test_loader_rejects_ambiguous_or_oversized_documents(tmp_path, kind):
    path = tmp_path / "manifest.json"
    data = b'{"lane":"B-URL","lane":"B-SECRET"}' if kind == "duplicate" else (
        b" " * (comparison.MAX_MANIFEST_BYTES + 1)
    )
    path.write_bytes(data)
    with pytest.raises(ValueError):
        comparison.load_comparison_manifest(path)


def test_cli_outputs_only_preflight_or_schema_and_hides_invalid_values(tmp_path, capsys):
    assert main(["--manifest", str(EXAMPLE)]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["claim_status"] == "INCONCLUSIVE"
    assert receipt["execution_authorized"] is False
    assert main(["--schema"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["additionalProperties"] is False
    invalid = copy.deepcopy(manifest())
    invalid["source_content"] = "PRIVATE_CANARY_MUST_NOT_APPEAR"
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(invalid), encoding="utf-8")
    with pytest.raises(SystemExit) as caught:
        main(["--manifest", str(path)])
    assert caught.value.code == 2
    output = capsys.readouterr()
    assert "PRIVATE_CANARY_MUST_NOT_APPEAR" not in output.out + output.err
