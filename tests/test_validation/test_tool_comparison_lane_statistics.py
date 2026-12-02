"""Provider regressions and collection criteria cannot hide behind pooled scores."""

import json

import pytest
from pydantic import ValidationError

from bundleInspector.validation import tool_comparison_statistics as stats
from tests.test_validation.test_tool_comparison_statistics import _assess, _samples


def _lane_samples(lane, *, repeats=1, groups=30, margins=None):
    protocol, rows = _samples(repeats=repeats, groups=groups)
    settings = protocol.statistics.model_dump(mode="json")
    settings["collection_noninferiority_margins"] = margins
    protocol = protocol.model_copy(update={
        "lane": lane, "statistics": stats.ComparisonStatisticsProtocolV1.model_validate(settings),
    })
    for row in rows:
        quality = row["quality"]
        if lane == "B-SECRET":
            quality["provider_metrics"] = {
                "aws": {"true_positives": 7, "false_positives": 0, "false_negatives": 0,
                        "positive_opportunities": 7, "negative_opportunities": 20, "status": "ASSESSED"},
            }
        else:
            for field in ("true_positives", "false_positives", "false_negatives"):
                quality.pop(field)
            quality["coverage_metrics"] = {
                metric: {"covered": 7, "opportunities": 7, "status": "ASSESSED"}
                for metric in stats.COLLECTION_COVERAGE_METRICS
            }
    return protocol, rows


def test_provider_regression_overrules_improving_aggregate_and_faster_time():
    protocol, rows = _lane_samples("B-SECRET")
    for row in rows:
        candidate = row["side"] == "candidate"
        quality = row["quality"]
        quality["provider_metrics"]["aws"].update(true_positives=6 if candidate else 7,
                                                  false_negatives=int(candidate))
        quality["provider_metrics"]["github"] = {
            "true_positives": 700 if candidate else 600, "false_positives": 0,
            "false_negatives": 0 if candidate else 100, "positive_opportunities": 700,
            "negative_opportunities": 20, "status": "ASSESSED",
        }
        quality.update(true_positives=706 if candidate else 607, false_negatives=1 if candidate else 100)
    result = _assess(protocol, rows)
    assert result["quality"]["decision"] == "NONINFERIOR"
    assert result["wall_time"]["decision"] == "SUPERIOR"
    assert result["provider_metrics"]["aws"]["recall"]["candidate_minus_comparator_95_ci"] == [-1 / 7, -1 / 7]
    assert result["provider_metrics"]["aws"]["decision"] == result["status"] == "INFERIOR"
    assert result["provider_metrics"]["github"]["decision"] == "NONINFERIOR"


def test_provider_population_counts_and_group_resampling_do_not_multiply_repeats():
    first = _assess(*_lane_samples("B-SECRET"))
    repeated = _assess(*_lane_samples("B-SECRET", repeats=2))
    assert first["provider_metrics"] == repeated["provider_metrics"]
    provider = first["provider_metrics"]["aws"]
    assert provider["source_groups"] == 30
    assert provider["positive_opportunities"] == 210 and provider["negative_opportunities"] == 600
    assert provider["decision"] == "NONINFERIOR"


def test_rare_provider_stays_insufficient_even_with_enough_aggregate_data():
    protocol, rows = _lane_samples("B-SECRET")
    for row in rows:
        if int(row["sample_id"].removeprefix("sample-")) >= 10:
            row["quality"]["provider_metrics"] = {}
    result = _assess(protocol, rows)
    assert result["provider_metrics"]["aws"]["status"] == "INSUFFICIENT_DATA"
    assert "INSUFFICIENT_PROVIDER_DATA" in result["blockers"]
    assert result["status"] == "INSUFFICIENT_DATA"


def test_unique_oracle_populations_override_repeated_source_sample_names():
    result = _assess(*_lane_samples("B-SECRET"), opportunities={
        "positive_opportunities": 210, "negative_opportunities": 600,
        "lane_metrics": {"aws": {"source_groups": 1, "positive_opportunities": 7,
                                  "negative_opportunities": 20}},
    })
    provider = result["provider_metrics"]["aws"]
    assert provider["source_groups"] == 1 and provider["positive_opportunities"] == 7
    assert provider["status"] == "INSUFFICIENT_DATA"


def test_oracle_only_provider_is_reported_as_incomplete_instead_of_disappearing():
    result = _assess(*_lane_samples("B-SECRET"), opportunities={
        "positive_opportunities": 420, "negative_opportunities": 1200,
        "lane_metrics": {name: {"source_groups": 30, "positive_opportunities": 210,
                                "negative_opportunities": 600} for name in ("aws", "github")},
    })
    missing = result["provider_metrics"]["github"]
    assert missing["status"] == "UNSUPPORTED_OR_INCOMPLETE"
    assert missing["precision"]["candidate_minus_comparator_95_ci"] is None
    assert result["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("lane", ["B-URL", "B-SECRET", "B-COLLECT"])
def test_source_aliases_cannot_weight_quality_intervals_even_with_unique_population_support(lane):
    protocol, rows = (_samples() if lane == "B-URL" else
                      _lane_samples(lane, margins=dict.fromkeys(stats.COLLECTION_COVERAGE_METRICS, "0")))
    result = _assess(protocol, rows, repeated_source_samples=True)
    assert "SOURCE_CONTENT_REPEATED_ACROSS_SAMPLES" in result["blockers"]
    assert result["wall_time"]["decision"] == "SUPERIOR" and result["status"] == "INCONCLUSIVE"
    if lane == "B-SECRET":
        assert result["provider_metrics"]["aws"]["recall"]["candidate_minus_comparator_95_ci"] is None
    elif lane == "B-COLLECT":
        assert all(item["candidate_minus_comparator_95_ci"] is None for item in result["collection_metrics"].values())
    else:
        assert result["quality"] is None


def test_collection_intervals_are_reported_without_inventing_a_noninferiority_margin():
    result = _assess(*_lane_samples("B-COLLECT"))
    assert result["quality"]["metric_family"] == "collection-coverage"
    assert "precision_difference_95_ci" not in result["quality"]
    for metric in result["collection_metrics"].values():
        assert metric["candidate_minus_comparator_95_ci"] == [0, 0]
        assert metric["noninferiority_margin"] is None and metric["decision"] == "INCONCLUSIVE"
    assert "QUALITY_CRITERIA_NOT_FROZEN" in result["blockers"]
    assert result["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("regressed", [False, True])
def test_frozen_collection_margins_gate_each_coverage_metric(regressed):
    margins = dict.fromkeys(stats.COLLECTION_COVERAGE_METRICS, "0")
    protocol, rows = _lane_samples("B-COLLECT", margins=margins)
    for row in rows:
        if regressed and row["side"] == "candidate":
            row["quality"]["coverage_metrics"]["late_script_coverage"]["covered"] = 6
    result = _assess(protocol, rows)
    assert result["collection_metrics"]["discovery_coverage"]["decision"] == "NONINFERIOR"
    assert result["collection_metrics"]["late_script_coverage"]["decision"] == ("INFERIOR" if regressed else "NONINFERIOR")
    assert result["status"] == ("INFERIOR" if regressed else "SUPERIOR")


def test_collection_margin_comparison_is_exact_at_the_frozen_decimal_boundary():
    margins = dict.fromkeys(stats.COLLECTION_COVERAGE_METRICS, "0.005")
    protocol, rows = _lane_samples("B-COLLECT", margins=margins)
    for row in rows:
        for metric in row["quality"]["coverage_metrics"].values():
            metric.update(covered=199 if row["side"] == "candidate" else 200, opportunities=200)
    result = _assess(protocol, rows)
    assert result["status"] == "SUPERIOR"
    assert all(metric["candidate_minus_comparator_95_ci"] == [-0.005, -0.005]
               for metric in result["collection_metrics"].values())
    json.dumps(result, allow_nan=False)


def test_missing_coverage_observation_does_not_become_zero_or_a_favorable_subset():
    margins = dict.fromkeys(stats.COLLECTION_COVERAGE_METRICS, "0")
    protocol, rows = _lane_samples("B-COLLECT", margins=margins)
    rows[-1]["quality"]["coverage_metrics"]["asset_coverage"].update(covered=None, status="INCOMPLETE")
    result = _assess(protocol, rows)
    assert result["collection_metrics"]["asset_coverage"]["candidate_minus_comparator_95_ci"] is None
    assert result["collection_metrics"]["asset_coverage"]["candidate"] is None
    assert result["collection_metrics"]["discovery_coverage"]["candidate_minus_comparator_95_ci"] == [0, 0]
    assert result["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("unadjudicated", [False, True])
def test_zero_opportunity_samples_are_distinct_from_unadjudicated_late_script_labels(unadjudicated):
    protocol, rows = _lane_samples("B-COLLECT", groups=60,
                                   margins=dict.fromkeys(stats.COLLECTION_COVERAGE_METRICS, "0"))
    for row in rows:
        if int(row["sample_id"].removeprefix("sample-")) >= 30:
            row["quality"]["coverage_metrics"]["late_script_coverage"].update(
                supported=True, covered=None, opportunities=0,
                status="INCOMPLETE" if unadjudicated else "UNSUPPORTED",
                unadjudicated_opportunities=7 if unadjudicated else 0,
            )
    result = _assess(protocol, rows)
    metric = result["collection_metrics"]["late_script_coverage"]
    assert metric["positive_opportunities"] == 210 and metric["source_groups"] == 30
    assert metric["candidate_minus_comparator_95_ci"] == (None if unadjudicated else [0, 0])
    assert result["status"] == ("INCONCLUSIVE" if unadjudicated else "SUPERIOR")


def test_provider_missing_from_one_side_and_repeat_divergence_block_provider_comparison():
    protocol, rows = _lane_samples("B-SECRET", repeats=2)
    rows[-1]["quality"]["provider_metrics"] = {}
    result = _assess(protocol, rows)
    assert "QUALITY_REPEAT_DIVERGENCE" in result["blockers"]
    assert result["provider_metrics"]["aws"]["precision"]["candidate_minus_comparator_95_ci"] is None
    protocol, rows = _lane_samples("B-SECRET")
    rows[-1]["quality"]["provider_metrics"] = {}
    assert _assess(protocol, rows)["provider_metrics"]["aws"]["status"] == "UNSUPPORTED_OR_INCOMPLETE"


@pytest.mark.parametrize("margins", [
    {"asset_coverage": 0.01}, {"asset_coverage": "-0.01"}, {"asset_coverage": "1.1"},
    {"asset_coverage": "nan"}, {"endpoint_recall": "0.01"},
])
def test_collection_criteria_require_explicit_bounded_exact_decimal_margins(margins):
    with pytest.raises(ValidationError):
        stats.ComparisonStatisticsProtocolV1.model_validate({
            "schema_revision": "comparison-statistics-protocol-v1", "seed": 71,
            "collection_noninferiority_margins": margins,
        })
