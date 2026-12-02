"""Paired, source-group bootstrap of supplied offline comparison observations.

Numeric decisions describe the inspected artifacts only. Execution provenance,
label independence and required feature support remain separate claim gates.
"""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from fractions import Fraction
from typing import TYPE_CHECKING, Annotated, Literal, TypedDict, TypeVar, cast

from pydantic import Field, StrictStr

from bundleInspector.validation.tool_comparison import (
    ComparisonBudgetV1,
    NonnegativeInt,
    _ClosedModel,
)

if TYPE_CHECKING:
    from bundleInspector.validation.tool_comparison_evidence import SampleProtocolV1

ComparisonSide = Literal["candidate", "comparator"]
_SIDES: tuple[ComparisonSide, ...] = ("candidate", "comparator")
_NumberT = TypeVar("_NumberT", int, float, Fraction)


class _ObservationOptional(TypedDict, total=False):
    status: str


class ComparisonObservation(_ObservationOptional):
    wall_time_ms: int | None
    wall_time_censored: bool
    process_tree_memory_peak_bytes: int | None
    process_tree_sampling_complete: bool


class _RowOptional(TypedDict, total=False):
    phase: Literal["measured", "warmup"]
    execution_order: Literal["candidate-first", "comparator-first"] | None
    reason_code: str | None
    adapter_status: str
    output_sha256: str | None


class ComparisonRow(_RowOptional):
    pair_id: str
    sample_id: str
    group_id: str
    side: ComparisonSide
    status: str
    quality: dict | None
    observation: ComparisonObservation | None


class _OpportunityOptional(TypedDict, total=False):
    lane_metrics: dict[str, dict[str, int]]


class ComparisonOpportunities(_OpportunityOptional):
    positive_opportunities: int
    negative_opportunities: int


class _BootstrapOptional(TypedDict, total=False):
    differences: list[int]
    ratios: list[float]
    candidate: list[int]
    comparator: list[int]


class _BootstrapGroup(_BootstrapOptional):
    contracts: dict[str, dict[ComparisonSide, list[int]]]


class _BootstrapIntervals(TypedDict, total=False):
    wall_time_difference_ms: list[float] | None
    paired_speedup: list[float] | None
    precision_difference: list[Fraction] | None
    recall_difference: list[Fraction] | None
    contract_metrics: dict[str, list[Fraction] | None]


class _Population(TypedDict):
    positive_opportunities: int
    negative_opportunities: int
    groups: set[str]


class _Summary(TypedDict):
    count: int
    median: float
    p95: float
    maximum: float
    cv: float | None

CollectionCoverageMetric = Literal["discovery_coverage", "asset_coverage", "late_script_coverage"]
# Decimal strings make the frozen margin exact, without JSON float rounding.
NoninferiorityMargin = Annotated[StrictStr, Field(pattern=r"^(?:0(?:\.[0-9]{1,6})?|1(?:\.0{1,6})?)$")]
COLLECTION_COVERAGE_METRICS = ("discovery_coverage", "asset_coverage", "late_script_coverage")


class ComparisonStatisticsProtocolV1(_ClosedModel):
    schema_revision: Literal["comparison-statistics-protocol-v1"]
    seed: NonnegativeInt
    bootstrap_repetitions: Literal[10_000] = 10_000
    bootstrap_algorithm: Literal["python-mt19937-randrange-v1"] = "python-mt19937-randrange-v1"
    resampling_unit: Literal["source-group"] = "source-group"
    percentile_method: Literal["nearest-rank"] = "nearest-rank"
    cv_method: Literal["population-standard-deviation-over-mean"] = "population-standard-deviation-over-mean"
    execution_order_algorithm: Literal["sha256-balanced-ab-ba-v1"] = "sha256-balanced-ab-ba-v1"
    collection_noninferiority_margins: dict[CollectionCoverageMetric, NoninferiorityMargin] | None = None


def scheduled_execution_orders(pair_ids: Iterable[str], seed: int) -> dict[str, str]:
    """Freeze balanced AB/BA assignments independently within each sample phase."""
    ranked = sorted(pair_ids, key=lambda value: (
        hashlib.sha256(f"comparison-order-v1:{seed}:{value}".encode("ascii")).digest(), value,
    ))
    split = (len(ranked) + 1) // 2
    return {value: "candidate-first" if index < split else "comparator-first"
            for index, value in enumerate(ranked)}


def _nearest_rank(values: Sequence[_NumberT], quantile: float) -> _NumberT:
    return sorted(values)[max(0, math.ceil(len(values) * quantile) - 1)]


def _summary(values: Sequence[int | float]) -> _Summary:
    mean = statistics.fmean(values)
    return {
        "count": len(values), "median": statistics.median(values),
        "p95": _nearest_rank(values, 0.95), "maximum": max(values),
        "cv": statistics.pstdev(values) / mean if mean else None,
    }


def _rates(counts: Sequence[int]) -> tuple[Fraction | None, Fraction | None]:
    true, false, missed = counts
    return (Fraction(true, true + false) if true + false else None,
            Fraction(true, true + missed) if true + missed else None)


def _exact_median(values: Sequence[int]) -> Fraction:
    ordered = sorted(values)
    midpoint = len(ordered) // 2
    return (Fraction(ordered[midpoint]) if len(ordered) % 2
            else Fraction(ordered[midpoint - 1] + ordered[midpoint], 2))


def _public_rates(counts: Sequence[int]) -> dict[str, float | None]:
    return {name: float(value) if value is not None else None
            for name, value in zip(("precision", "recall"), _rates(counts), strict=True)}


def _sum_counts(groups: Sequence[_BootstrapGroup], side: ComparisonSide) -> tuple[int, ...]:
    return tuple(sum(group[side][index] for group in groups) for index in range(3))


def _interval(values: Sequence[_NumberT | None]) -> list[_NumberT] | None:
    if any(value is None for value in values):
        return None
    present = cast(Sequence[_NumberT], values)
    return [_nearest_rank(present, 0.025), _nearest_rank(present, 0.975)]


def _paired_group_bootstrap(
    groups: Sequence[_BootstrapGroup], protocol: ComparisonStatisticsProtocolV1, *,
    timing: bool, quality: bool, contract_metrics: Collection[str] = (),
) -> _BootstrapIntervals:
    randomizer = random.Random(protocol.seed)
    differences: list[float] = []
    ratios: list[float] = []
    precision: list[Fraction | None] = []
    recall: list[Fraction | None] = []
    contracts: dict[str, list[Fraction | None]] = {name: [] for name in contract_metrics}
    for _ in range(protocol.bootstrap_repetitions):
        # Both sides and every repeat in a dependency/source group move together.
        sample = [groups[randomizer.randrange(len(groups))] for _ in groups]
        if timing:
            differences.append(statistics.median(
                difference for group in sample for difference in group["differences"]
            ))
            ratios.append(statistics.median(ratio for group in sample for ratio in group["ratios"]))
        if quality:
            candidate = _rates(_sum_counts(sample, "candidate"))
            comparator = _rates(_sum_counts(sample, "comparator"))
            for index, target in enumerate((precision, recall)):
                left, right = candidate[index], comparator[index]
                target.append(left - right if left is not None and right is not None else None)
        for name, target in contracts.items():
            rates = []
            for side in _SIDES:
                correct = sum(group["contracts"][name][side][0] for group in sample)
                opportunities = sum(group["contracts"][name][side][1] for group in sample)
                rates.append(Fraction(correct, opportunities) if opportunities else None)
            left, right = rates
            target.append(left - right if left is not None and right is not None else None)
    return {
        "wall_time_difference_ms": _interval(differences) if timing else None,
        "paired_speedup": _interval(ratios) if timing else None,
        "precision_difference": _interval(precision) if quality else None,
        "recall_difference": _interval(recall) if quality else None,
        "contract_metrics": {name: _interval(values) for name, values in contracts.items()},
    }


def _rate_decision(interval: Sequence[Fraction] | None, margin: Fraction | None) -> str:
    if interval is None or margin is None:
        return "INCONCLUSIVE"
    if interval[1] < -margin:
        return "INFERIOR"
    return "NONINFERIOR" if interval[0] >= -margin else "INCONCLUSIVE"


def _lane_rate_statistics(
    protocol: SampleProtocolV1, rows: Sequence[ComparisonRow], *, quality_complete: bool,
    populations: dict[str, dict[str, int]] | None = None,
) -> tuple[dict, set[str]]:
    """Resample provider or collection counts without renaming their estimands."""
    lane = protocol.lane
    if lane not in {"B-SECRET", "B-COLLECT"}:
        return {}, set()
    settings = protocol.statistics
    if settings is None:
        raise ValueError("comparison_statistics_protocol_missing")
    measured_ids = {pair.pair_id for pair in protocol.pairs if pair.phase == "measured"}
    samples: dict[tuple[str, ComparisonSide], ComparisonRow] = {}
    for row in rows:
        if row["pair_id"] in measured_ids:
            samples.setdefault((row["sample_id"], row["side"]), row)
    field = "provider_metrics" if lane == "B-SECRET" else "coverage_metrics"
    names = (sorted({name for row in samples.values() if row["quality"] is not None
                     for name in row["quality"].get(field, {})} | set(populations or {}))
             if lane == "B-SECRET" else list(COLLECTION_COVERAGE_METRICS))
    groups: dict[str, _BootstrapGroup] = {}
    valid = dict.fromkeys(names, quality_complete)
    totals: dict[str, _Population] = {
        name: {"positive_opportunities": 0, "negative_opportunities": 0, "groups": set()}
        for name in names
    }
    for (_sample, side), row in samples.items():
        group = groups.setdefault(row["group_id"], {"contracts": {}})
        metrics = row["quality"].get(field, {}) if row["quality"] is not None else {}
        for name in names:
            item = metrics.get(name)
            if item is None:
                # An absent provider in both sides of a sample is outside that
                # provider's population, while a missing coverage metric is unknown.
                other = samples.get((_sample, "comparator" if side == "candidate" else "candidate"))
                other_metrics = (other["quality"].get(field, {})
                                 if other is not None and other["quality"] is not None else {})
                if lane == "B-COLLECT" or name in other_metrics:
                    valid[name] = False
                continue
            zero_opportunities = (lane == "B-COLLECT" and item.get("supported") is True
                                  and item.get("status") == "UNSUPPORTED" and item["opportunities"] == 0
                                  and item.get("unadjudicated_opportunities", 0) == 0)
            if item.get("status") not in {None, "ASSESSED"} and not zero_opportunities:
                valid[name] = False
            if lane == "B-SECRET":
                true, false, missed = (item[key] for key in ("true_positives", "false_positives", "false_negatives"))
                rates = {name + ":precision": (true, true + false), name + ":recall": (true, true + missed)}
                positive = item["positive_opportunities"]
                negative = item["negative_opportunities"]
            else:
                rates = {name: (0 if zero_opportunities else item["covered"], item["opportunities"])}
                positive, negative = item["opportunities"], 0
            for metric, values in rates.items():
                counts = group["contracts"].setdefault(metric, {"candidate": [0, 0], "comparator": [0, 0]})
                for index, count in enumerate(values):
                    if count is None:
                        valid[name] = False
                    else:
                        counts[side][index] += count
            if side == "candidate":
                totals[name]["positive_opportunities"] += positive
                totals[name]["negative_opportunities"] += negative
                if positive or negative:
                    totals[name]["groups"].add(row["group_id"])
    if populations is not None:
        for name in names:
            declared = populations.get(name, {})
            if any(totals[name][key] < declared.get(key, 0)
                   for key in ("positive_opportunities", "negative_opportunities")):
                valid[name] = False
    metric_names = [metric for name in names if valid[name]
                    for metric in ((name + ":precision", name + ":recall") if lane == "B-SECRET" else (name,))]
    for group in groups.values():
        for metric in metric_names:
            group["contracts"].setdefault(metric, {"candidate": [0, 0], "comparator": [0, 0]})
    ordered = [groups[name] for name in sorted(groups)]
    intervals = (_paired_group_bootstrap(ordered, settings, timing=False, quality=False,
                                        contract_metrics=metric_names)["contract_metrics"]
                 if ordered and metric_names else {})
    results, blockers = {}, set()
    if not names:
        blockers.add("PROVIDER_QUALITY_MISSING")
    for name in names:
        total = totals[name]
        groups_count = len(total["groups"])
        population = {
            "positive_opportunities": total["positive_opportunities"],
            "negative_opportunities": total["negative_opportunities"],
        }
        if populations is not None:
            # Ingestion supplies unique oracle identities. Repeated source bytes
            # under multiple sample names cannot inflate minimum sample support.
            declared = populations.get(name, {})
            groups_count = declared.get("source_groups", 0)
            population = {key: declared.get(key, 0)
                          for key in ("positive_opportunities", "negative_opportunities")}
        sufficient = groups_count >= 30 and population["positive_opportunities"] >= 200
        if lane == "B-SECRET":
            sufficient &= population["negative_opportunities"] >= 600
        if not sufficient:
            blockers.add("INSUFFICIENT_PROVIDER_DATA" if lane == "B-SECRET" else "INSUFFICIENT_COLLECTION_METRIC_DATA")
        result: dict[str, object] = {
            "status": "ASSESSED" if valid[name] and sufficient else
            "INSUFFICIENT_DATA" if valid[name] else "UNSUPPORTED_OR_INCOMPLETE",
            "source_groups": groups_count, **population,
        }
        decisions = []
        metrics = ("precision", "recall") if lane == "B-SECRET" else (name,)
        for metric in metrics:
            key = name + ":" + metric if lane == "B-SECRET" else name
            margin = (Fraction(5, 1000) if metric == "precision" else Fraction(1, 100)) if lane == "B-SECRET" else (
                Fraction(settings.collection_noninferiority_margins[cast(CollectionCoverageMetric, name)])
                if settings.collection_noninferiority_margins is not None
                and name in settings.collection_noninferiority_margins else None
            )
            if margin is None:
                blockers.add("QUALITY_CRITERIA_NOT_FROZEN")
            interval = intervals.get(key)
            points: dict[str, float | None] = {}
            for side in _SIDES:
                numerator = sum(group["contracts"].get(key, {}).get(side, [0, 0])[0] for group in ordered)
                denominator = sum(group["contracts"].get(key, {}).get(side, [0, 0])[1] for group in ordered)
                points[side] = numerator / denominator if valid[name] and denominator else None
            assessment = {
                **points, "candidate_minus_comparator_95_ci": [float(value) for value in interval] if interval else None,
                "noninferiority_margin": -float(margin) if margin is not None else None,
                "decision": _rate_decision(interval, margin),
            }
            if interval is None:
                blockers.add("PROVIDER_QUALITY_INCOMPLETE_OR_UNDEFINED" if lane == "B-SECRET"
                             else "COLLECTION_QUALITY_INCOMPLETE_OR_UNDEFINED")
            decisions.append(assessment["decision"])
            if lane == "B-SECRET":
                result[metric] = assessment
            else:
                result.update(assessment)
        result["decision"] = ("INFERIOR" if "INFERIOR" in decisions else
                              "NONINFERIOR" if all(item == "NONINFERIOR" for item in decisions)
                              else "INCONCLUSIVE")
        results[name] = result
    return results, blockers


def assess_comparison_statistics(
    protocol: SampleProtocolV1, rows: Sequence[ComparisonRow], *, opportunities: ComparisonOpportunities,
    shared_source_groups: bool, budget: ComparisonBudgetV1, repeated_source_samples: bool = False,
) -> dict:
    """Use all planned pairs, never silently dropping failed or censored attempts."""
    settings = protocol.statistics
    result: dict = {
        "schema_revision": "comparison-statistics-v1", "scope": "SUPPLIED_ARTIFACTS_ONLY",
        "status": "NOT_ASSESSED", "blockers": [], "protocol": None,
        "wall_time": None, "process_tree_memory": None, "quality": None,
        "contract_metrics": {}, "provider_metrics": {}, "collection_metrics": {},
        "censored_speedup_lower_bounds": [],
    }
    if settings is None:
        result["blockers"] = ["STATISTICAL_PROTOCOL_MISSING"]
        return result
    result["protocol"] = settings.model_dump(mode="json")
    by_pair: defaultdict[str, dict[ComparisonSide, ComparisonRow]] = defaultdict(dict)
    for row in rows:
        by_pair[row["pair_id"]][row["side"]] = row
    measured = [pair for pair in protocol.pairs if pair.phase == "measured"]
    warmup = [pair for pair in protocol.pairs if pair.phase == "warmup"]
    blockers = set()
    for phase_pairs in (warmup, measured):
        expected = scheduled_execution_orders((pair.pair_id for pair in phase_pairs), settings.seed)
        if any(pair.execution_order != expected[pair.pair_id] for pair in phase_pairs):
            blockers.add("EXECUTION_ORDER_PROTOCOL_MISMATCH")
    if len(measured) < 30:
        blockers.add("INSUFFICIENT_MEASURED_PAIRS")
    if len(warmup) != 2:
        blockers.add("WARMUP_PAIR_COUNT_MISMATCH")
    # Every planned attempt binds the same resource budget. Warmups stay out
    # of estimators, but their known overages cannot disappear with them.
    for pair in protocol.pairs:
        for row in by_pair[pair.pair_id].values():
            observation = row["observation"]
            if observation is None:
                continue
            if (row["status"] == "completed" and observation["wall_time_ms"] is not None
                    and observation["wall_time_ms"] > budget.wall_time_ms):
                blockers.add("COMPLETED_ATTEMPT_EXCEEDS_TIME_BUDGET")
            peak = observation["process_tree_memory_peak_bytes"]
            if peak is not None and peak > budget.process_tree_memory_bytes:
                # An incomplete sample may understate the peak; an observed
                # value already above the ceiling still establishes a breach.
                blockers.add("PROCESS_TREE_MEMORY_BUDGET_EXCEEDED")
    for pair in warmup:
        for row in by_pair[pair.pair_id].values():
            observation = row["observation"]
            if row["status"] != "completed":
                blockers.add("WARMUP_NOT_COMPLETED")
            if (observation is None or observation["wall_time_censored"]
                    or observation["wall_time_ms"] is None or observation["wall_time_ms"] <= 0):
                blockers.add("WARMUP_OBSERVATIONS_MISSING_OR_CENSORED")
    classification = protocol.lane in {"B-URL", "B-SECRET"}
    contract_metrics = ({"source_location_accuracy", "request_method_accuracy", "request_parameter_accuracy"}
                        if protocol.lane == "B-URL" else set())
    groups: defaultdict[str, _BootstrapGroup] = defaultdict(
        lambda: {"differences": [], "ratios": [], "candidate": [0, 0, 0],
                 "comparator": [0, 0, 0], "contracts": {}},
    )
    times: dict[ComparisonSide, list[int]] = {"candidate": [], "comparator": []}
    memory: dict[ComparisonSide, list[int]] = {"candidate": [], "comparator": []}
    seen_quality: dict[tuple[str, ComparisonSide], dict] = {}
    timing_complete = memory_complete = True
    quality_complete = not repeated_source_samples
    if repeated_source_samples:
        blockers.add("SOURCE_CONTENT_REPEATED_ACROSS_SAMPLES")
    for pair in measured:
        paired = by_pair[pair.pair_id]
        group = groups[paired["candidate"]["group_id"]]
        observed = {}
        for side, row in paired.items():
            observation = row["observation"]
            complete = row["status"] == "completed"
            if not complete:
                blockers.add("MEASURED_ATTEMPTS_NOT_COMPLETED")
            timed = (complete and observation is not None
                     and not observation["wall_time_censored"]
                     and observation["wall_time_ms"] is not None and observation["wall_time_ms"] > 0)
            if timed and observation is not None and observation["wall_time_ms"] is not None:
                observed[side] = observation["wall_time_ms"]
                times[side].append(observed[side])
            else:
                timing_complete = False
            if (complete and observation is not None and observation["process_tree_sampling_complete"]
                    and observation["process_tree_memory_peak_bytes"] is not None
                    and observation["process_tree_memory_peak_bytes"] > 0):
                memory[side].append(observation["process_tree_memory_peak_bytes"])
            else:
                memory_complete = False
            quality = row["quality"]
            if (not complete or quality is None or quality["unadjudicated_candidates"]
                    or quality["unsupported_semantics"]):
                quality_complete = False
                contract_metrics.clear()
            else:
                metrics = quality.get("contract_metrics", {})
                contract_metrics.intersection_update(
                    name for name, item in metrics.items() if item["status"] == "ASSESSED"
                )
                identity = row["sample_id"], side
                if identity in seen_quality:
                    if quality != seen_quality[identity]:
                        quality_complete = False
                        blockers.add("QUALITY_REPEAT_DIVERGENCE")
                else:
                    seen_quality[identity] = quality
                    if classification:
                        for index, field in enumerate(("true_positives", "false_positives", "false_negatives")):
                            group[side][index] += quality[field]
                    for name, metric in metrics.items():
                        counts = group["contracts"].setdefault(name, {"candidate": [0, 0], "comparator": [0, 0]})
                        counts[side][0] += metric["correct"]
                        counts[side][1] += metric["opportunities"]
        if len(observed) == 2:
            group["differences"].append(observed["candidate"] - observed["comparator"])
            group["ratios"].append(observed["comparator"] / observed["candidate"])
        else:
            other = paired["comparator"]["observation"]
            if ("candidate" in observed and paired["comparator"]["status"] in {"timeout", "censored"}
                    and other is not None and other["wall_time_censored"]
                    and other["wall_time_ms"] is not None and other["wall_time_ms"] > 0):
                result["censored_speedup_lower_bounds"].append({
                    "pair_id": pair.pair_id, "strict_lower_bound": other["wall_time_ms"] / observed["candidate"],
                })
    result["samples"] = {"measured_pairs": len(measured), "warmup_pairs": len(warmup),
                         "source_groups": len(groups), **opportunities}
    if len(groups) < 30:
        blockers.add("INSUFFICIENT_SOURCE_GROUPS")
    if classification and opportunities["positive_opportunities"] < 200:
        blockers.add("INSUFFICIENT_POSITIVE_OPPORTUNITIES")
    if classification and opportunities["negative_opportunities"] < 600:
        blockers.add("INSUFFICIENT_NEGATIVE_OPPORTUNITIES")
    if shared_source_groups:
        blockers.add("SOURCE_CONTENT_CROSSES_GROUPS")
    if not timing_complete or not measured:
        blockers.add("PAIRED_TIMING_INCOMPLETE_OR_CENSORED")
    if not quality_complete or not measured:
        blockers.add("PAIRED_QUALITY_INCOMPLETE_OR_UNSUPPORTED")
    if not memory_complete or not measured:
        blockers.add("PROCESS_TREE_MEMORY_INCOMPLETE")
    else:
        result["process_tree_memory"] = {side: _summary(values) for side, values in memory.items()}
    ordered_groups = [groups[name] for name in sorted(groups)]
    intervals = _paired_group_bootstrap(
        ordered_groups, settings, timing=timing_complete and bool(measured),
        quality=quality_complete and bool(measured) and classification,
        contract_metrics=sorted(contract_metrics) if quality_complete else (),
    ) if ordered_groups and (timing_complete or quality_complete) else {}
    if timing_complete and measured:
        summaries = {side: _summary(values) for side, values in times.items()}
        difference = intervals["wall_time_difference_ms"]
        if difference is None:
            raise ValueError("completed_timing_interval_missing")
        reduction = 1 - summaries["candidate"]["median"] / summaries["comparator"]["median"]
        twenty_percent_faster = 5 * _exact_median(times["candidate"]) <= 4 * _exact_median(times["comparator"])
        result["wall_time"] = {
            **summaries, "median_reduction_fraction": reduction,
            "median_paired_speedup": statistics.median(value for group in ordered_groups for value in group["ratios"]),
            "paired_speedup_95_ci": intervals["paired_speedup"],
            "candidate_minus_comparator_ms_95_ci": difference,
            "decision": ("INFERIOR" if difference[0] > 0 else
                         "SUPERIOR" if difference[1] < 0 and twenty_percent_faster else
                         "NONINFERIOR" if difference[1] <= 0 else "INCONCLUSIVE"),
        }
        if any(summary["cv"] is not None and summary["cv"] > 0.25 for summary in summaries.values()):
            blockers.add("INVALID_ENVIRONMENT")
    if quality_complete and measured and classification:
        precision, recall = intervals["precision_difference"], intervals["recall_difference"]
        quality_decision = "INCONCLUSIVE"
        if precision is None or recall is None:
            blockers.add("QUALITY_RATE_DENOMINATOR_UNDEFINED")
        elif precision[1] < Fraction(-5, 1000) or recall[1] < Fraction(-1, 100):
            quality_decision = "INFERIOR"
        elif precision[0] >= Fraction(-5, 1000) and recall[0] >= Fraction(-1, 100):
            quality_decision = "NONINFERIOR"
        result["quality"] = {
            "estimator": "pooled-counts-within-resampled-groups-repeats-counted-once",
            "candidate": _public_rates(_sum_counts(ordered_groups, "candidate")),
            "comparator": _public_rates(_sum_counts(ordered_groups, "comparator")),
            "precision_difference_95_ci": [float(value) for value in precision] if precision is not None else None,
            "recall_difference_95_ci": [float(value) for value in recall] if recall is not None else None,
            "precision_noninferiority_margin": -0.005, "recall_noninferiority_margin": -0.01,
            "decision": quality_decision,
        }
        for name, interval in intervals["contract_metrics"].items():
            result["contract_metrics"][name] = {
                "candidate_minus_comparator_accuracy_95_ci": [float(value) for value in interval] if interval else None,
                "noninferiority_margin": 0,
                "decision": ("INCONCLUSIVE" if interval is None else
                             "INFERIOR" if interval[1] < 0 else
                             "NONINFERIOR" if interval[0] >= 0 else "INCONCLUSIVE"),
            }
    if protocol.lane in {"B-SECRET", "B-COLLECT"}:
        lane_result, lane_blockers = _lane_rate_statistics(
            protocol, rows, quality_complete=quality_complete, populations=opportunities.get("lane_metrics"),
        )
        blockers.update(lane_blockers)
        result["provider_metrics" if protocol.lane == "B-SECRET" else "collection_metrics"] = lane_result
        if protocol.lane == "B-COLLECT":
            decisions = [item["decision"] for item in lane_result.values()]
            result["quality"] = {
                "metric_family": "collection-coverage",
                "decision": ("INFERIOR" if "INFERIOR" in decisions else
                             "NONINFERIOR" if decisions and all(item == "NONINFERIOR" for item in decisions)
                             else "INCONCLUSIVE"),
            }
    if "INVALID_ENVIRONMENT" in blockers:
        result["status"] = "INVALID_ENVIRONMENT"
    elif any(item.startswith("INSUFFICIENT_") for item in blockers):
        result["status"] = "INSUFFICIENT_DATA"
    elif blockers:
        result["status"] = "INCONCLUSIVE"
    elif (result["quality"]["decision"] == "INFERIOR" or result["wall_time"]["decision"] == "INFERIOR"
          or any(item["decision"] == "INFERIOR" for item in result["contract_metrics"].values())
          or any(item["decision"] == "INFERIOR" for item in result["provider_metrics"].values())):
        result["status"] = "INFERIOR"
    elif (any(item["decision"] == "INCONCLUSIVE" for item in result["contract_metrics"].values())
          or any(item["decision"] == "INCONCLUSIVE" for item in result["provider_metrics"].values())):
        result["status"] = "INCONCLUSIVE"
    elif result["quality"]["decision"] == "NONINFERIOR":
        result["status"] = result["wall_time"]["decision"]
    else:
        result["status"] = "INCONCLUSIVE"
    result["blockers"] = sorted(blockers)
    return result
