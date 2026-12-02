"""Bounded descriptive lane metrics from explicit, independent-oracle declarations.

These helpers do not establish label independence, execution provenance or a
comparative pass. Unknown candidates stay unadjudicated, never implicit negatives.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection
from typing import TypeVar

from pydantic import StrictBool, model_validator

from bundleInspector.validation.tool_collection_adapters import (
    AdaptedCollection,
    CollectionRecordV1,
)
from bundleInspector.validation.tool_comparison import Code, Digest, NonnegativeInt, _ClosedModel
from bundleInspector.validation.tool_secret_adapters import (
    AdaptedSecrets,
    Provider,
    SecretCandidateV1,
)

MAX_LABELS = 40_000
MAX_RECORDS = 20_000
_SECRET_UNSUPPORTED = frozenset({
    "unmapped_native_secret_provider", "native_secret_value_masked",
    "unmapped_secretfinder_provider", "secretfinder_partial_marker",
    "unmapped_trufflehog_provider", "trufflehog_multipart_value",
})
_COLLECTION_UNSUPPORTED = frozenset({
    "request_count_unobserved", "network_trace_unobserved", "response_body_bytes_unobserved",
    "native_discovery_population_unobserved", "native_response_unobserved", "collection_error_observed",
})
_SECRET_METRICS = frozenset({"provider_precision", "provider_recall", "public_config_false_positives"})
_COLLECTION_METRICS = frozenset({
    "discovery_coverage", "asset_coverage", "late_script_coverage", "collected_bytes",
})


class SecretOracleLabelV1(_ClosedModel):
    sample_id: Code
    source_sha256: Digest
    provider: Provider
    value_sha256: Digest
    is_secret: StrictBool
    public_config: StrictBool

    @model_validator(mode="after")
    def disjoint_labels(self) -> SecretOracleLabelV1:
        if self.is_secret and self.public_config:
            raise ValueError("public_config_cannot_be_a_secret_label")
        return self

    def key(self) -> tuple[str, str, str, str]:
        return self.source_sha256, self.provider, self.value_sha256, "exact"


class CollectionOracleLabelV1(_ClosedModel):
    sample_id: Code
    resource_sha256: Digest
    url_sha256: Digest
    expected_discovery: StrictBool
    is_asset: StrictBool
    is_late_script: StrictBool | None
    expected_body_bytes: NonnegativeInt | None

    @model_validator(mode="after")
    def explicit_asset_labels(self) -> CollectionOracleLabelV1:
        if self.is_asset and not self.expected_discovery:
            raise ValueError("asset_label_requires_expected_discovery")
        if self.is_late_script and not self.is_asset:
            raise ValueError("late_script_label_requires_asset")
        if not self.is_asset and self.expected_body_bytes is not None:
            raise ValueError("body_byte_label_requires_asset")
        return self

    def key(self) -> tuple[str, str]:
        return self.resource_sha256, self.url_sha256


_LabelT = TypeVar("_LabelT", SecretOracleLabelV1, CollectionOracleLabelV1)


def _labels(labels: object, model: type[_LabelT]) -> tuple[_LabelT, ...]:
    if (type(labels) is not tuple and type(labels) is not list) or len(labels) > MAX_LABELS:
        raise ValueError("lane_oracle_size_limit")
    checked = tuple(model.model_validate(label) for label in labels)
    if len({label.key() for label in checked}) != len(checked):
        raise ValueError("duplicate_lane_oracle_key")
    if len({label.sample_id for label in checked}) > 1:
        raise ValueError("lane_metric_requires_one_sample")
    return checked


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _codes(values: object, allowed: Collection[str]) -> set[str]:
    if (
        type(values) is not tuple or len(values) > len(allowed)
        or any(type(value) is not str or value not in allowed for value in values)
        or len(set(values)) != len(values)
    ):
        raise ValueError("invalid_lane_capability_codes")
    return set(values)


def assess_secret_metrics(adapted: AdaptedSecrets, labels: object) -> dict:
    """Provider TP/FP/FN and public-config FP counts, with explicit unknowns."""
    try:
        if type(adapted) is not AdaptedSecrets or type(adapted.records) is not tuple:
            raise ValueError("invalid_secret_records")
        if len(adapted.records) > MAX_RECORDS:
            raise ValueError("lane_record_limit")
        _codes(adapted.unsupported_kinds, _SECRET_UNSUPPORTED)
        capabilities = _codes(adapted.metric_capabilities, _SECRET_METRICS)
        if type(adapted.ignored_nonsecret_records) is not int or not 0 <= adapted.ignored_nonsecret_records <= MAX_RECORDS:
            raise ValueError("invalid_ignored_secret_count")
        records = tuple(SecretCandidateV1.model_validate(item) for item in adapted.records)
        labels = _labels(labels, SecretOracleLabelV1)
        keys = {item.key() for item in records}
        positive = {item.key() for item in labels if item.is_secret}
        negative = {item.key() for item in labels if not item.is_secret}
        public = {item.key() for item in labels if item.public_config}
        providers = sorted({item.provider for item in labels} | {
            item.provider for item in records if item.provider is not None
        })
        by_provider = {}
        for provider in providers:
            observed = {item.key() for item in records if item.provider == provider}
            expected = {key for key in positive if key[1] == provider}
            rejected = {key for key in negative if key[1] == provider}
            unknown_keys = observed - expected - rejected
            tp, fp, fn = len(observed & expected), len(observed & rejected), len(expected - observed)
            by_provider[provider] = {
                "status": (
                    "UNSUPPORTED" if not {"provider_precision", "provider_recall"} <= capabilities
                    else "INCOMPLETE" if unknown_keys else "ASSESSED"
                ),
                "true_positives": tp, "false_positives": fp, "false_negatives": fn,
                "positive_opportunities": len(expected), "negative_opportunities": len(rejected),
                "unadjudicated_candidates": len(unknown_keys),
                "precision": None if unknown_keys or "provider_precision" not in capabilities else _ratio(tp, tp + fp),
                "recall": None if unknown_keys or "provider_recall" not in capabilities else _ratio(tp, tp + fn),
                "public_config_false_positives": len(observed & public),
            }
        tp, fp, fn = len(keys & positive), len(keys & negative), len(positive - keys)
        unknown = len(keys - positive - negative)
        incomplete = bool(unknown or adapted.unsupported_kinds)
        metrics = {}
        for name, numerator, denominator in (
            ("provider_precision", tp, tp + fp), ("provider_recall", tp, tp + fn),
        ):
            status = (
                "UNSUPPORTED" if name not in capabilities else "INCOMPLETE" if incomplete
                else "ASSESSED" if denominator else "UNSUPPORTED"
            )
            metrics[name] = {
                "status": status, "numerator": numerator, "denominator": denominator,
                "value": _ratio(numerator, denominator) if status == "ASSESSED" else None,
            }
        public_supported = "public_config_false_positives" in capabilities
        metrics["public_config_false_positives"] = {
            "status": (
                "UNSUPPORTED" if not public_supported else "INCOMPLETE" if incomplete
                else "ASSESSED" if public else "UNSUPPORTED"
            ),
            "count": len(keys & public), "opportunities": len(public),
            "value": None if incomplete or not public or not public_supported else len(keys & public),
        }
        return {
            "raw_record_count": len(records), "unique_candidate_count": len(keys),
            "duplicate_record_count": len(records) - len(keys),
            "true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "positive_opportunities": len(positive), "negative_opportunities": len(negative),
            "unadjudicated_candidates": unknown,
            "unsupported_semantics": list(adapted.unsupported_kinds),
            "ignored_nonsecret_records": adapted.ignored_nonsecret_records,
            "provider_metrics": by_provider, "metrics": metrics,
        }
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_secret_metric_input") from None


def assess_collection_metrics(adapted: AdaptedCollection, labels: object) -> dict:
    """Unique-resource coverage and body bytes; request/traffic counts stay unknown."""
    try:
        if type(adapted) is not AdaptedCollection or type(adapted.records) is not tuple:
            raise ValueError("invalid_collection_records")
        if len(adapted.records) > MAX_RECORDS:
            raise ValueError("lane_record_limit")
        _codes(adapted.unsupported_kinds, _COLLECTION_UNSUPPORTED)
        capabilities = _codes(adapted.metric_capabilities, _COLLECTION_METRICS)
        if adapted.request_count is not None:
            raise ValueError("collection_request_count_not_observed")
        records = tuple(CollectionRecordV1.model_validate(item) for item in adapted.records)
        labels = _labels(labels, CollectionOracleLabelV1)
        observations = defaultdict(list)
        for item in records:
            observations[item.key()].append(item)
        keys = set(observations)
        labelled = {item.key() for item in labels}
        discovery = {item.key() for item in labels if item.expected_discovery}
        assets = {item.key() for item in labels if item.is_asset}
        late = {item.key() for item in labels if item.is_late_script}
        unknown_late = sum(item.is_asset and item.is_late_script is None for item in labels)
        collected = {key for key, rows in observations.items() if any(row.collected is True for row in rows)}
        unknown_collection = {
            key for key, rows in observations.items()
            if key not in collected and any(row.collected is None for row in rows)
        }
        coverage = {}
        for name, expected, observed in (
            ("discovery_coverage", discovery, keys),
            ("asset_coverage", assets, collected),
            ("late_script_coverage", late, collected),
        ):
            unknown = 0 if name == "discovery_coverage" else len(expected & unknown_collection)
            unadjudicated = unknown_late if name == "late_script_coverage" else 0
            if name not in capabilities:
                status = "UNSUPPORTED"
            elif unknown or unadjudicated:
                status = "INCOMPLETE"
            elif not expected:
                status = "UNSUPPORTED"
            else:
                status = "ASSESSED"
            coverage[name] = {
                "status": status, "covered": len(expected & observed) if status == "ASSESSED" else None,
                "observed_covered": len(expected & observed), "opportunities": len(expected),
                "unknown_opportunities": unknown,
                "supported": name in capabilities,
                "unadjudicated_opportunities": unadjudicated,
                "value": _ratio(len(expected & observed), len(expected)) if status == "ASSESSED" else None,
            }
        total_bytes, missing_bytes = 0, 0
        expected_sizes = {item.key(): item.expected_body_bytes for item in labels if item.is_asset}
        for key in collected & assets:
            sizes = {row.body_bytes for row in observations[key] if row.collected is True and row.body_bytes is not None}
            if len(sizes) > 1:
                raise ValueError("conflicting_collection_body_sizes")
            if not sizes:
                missing_bytes += 1
                continue
            size = next(iter(sizes))
            if expected_sizes[key] is not None and size != expected_sizes[key]:
                raise ValueError("oracle_resource_size_mismatch")
            total_bytes += size
        unknown = len(keys - labelled)
        bytes_status = (
            "UNSUPPORTED" if "collected_bytes" not in capabilities or not assets
            else "INCOMPLETE" if missing_bytes or unknown or assets & unknown_collection
            else "ASSESSED"
        )
        measurements = {
            "request_count_unobserved", "network_trace_unobserved", "response_body_bytes_unobserved",
            "native_discovery_population_unobserved", "native_response_unobserved",
        }
        return {
            "raw_record_count": len(records), "unique_candidate_count": len(keys),
            "duplicate_record_count": len(records) - len(keys),
            "unadjudicated_candidates": unknown,
            "unsupported_semantics": sorted(set(adapted.unsupported_kinds) - measurements),
            "unsupported_measurements": sorted(set(adapted.unsupported_kinds) & measurements),
            "coverage_metrics": coverage,
            "metrics": {
                **coverage,
                "collected_bytes": {
                    "status": bytes_status, "value": total_bytes if bytes_status == "ASSESSED" else None,
                    "observed_asset_bytes": total_bytes, "missing_body_observations": missing_bytes,
                    "unit": "unique_resource_body_bytes",
                },
                "request_count": {"status": "UNSUPPORTED", "value": None},
            },
        }
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_collection_metric_input") from None
