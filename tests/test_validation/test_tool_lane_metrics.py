"""Explicit synthetic labels preserve unadjudicated and unobserved lane metrics."""

import hashlib

import pytest

from bundleInspector.validation.tool_collection_adapters import (
    AdaptedCollection,
    CollectionRecordV1,
)
from bundleInspector.validation.tool_lane_metrics import (
    CollectionOracleLabelV1,
    SecretOracleLabelV1,
    assess_collection_metrics,
    assess_secret_metrics,
)
from bundleInspector.validation.tool_secret_adapters import AdaptedSecrets, SecretCandidateV1

SOURCE = "a" * 64


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def secret(value, *, provider="stripe", kind="exact"):
    return SecretCandidateV1(
        source_sha256=SOURCE, provider=provider, value_sha256=digest(value), match_kind=kind,
    )


def secret_label(value, *, positive, public=False, provider="stripe"):
    return SecretOracleLabelV1(
        sample_id="sample", source_sha256=SOURCE, provider=provider, value_sha256=digest(value),
        is_secret=positive, public_config=public,
    )


def resource(value, *, collected=True, body_bytes=10, response=True):
    return CollectionRecordV1(
        resource_sha256=digest(value), url_sha256=digest("url:" + value), discovered=True,
        response_observed=response, collected=collected, body_bytes=body_bytes,
        body_sha256=digest(value) if collected is True else None,
    )


def resource_label(value, *, late=False, asset=True, expected=True, size=10):
    return CollectionOracleLabelV1(
        sample_id="sample", resource_sha256=digest(value), url_sha256=digest("url:" + value),
        expected_discovery=expected, is_asset=asset, is_late_script=late,
        expected_body_bytes=size if asset else None,
    )


def test_provider_counts_and_public_config_false_positives_use_only_explicit_labels():
    records = (secret("valid"), secret("valid"), secret("public"), secret("github", provider="github"))
    labels = [
        secret_label("valid", positive=True), secret_label("missing", positive=True),
        secret_label("public", positive=False, public=True), secret_label("negative", positive=False),
        secret_label("github", positive=True, provider="github"),
    ]
    result = assess_secret_metrics(AdaptedSecrets(records, ()), labels)
    stripe = result["provider_metrics"]["stripe"]
    assert (stripe["true_positives"], stripe["false_positives"], stripe["false_negatives"]) == (1, 1, 1)
    assert (stripe["positive_opportunities"], stripe["negative_opportunities"]) == (2, 2)
    assert stripe["precision"] == stripe["recall"] == 0.5
    assert result["duplicate_record_count"] == 1
    assert result["metrics"]["public_config_false_positives"]["count"] == 1
    assert result["provider_metrics"]["github"]["precision"] == 1
    assert result["true_positives"] == 2 and result["unadjudicated_candidates"] == 0


@pytest.mark.parametrize("kind,provider", [("exact", None), ("multipart_ambiguous", "stripe"), ("masked", "stripe")])
def test_unsupported_representation_or_provider_cannot_satisfy_positive_label(kind, provider):
    records = (secret("value", provider=provider, kind=kind),)
    result = assess_secret_metrics(AdaptedSecrets(records, ()), [secret_label("value", positive=True)])
    assert result["true_positives"] == 0 and result["false_negatives"] == 1
    assert result["unadjudicated_candidates"] == 1
    assert result["metrics"]["provider_precision"]["value"] is None
    assert result["metrics"]["provider_recall"]["value"] is None


def test_unlabelled_known_provider_candidate_is_unknown_instead_of_an_implicit_negative():
    result = assess_secret_metrics(
        AdaptedSecrets((secret("not-labelled"),), ()), [secret_label("labelled", positive=True)],
    )
    assert result["false_positives"] == 0 and result["unadjudicated_candidates"] == 1
    assert result["provider_metrics"]["stripe"]["status"] == "INCOMPLETE"


def test_secret_empty_predictions_have_undefined_precision_and_explicit_misses():
    result = assess_secret_metrics(AdaptedSecrets((), ()), [secret_label("missing", positive=True)])
    assert result["metrics"]["provider_precision"]["status"] == "UNSUPPORTED"
    assert result["metrics"]["provider_recall"]["value"] == 0
    assert result["false_negatives"] == 1


def test_collection_coverage_and_bytes_are_unique_resource_counts_without_request_counts():
    records = (
        resource("early"), resource("early"), resource("late"),
        resource("discovery-only", collected=False, body_bytes=None, response=False),
    )
    labels = [resource_label("early"), resource_label("late", late=True), resource_label("missing"),
              resource_label("discovery-only")]
    result = assess_collection_metrics(AdaptedCollection(records, ("request_count_unobserved",)), labels)
    assert result["coverage_metrics"]["discovery_coverage"]["covered"] == 3
    assert result["coverage_metrics"]["asset_coverage"]["covered"] == 2
    assert result["coverage_metrics"]["late_script_coverage"]["value"] == 1
    assert result["metrics"]["collected_bytes"]["value"] == 20
    assert result["metrics"]["request_count"] == {"status": "UNSUPPORTED", "value": None}
    assert result["duplicate_record_count"] == 1
    assert result["unsupported_semantics"] == []
    assert result["unsupported_measurements"] == ["request_count_unobserved"]


def test_missing_response_body_identity_keeps_asset_and_late_coverage_incomplete():
    adapted = AdaptedCollection(
        (resource("late", collected=None, body_bytes=None),),
        ("response_body_bytes_unobserved", "request_count_unobserved", "network_trace_unobserved"),
    )
    result = assess_collection_metrics(adapted, [resource_label("late", late=True)])
    assert result["coverage_metrics"]["discovery_coverage"]["value"] == 1
    for name in ("asset_coverage", "late_script_coverage"):
        assert result["coverage_metrics"][name]["status"] == "INCOMPLETE"
        assert result["coverage_metrics"][name]["covered"] is None
    assert result["metrics"]["collected_bytes"]["value"] is None
    assert result["unsupported_semantics"] == []


def test_native_hash_observation_can_cover_asset_while_actual_bytes_remain_unknown():
    result = assess_collection_metrics(
        AdaptedCollection((resource("asset", body_bytes=None),), ("response_body_bytes_unobserved",),
                          metric_capabilities=("asset_coverage", "late_script_coverage", "collected_bytes")),
        [resource_label("asset")],
    )
    assert result["coverage_metrics"]["asset_coverage"]["value"] == 1
    assert result["coverage_metrics"]["discovery_coverage"]["status"] == "UNSUPPORTED"
    assert not result["coverage_metrics"]["discovery_coverage"]["supported"]
    assert result["metrics"]["collected_bytes"]["status"] == "INCOMPLETE"


def test_zero_late_opportunities_are_distinguished_from_unlabelled_late_status():
    adapted = AdaptedCollection((resource("asset"),), ())
    assessed_zero = assess_collection_metrics(adapted, [resource_label("asset", late=False)])
    zero = assessed_zero["coverage_metrics"]["late_script_coverage"]
    assert zero["supported"] and zero["opportunities"] == 0
    assert zero["unadjudicated_opportunities"] == 0
    unknown = assess_collection_metrics(adapted, [resource_label("asset", late=None)])
    late = unknown["coverage_metrics"]["late_script_coverage"]
    assert late["supported"] and late["status"] == "INCOMPLETE"
    assert late["unadjudicated_opportunities"] == 1 and late["covered"] is None


def test_unlabelled_collection_resource_does_not_silently_add_bytes_to_scored_assets():
    result = assess_collection_metrics(
        AdaptedCollection((resource("known"), resource("unknown")), ()), [resource_label("known")],
    )
    assert result["unadjudicated_candidates"] == 1
    assert result["metrics"]["collected_bytes"]["value"] is None
    assert result["metrics"]["collected_bytes"]["observed_asset_bytes"] == 10


@pytest.mark.parametrize("lane", ["secret", "collection"])
def test_duplicate_or_mixed_sample_oracles_fail_without_echoing_input(lane):
    if lane == "secret":
        label = secret_label("value", positive=True)
        adapted, assess = AdaptedSecrets((), ()), assess_secret_metrics
    else:
        label = resource_label("asset")
        adapted, assess = AdaptedCollection((), ()), assess_collection_metrics
    with pytest.raises(ValueError, match="metric_input"):
        assess(adapted, [label, label])
    changed = label.model_copy(update={"sample_id": "other", "source_sha256": "b" * 64}) if lane == "secret" else label.model_copy(update={"sample_id": "other", "url_sha256": "b" * 64})
    with pytest.raises(ValueError, match="metric_input"):
        assess(adapted, [label, changed])


def test_body_size_conflicts_and_oracle_contradictions_fail_closed():
    with pytest.raises(ValueError, match="invalid_collection_metric_input"):
        assess_collection_metrics(
            AdaptedCollection((resource("asset", body_bytes=10), resource("asset", body_bytes=11)), ()),
            [resource_label("asset")],
        )
    with pytest.raises(ValueError, match="invalid_collection_metric_input"):
        assess_collection_metrics(AdaptedCollection((resource("asset"),), ()), [resource_label("asset", size=9)])
    with pytest.raises(ValueError):
        secret_label("public", positive=True, public=True)
    with pytest.raises(ValueError):
        resource_label("not-asset", late=True, asset=False)


@pytest.mark.parametrize("lane", ["secret", "collection"])
def test_metric_capability_codes_cannot_echo_arbitrary_private_input(lane):
    private = "https://private.invalid/synthetic-secret-value"
    adapted, assess = (
        (AdaptedSecrets((), (private,)), assess_secret_metrics) if lane == "secret"
        else (AdaptedCollection((), (private,)), assess_collection_metrics)
    )
    with pytest.raises(ValueError, match="metric_input") as caught:
        assess(adapted, [])
    assert private not in str(caught.value)


def test_missing_secret_metric_capability_is_not_reported_as_an_assessed_number():
    result = assess_secret_metrics(
        AdaptedSecrets((secret("value"),), (), metric_capabilities=()),
        [secret_label("value", positive=True)],
    )
    assert result["metrics"]["provider_precision"]["status"] == "UNSUPPORTED"
    assert result["metrics"]["provider_recall"]["value"] is None
    assert result["provider_metrics"]["stripe"]["precision"] is None
