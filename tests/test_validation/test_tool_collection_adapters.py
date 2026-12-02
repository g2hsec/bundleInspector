"""Synthetic collection outputs retain discovery, missing-body and byte distinctions."""

import base64
import hashlib
import json

import pytest

from bundleInspector.validation import tool_collection_adapters as adapters

BODY = 'console.log("가");'.encode()
DIGEST = hashlib.sha256(BODY).hexdigest()
URL = "http://127.0.0.1:8080/asset.js?test=synthetic"
ALIAS = "http://127.0.0.1:8080/alias.js"
RESOURCES = {URL: DIGEST, ALIAS: DIGEST}
NATIVE_FLAGS = {
    "schema_revision": "native-collection-flags-v1", "mode": "collection-headless",
    "include_raw_assets": True,
}
KATANA_FLAGS = {
    "schema_revision": "katana-collection-flags-v1", "mode": "collection-headless",
    "jsonl": True, "exclude_output_fields": [],
}


def encoded(value):
    return json.dumps(value).encode()


def native():
    return {
        "completeness": {"status": "complete", "issues": []}, "errors": [],
        "assets": [{
            "url": URL, "source": "headless", "status_code": 200,
            "content": base64.b64encode(BODY).decode(), "content_hash": DIGEST,
            "size": len(BODY), "provenance": [{"url": ALIAS}],
        }],
    }


def katana():
    return {
        "request": {"endpoint": URL, "method": "GET", "source": "unreported-parent"},
        "response": {"status_code": 200, "body": BODY.decode(), "content_length": 99999},
    }


def test_katana_counts_emitted_utf8_body_and_keeps_discovery_alias_separate():
    payload = encoded(katana()) + b"\n" + encoded({"request": {"endpoint": ALIAS}}) + b"\n"
    result = adapters.adapt_katana_collection(payload, RESOURCES, flags=KATANA_FLAGS)
    body, discovery = result.records
    assert body.body_bytes == len(BODY) and body.body_sha256 == DIGEST and body.collected is True
    assert body.response_observed
    assert discovery.discovered and not discovery.response_observed and discovery.collected is False
    assert discovery.body_bytes is None and discovery.body_sha256 is None
    assert body.resource_sha256 == discovery.resource_sha256 and body.key() != discovery.key()
    assert result.request_count is None
    assert URL not in repr(result) and "unreported-parent" not in repr(result)
    assert "request_count_unobserved" in result.unsupported_kinds


def test_content_length_and_raw_http_do_not_establish_body_bytes_or_collected_assets():
    row = katana()
    del row["response"]["body"]
    row["response"]["raw"] = "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n..."
    result = adapters.adapt_katana_collection(encoded(row), RESOURCES, flags=KATANA_FLAGS)
    record = result.records[0]
    assert record.response_observed and record.collected is None
    assert record.body_bytes is None and record.body_sha256 is None
    assert "response_body_bytes_unobserved" in result.unsupported_kinds


@pytest.mark.parametrize("change", ["wrong_body", "http_failure", "error"])
def test_response_does_not_claim_expected_asset_after_failure_or_body_identity_mismatch(change):
    row = katana()
    if change == "wrong_body":
        row["response"]["body"] = "different resource"
    elif change == "http_failure":
        row["response"]["status_code"] = 404
    else:
        row["error"] = "synthetic-error " + URL
    result = adapters.adapt_katana_collection(encoded(row), RESOURCES, flags=KATANA_FLAGS)
    assert result.records[0].response_observed and result.records[0].collected is False
    assert URL not in repr(result)


def test_native_actual_bytes_and_provenance_do_not_invent_discovery_or_response_population():
    result = adapters.adapt_native_collection(encoded(native()), RESOURCES, flags=NATIVE_FLAGS)
    asset, provenance = result.records
    assert asset.collected and asset.body_bytes == len(BODY) and asset.body_sha256 == DIGEST
    assert not provenance.response_observed and not provenance.collected
    assert "discovery_coverage" not in result.metric_capabilities
    assert "asset_coverage" in result.metric_capabilities
    assert "native_discovery_population_unobserved" in result.unsupported_kinds


def test_native_size_is_not_used_as_actual_bytes_without_included_body():
    report = native()
    del report["assets"][0]["content"]
    report["assets"][0]["size"] = 99999
    result = adapters.adapt_native_collection(
        encoded(report), RESOURCES, flags={**NATIVE_FLAGS, "include_raw_assets": False},
    )
    assert result.records[0].collected is True
    assert result.records[0].body_bytes is None


def test_native_missing_response_disables_asset_coverage_capability():
    report = native()
    del report["assets"][0]["status_code"]
    result = adapters.adapt_native_collection(encoded(report), RESOURCES, flags=NATIVE_FLAGS)
    assert not result.records[0].response_observed and result.records[0].collected is False
    assert "asset_coverage" not in result.metric_capabilities


@pytest.mark.parametrize("change", ["hash", "size", "base64", "source", "url", "incomplete"])
def test_native_collection_checks_exact_resources_content_and_completion(change):
    report = native()
    asset = report["assets"][0]
    if change == "hash":
        asset["content_hash"] = "0" * 64
    elif change == "size":
        asset["size"] += 1
    elif change == "base64":
        asset["content"] = "%invalid%"
    elif change == "source":
        asset["source"] = "local"
    elif change == "url":
        asset["url"] = URL.upper()
    else:
        report["completeness"]["status"] = "partial"
    with pytest.raises(ValueError, match="^invalid_native_collection_output$") as caught:
        adapters.adapt_native_collection(encoded(report), RESOURCES, flags=NATIVE_FLAGS)
    assert URL not in str(caught.value)


@pytest.mark.parametrize("payload", [
    b"\n", b'{"request":{},"request":{}}',
    encoded({"request": {"endpoint": URL}, "response": {"content_length": 1}}),
    encoded({"request": {"endpoint": URL}, "response": {"status_code": True}}),
    encoded({"request": {"endpoint": URL}, "response": {"status_code": 200, "body": None}}),
])
def test_katana_malformed_wire_fields_fail_closed(payload):
    with pytest.raises(ValueError, match="^invalid_katana_collection_output$"):
        adapters.adapt_katana_collection(payload, RESOURCES, flags=KATANA_FLAGS)


@pytest.mark.parametrize("field,value", [("jsonl", False), ("jsonl", 1), ("exclude_output_fields", ["response"])])
def test_katana_requires_explicit_complete_json_observation_flags(field, value):
    with pytest.raises(ValueError, match="invalid_katana_collection_output"):
        adapters.adapt_katana_collection(encoded(katana()), RESOURCES, flags={**KATANA_FLAGS, field: value})


def test_collection_output_bounds_apply_before_unbounded_decoding(monkeypatch):
    payload = encoded(katana())
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", len(payload) - 1)
    with pytest.raises(ValueError, match="invalid_katana_collection_output"):
        adapters.adapt_katana_collection(payload, RESOURCES, flags=KATANA_FLAGS)
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", len(payload) * 2)
    monkeypatch.setattr(adapters, "MAX_RECORDS", 0)
    with pytest.raises(ValueError, match="invalid_katana_collection_output"):
        adapters.adapt_katana_collection(payload, RESOURCES, flags=KATANA_FLAGS)
