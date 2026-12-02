"""Synthetic pinned-format secret outputs; no scanner, credentials or network."""

import copy
import hashlib
import json
import traceback

import pytest

from bundleInspector.validation import tool_secret_adapters as adapters

VALUE = "synthetic-stripe-candidate-value"
SOURCE = hashlib.sha256(b"synthetic input").hexdigest()
SOURCES = {"input.js": SOURCE}
SOURCE_BYTES = {"input.js": b"synthetic input"}
NATIVE_FLAGS = {
    "schema_revision": "native-secret-flags-v1", "mode": "static-candidates",
    "credential_verification": "disabled", "mask_secrets": False,
}
SECRETFINDER_FLAGS = {
    "schema_revision": "secretfinder-cli-flags-v1", "input_kind": "local-file",
    "output": "cli", "credential_verification": "disabled", "extract": False,
    "burp": False, "regex_filter": None,
}
TRUFFLEHOG_FLAGS = {
    "schema_revision": "trufflehog-filesystem-flags-v1", "command": "filesystem",
    "json_output": True, "json_legacy": False, "no_verification": True, "no_update": True,
    "only_verified": False, "filter_unverified": False,
    "results": "verified,unverified,unknown,filtered_unverified",
}


def encoded(value):
    return json.dumps(value).encode()


def native():
    return {
        "completeness": {"status": "complete", "issues": []}, "errors": [],
        "findings": [{
            "category": "secret", "value_type": "stripe_secret_key", "extracted_value": VALUE,
            "evidence": {"file_url": "input.js", "file_hash": SOURCE}, "metadata": {},
        }],
    }


def trufflehog():
    return {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "input.js", "line": 5}}},
        "SourceID": 1, "SourceType": 15, "SourceName": "filesystem",
        "DetectorType": 16, "DetectorName": "Stripe", "DetectorDescription": "synthetic",
        "DecoderName": "PLAIN", "Verified": False, "VerificationFromCache": False,
        "Raw": VALUE, "RawV2": "", "Redacted": "synthetic", "ExtraData": {},
    }


def test_vendor_and_native_candidates_join_only_by_explicit_provider_source_and_value():
    native_result = adapters.adapt_native_secrets(encoded(native()), SOURCES, flags=NATIVE_FLAGS)
    sf_result = adapters.adapt_secretfinder(
        ("[ + ] URL: input.js\nstripe_standard_api\t->\t" + VALUE + "\n").encode(),
        SOURCES, flags=SECRETFINDER_FLAGS, source_bytes=SOURCE_BYTES,
    )
    th_result = adapters.adapt_trufflehog(encoded(trufflehog()) + b"\n", SOURCES, flags=TRUFFLEHOG_FLAGS)
    assert native_result.records == sf_result.records == th_result.records
    record = native_result.records[0]
    assert record.key() == (SOURCE, "stripe", hashlib.sha256(VALUE.encode()).hexdigest(), "exact")
    for result in (native_result, sf_result, th_result):
        assert not result.unsupported_kinds
        assert VALUE not in repr(result) and "input.js" not in repr(result)
        assert VALUE not in json.dumps([item.model_dump() for item in result.records])


@pytest.mark.parametrize("wire_field,wire_value", [
    ("Verified", True), ("VerificationFromCache", True), ("VerificationError", VALUE),
    ("SourceType", 16), ("SourceType", "15"), ("DetectorType", 2),
])
def test_trufflehog_verification_and_source_detector_identity_fail_without_raw_errors(wire_field, wire_value):
    row = trufflehog()
    row[wire_field] = wire_value
    with pytest.raises(ValueError, match="^invalid_trufflehog_output$") as caught:
        adapters.adapt_trufflehog(encoded(row), SOURCES, flags=TRUFFLEHOG_FLAGS)
    assert VALUE not in str(caught.value)
    assert VALUE not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("field,value", [
    ("no_verification", False), ("no_verification", 1), ("no_update", False),
    ("only_verified", True), ("filter_unverified", True), ("json_legacy", True),
    ("command", "git"), ("results", "verified"),
])
def test_trufflehog_requires_explicit_unfiltered_verification_disabled_flags(field, value):
    flags = {**TRUFFLEHOG_FLAGS, field: value}
    with pytest.raises(ValueError, match="^invalid_trufflehog_output$"):
        adapters.adapt_trufflehog(encoded(trufflehog()), SOURCES, flags=flags)


def test_unknown_provider_and_multipart_values_are_never_made_equivalent():
    row = trufflehog()
    row.update(DetectorName="unknown-" + VALUE, DetectorType=9999)
    unknown = adapters.adapt_trufflehog(encoded(row), SOURCES, flags=TRUFFLEHOG_FLAGS)
    assert unknown.records[0].provider is None
    assert unknown.unsupported_kinds == ("unmapped_trufflehog_provider",)
    assert VALUE not in repr(unknown)
    row = trufflehog()
    row["RawV2"] = "identifier:" + VALUE
    multipart = adapters.adapt_trufflehog(encoded(row), SOURCES, flags=TRUFFLEHOG_FLAGS)
    assert multipart.records[0].match_kind == "multipart_ambiguous"
    assert multipart.records[0].value_sha256 != hashlib.sha256(VALUE.encode()).hexdigest()
    assert multipart.unsupported_kinds == ("trufflehog_multipart_value",)


def test_native_public_config_is_not_a_secret_prediction_and_masks_remain_unsupported():
    report = native()
    report["findings"].append({"category": "public_config", "extracted_value": VALUE})
    report["findings"][0]["masked_value"] = VALUE
    result = adapters.adapt_native_secrets(encoded(report), SOURCES, flags=NATIVE_FLAGS)
    assert result.ignored_nonsecret_records == 1 and len(result.records) == 1
    assert result.records[0].match_kind == "exact"
    assert result.unsupported_kinds == ()
    report["findings"][0]["extracted_value"] = "[MASKED]"
    report["findings"][0]["masked_value"] = "[MASKED]"
    result = adapters.adapt_native_secrets(encoded(report), SOURCES, flags=NATIVE_FLAGS)
    assert result.records[0].match_kind == "masked"
    assert result.unsupported_kinds == ("native_secret_value_masked",)
    with pytest.raises(ValueError, match="invalid_native_secret_output"):
        adapters.adapt_native_secrets(encoded(report), SOURCES, flags={**NATIVE_FLAGS, "mask_secrets": True})


@pytest.mark.parametrize("change", ["file", "hash", "mapped", "duplicate_json", "incomplete"])
def test_native_source_identity_and_completion_are_strict(change):
    report = native()
    if change == "file":
        report["findings"][0]["evidence"]["file_url"] = "INPUT.js"
    elif change == "hash":
        report["findings"][0]["evidence"]["file_hash"] = "0" * 64
    elif change == "mapped":
        report["findings"][0]["evidence"]["original_file_url"] = "input.js"
    elif change == "incomplete":
        report["completeness"]["status"] = "partial"
    data = encoded(report)
    if change == "duplicate_json":
        data = data.replace(b'"category": "secret"', b'"category": "secret", "category": "secret"')
    with pytest.raises(ValueError, match="invalid_native_secret_output"):
        adapters.adapt_native_secrets(data, SOURCES, flags=NATIVE_FLAGS)


@pytest.mark.parametrize("payload", [
    b"", b"stripe_standard_api\t->\tsynthetic\n", b"[ + ] URL: other.js\n",
    b"[ + ] URL: input.js\nwarning: synthetic\n", b"[ + ] URL: input.js\n\n",
    "[ + ] URL: input.js\nstripe_standard_api\t->\t한글\n".encode(),
])
def test_secretfinder_rejects_unbound_or_lossy_cli_rows(payload):
    with pytest.raises(ValueError, match="^invalid_secretfinder_output$"):
        adapters.adapt_secretfinder(payload, SOURCES, flags=SECRETFINDER_FLAGS, source_bytes=SOURCE_BYTES)


def test_secretfinder_empty_source_and_private_key_marker_have_distinct_meanings():
    empty = adapters.adapt_secretfinder(
        b"[ + ] URL: input.js\n", SOURCES, flags=SECRETFINDER_FLAGS, source_bytes=SOURCE_BYTES,
    )
    assert empty.records == ()
    marker = adapters.adapt_secretfinder(
        b"[ + ] URL: input.js\nrsa_private_key\t->\t-----BEGIN RSA PRIVATE KEY-----\n",
        SOURCES, flags=SECRETFINDER_FLAGS, source_bytes=SOURCE_BYTES,
    )
    assert marker.records[0].match_kind == "partial_marker"
    assert "secretfinder_partial_marker" in marker.unsupported_kinds


def test_trufflehog_filesystem_metadata_requires_exact_shape_and_bound_filename():
    for metadata in (
        {"Data": {"Git": {"file": "input.js"}}},
        {"Data": {"Filesystem": {"file": "../input.js"}}},
        {"data": {"filesystem": {"file": "input.js"}}},
    ):
        row = trufflehog()
        row["SourceMetadata"] = metadata
        with pytest.raises(ValueError, match="invalid_trufflehog_output"):
            adapters.adapt_trufflehog(encoded(row), SOURCES, flags=TRUFFLEHOG_FLAGS)


def test_secret_output_limits_and_maps_are_bounded_and_immutable(monkeypatch):
    before = copy.deepcopy(native())
    data = encoded(before)
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", len(data) - 1)
    with pytest.raises(ValueError, match="invalid_native_secret_output"):
        adapters.adapt_native_secrets(data, SOURCES, flags=NATIVE_FLAGS)
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", len(data) * 2)
    monkeypatch.setattr(adapters, "MAX_RECORDS", 0)
    with pytest.raises(ValueError, match="invalid_native_secret_output"):
        adapters.adapt_native_secrets(data, SOURCES, flags=NATIVE_FLAGS)
    with pytest.raises(TypeError):
        adapters.NATIVE_PROVIDERS["invented"] = "stripe"
    assert before == native()


@pytest.mark.parametrize("source_bytes", [None, {}, {"input.js": b"different source"}])
def test_secretfinder_requires_authenticated_source_bytes(source_bytes):
    with pytest.raises(ValueError, match="invalid_secretfinder_output"):
        adapters.adapt_secretfinder(
            b"[ + ] URL: input.js\n", SOURCES,
            flags=SECRETFINDER_FLAGS, source_bytes=source_bytes,
        )


def test_secretfinder_ascii_stdout_cannot_hide_nonascii_source_loss():
    content = 'const password = "passéword";'.encode()
    sources = {"input.js": hashlib.sha256(content).hexdigest()}
    payload = b"[ + ] URL: input.js\npossible_Creds\t->\tpassword = password\n"
    with pytest.raises(ValueError, match="invalid_secretfinder_output"):
        adapters.adapt_secretfinder(
            payload, sources, flags=SECRETFINDER_FLAGS, source_bytes={"input.js": content},
        )
