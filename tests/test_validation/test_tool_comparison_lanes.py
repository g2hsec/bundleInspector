"""Lane adapters replay hash-bound fixtures before scoring supplied artifacts."""

import base64
import hashlib
import html
import json
from pathlib import Path

import pytest

from bundleInspector.validation import tool_collection_adapters as collection_adapters
from bundleInspector.validation import tool_comparison_evidence as evidence
from bundleInspector.validation import tool_secret_adapters as secret_adapters
from bundleInspector.validation import tool_url_text_adapters as url_adapters
from bundleInspector.validation.tool_comparison import LANE_METRICS
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE, FAKE_STRIPE_LIVE_ALT
from tests.test_validation.test_tool_comparison_evidence import JSLUICE_ROW, _json, _pack, _rebind
from tests.test_validation.test_tool_url_text_adapters import FLAGS as LINKFINDER_FLAGS


def _repin_adapter(value, pack, root, put, side_name, *, revision, implementation,
                   flags, output, fixture_output, expected_records, fixture_inputs=None):
    side = value[side_name]
    adapter = side["output_adapter"]
    fixture = json.loads((root / (adapter["synthetic_fixture_manifest_sha256"] + ".artifact")).read_bytes())
    fixture.update(adapter_revision=revision, tool_revision=side["revision"])
    if fixture_inputs is not None:
        fixture["input_manifest_sha256"] = fixture_inputs
    records_digest = evidence.evidence_digest(expected_records)
    fixture["cases"][0].update(output_sha256=put(fixture_output), expected_records_sha256=records_digest)
    fixture_digest = put(fixture)
    implementation_digest = put(implementation)
    receipt = put({
        "schema_revision": "comparison-adapter-receipt-v1", "adapter_revision": revision,
        "implementation_sha256": implementation_digest, "fixture_manifest_sha256": fixture_digest,
        "replay_result_sha256": evidence.evidence_digest([records_digest]),
    })
    side["flags_manifest_sha256"] = put(flags)
    side["output_adapter"] = {
        "revision": revision, "implementation_sha256": implementation_digest,
        "synthetic_fixture_manifest_sha256": fixture_digest, "validation_receipt_sha256": receipt,
    }
    next(item for item in pack["attempts"] if item["side"] == side_name)["output_sha256"] = put(output)
    _rebind(value, pack)


def _fixture_source(root, adapter):
    fixture = json.loads((root / (adapter["synthetic_fixture_manifest_sha256"] + ".artifact")).read_bytes())
    inputs = json.loads((root / (fixture["input_manifest_sha256"] + ".artifact")).read_bytes())
    return inputs["samples"][0]["files"][0]["sha256"]


def _linkfinder_pack(tmp_path):
    value, pack, root, put = _pack(tmp_path)
    side = value["comparator"]
    source = _fixture_source(root, side["output_adapter"])
    side.update(tool="linkfinder", repository="GerbenJavado/LinkFinder", revision=url_adapters.LINKFINDER_REVISION)
    _repin_adapter(value, pack, root, put, "comparator", revision=url_adapters.LINKFINDER_ADAPTER,
                   implementation=Path(url_adapters.__file__).read_bytes(), flags=LINKFINDER_FLAGS,
                   output=(html.escape(JSLUICE_ROW["url"]) + "\n").encode(),
                   fixture_output=b"/fixture/reference\n", expected_records=[{
                       "source_sha256": source, "url": "/fixture/reference",
                       "semantic_kind": "literal_candidate", "producer_kind": "regex_literal",
                       "method": None, "query_parameters": None, "body_parameters": None,
                       "source_location": None,
                   }])
    return value, pack, root, put


def test_linkfinder_replays_separate_fixture_and_keeps_regex_literals_distinct(tmp_path):
    value, pack, root, put = _linkfinder_pack(tmp_path)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    quality = receipt["attempts"][1]["quality"]
    assert receipt["attempts"][1]["adapter_status"] == "SUPPORTED"
    assert quality["true_positives"] == 0 and quality["false_negatives"] == 1
    assert quality["unadjudicated_candidates"] == 1
    assert "OUTPUT_CANDIDATES_UNADJUDICATED" in receipt["blockers"]
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["labels"][0]["semantic_kind"] = "literal_candidate"
    value["oracle_manifest_sha256"] = put(oracle)
    _rebind(value, pack)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["attempts"][1]["quality"]["true_positives"] == 1
    assert "source_location_accuracy" in receipt["unsupported_metrics"]["comparator"]
    assert "SYNTHETIC_EVIDENCE_ONLY" in receipt["blockers"]
    assert not receipt["execution_authorized"] and not receipt["release_approved"]


@pytest.mark.parametrize("fault", ["fixture", "output", "flags", "source"])
def test_linkfinder_ingestion_rejects_unbound_output_or_contracts(tmp_path, fault):
    value, pack, root, put = _linkfinder_pack(tmp_path)
    adapter = value["comparator"]["output_adapter"]
    if fault == "fixture":
        fixture = json.loads((root / (adapter["synthetic_fixture_manifest_sha256"] + ".artifact")).read_bytes())
        (root / (fixture["cases"][0]["output_sha256"] + ".artifact")).write_bytes(b"/other\n")
    elif fault == "output":
        pack["attempts"][1]["output_sha256"] = put(b"/other\n")
    elif fault == "flags":
        value["comparator"]["flags_manifest_sha256"] = put({**LINKFINDER_FLAGS, "domain": True})
        _rebind(value, pack)
    else:
        source = _fixture_source(root, adapter)
        (root / (source + ".artifact")).write_bytes(b"different source")
    with pytest.raises(ValueError):
        evidence.validate_comparison_evidence(value, pack, root)


def test_jsfinder_has_no_offline_javascript_adapter_even_with_a_pinned_revision(tmp_path):
    value, pack, root, _put = _linkfinder_pack(tmp_path)
    value["comparator"].update(tool="jsfinder", repository="Threezh1/JSFinder", revision=url_adapters.JSFINDER_REVISION)
    _rebind(value, pack)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert receipt["attempts"][1]["adapter_status"] == "UNSUPPORTED"
    assert receipt["attempts"][1]["quality"] is None
    assert receipt["claim_status"] == "UNSUPPORTED"


def _set_lane_inputs(value, root, put, lane, files):
    inputs = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "sample-1", "group_id": "group-1", "files": files,
    }]})
    value["lane"] = lane
    for name in ("candidate", "comparator"):
        value[name]["run"]["input_manifest_sha256"] = inputs
        value[name]["reported_metrics"] = list(LANE_METRICS[lane])
    protocol = json.loads((root / (value["sample_protocol_sha256"] + ".artifact")).read_bytes())
    protocol.update(lane=lane, input_manifest_sha256=inputs)
    value["sample_protocol_sha256"] = put(protocol)
    return inputs


NATIVE_SECRET_FLAGS = {"schema_revision": "native-secret-flags-v1", "mode": "static-candidates",
                       "credential_verification": "disabled", "mask_secrets": False}
SECRET_FINDER_FLAGS = {"schema_revision": "secretfinder-cli-flags-v1", "input_kind": "local-file",
                       "output": "cli", "credential_verification": "disabled", "extract": False,
                       "burp": False, "regex_filter": None}
TRUFFLEHOG_FLAGS = {"schema_revision": "trufflehog-filesystem-flags-v1", "command": "filesystem",
                   "json_output": True, "json_legacy": False, "no_verification": True, "no_update": True,
                   "only_verified": False, "filter_unverified": False,
                   "results": "verified,unverified,unknown,filtered_unverified"}


def _native_secret_output(filename, source, token):
    return {"completeness": {"status": "complete", "issues": []}, "errors": [], "findings": [{
        "category": "secret", "value_type": "stripe_secret_key", "extracted_value": token,
        "evidence": {"file_url": filename, "file_hash": source}, "metadata": {},
    }]}


def _vendor_secret_output(vendor, filename, token):
    if vendor == "secretfinder":
        return f"[ + ] URL: {filename}\nstripe_standard_api\t->\t{token}\n".encode()
    return _json({"SourceMetadata": {"Data": {"Filesystem": {"file": filename}}},
                  "SourceType": 15,
                  "DetectorName": "Stripe", "DetectorType": 16, "Raw": token, "RawV2": "",
                  "Verified": False, "VerificationFromCache": False}) + b"\n"


def _secret_pack(tmp_path, vendor="trufflehog"):
    value, pack, root, put = _pack(tmp_path)
    source = put(f'const secret="{FAKE_STRIPE_LIVE}"; const publicValue="public-example";'.encode())
    inputs = _set_lane_inputs(value, root, put, "B-SECRET", [{"filename": "input.js", "sha256": source}])
    fixture_source = put(f'const fixture="{FAKE_STRIPE_LIVE_ALT}";'.encode())
    fixture_inputs = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "fixture", "group_id": "fixture-group",
        "files": [{"filename": "fixture.js", "sha256": fixture_source}],
    }]})
    for side in ("candidate", "comparator"):
        value[side]["credential_verification"] = "disabled"
    value["comparator"].update(
        tool=vendor, repository="m4ll0k/SecretFinder" if vendor == "secretfinder" else "trufflesecurity/trufflehog",
        revision=secret_adapters.SECRETFINDER_REVISION if vendor == "secretfinder" else secret_adapters.TRUFFLEHOG_REVISION,
    )
    expected = [{"source_sha256": fixture_source, "provider": "stripe",
                 "value_sha256": hashlib.sha256(FAKE_STRIPE_LIVE_ALT.encode()).hexdigest(), "match_kind": "exact"}]
    for name in ("candidate", "comparator"):
        native = name == "candidate"
        revision = (secret_adapters.NATIVE_SECRET_ADAPTER if native else secret_adapters.SECRETFINDER_ADAPTER
                    if vendor == "secretfinder" else secret_adapters.TRUFFLEHOG_ADAPTER)
        flags = NATIVE_SECRET_FLAGS if native else SECRET_FINDER_FLAGS if vendor == "secretfinder" else TRUFFLEHOG_FLAGS
        _repin_adapter(
            value, pack, root, put, name, revision=revision,
            implementation=Path(secret_adapters.__file__).read_bytes(), flags=flags,
            output=_native_secret_output("input.js", source, FAKE_STRIPE_LIVE) if native
            else _vendor_secret_output(vendor, "input.js", FAKE_STRIPE_LIVE),
            fixture_output=_native_secret_output("fixture.js", fixture_source, FAKE_STRIPE_LIVE_ALT) if native
            else _vendor_secret_output(vendor, "fixture.js", FAKE_STRIPE_LIVE_ALT),
            expected_records=expected, fixture_inputs=fixture_inputs,
        )
    value["oracle_manifest_sha256"] = put({
        "schema_revision": "comparison-secret-oracle-v1", "input_manifest_sha256": inputs,
        "label_population": "development_visible", "author_ids": ["fixture-author"], "labels": [{
            "sample_id": "sample-1", "source_sha256": source, "provider": "stripe",
            "value_sha256": hashlib.sha256(token.encode()).hexdigest(), "is_secret": positive,
            "public_config": not positive,
        } for token, positive in ((FAKE_STRIPE_LIVE, True), ("public-example", False))],
    })
    _rebind(value, pack)
    return value, pack, root, put


@pytest.mark.parametrize("vendor", ["secretfinder", "trufflehog"])
def test_secret_lane_replays_provider_candidates_and_keeps_raw_values_out_of_receipt(tmp_path, vendor):
    value, pack, root, _put = _secret_pack(tmp_path, vendor)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert all(row["adapter_status"] == "SUPPORTED" for row in receipt["attempts"])
    assert all(row["quality"]["provider_metrics"]["stripe"]["true_positives"] == 1
               for row in receipt["attempts"])
    assert FAKE_STRIPE_LIVE not in json.dumps(receipt)
    assert "SYNTHETIC_EVIDENCE_ONLY" in receipt["blockers"]
    assert receipt["claim_status"] == "UNSUPPORTED"
    assert not receipt["execution_authorized"] and not receipt["release_approved"]


def test_secret_vendor_verification_or_mismatched_source_is_rejected_before_scoring(tmp_path):
    value, pack, root, put = _secret_pack(tmp_path)
    raw = json.loads((root / (pack["attempts"][1]["output_sha256"] + ".artifact")).read_bytes())
    raw["Verified"] = True
    pack["attempts"][1]["output_sha256"] = put(_json(raw))
    with pytest.raises(ValueError, match="invalid_trufflehog_output") as caught:
        evidence.validate_comparison_evidence(value, pack, root)
    assert FAKE_STRIPE_LIVE not in str(caught.value)


def test_secretfinder_ascii_output_cannot_hide_unicode_loss_in_frozen_source(tmp_path):
    value, pack, root, put = _secret_pack(tmp_path, "secretfinder")
    source = put(f'const secret="{FAKE_STRIPE_LIVE}"; /* \N{SNOWMAN} */'.encode())
    inputs = _set_lane_inputs(value, root, put, "B-SECRET", [{"filename": "input.js", "sha256": source}])
    native = json.loads((root / (pack["attempts"][0]["output_sha256"] + ".artifact")).read_bytes())
    native["findings"][0]["evidence"]["file_hash"] = source
    pack["attempts"][0]["output_sha256"] = put(native)
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["input_manifest_sha256"] = inputs
    for label in oracle["labels"]:
        label["source_sha256"] = source
    value["oracle_manifest_sha256"] = put(oracle)
    _rebind(value, pack)
    with pytest.raises(ValueError, match="invalid_secretfinder_output"):
        evidence.validate_comparison_evidence(value, pack, root)


def _native_collection_output(url, body, mode):
    return {"completeness": {"status": "complete", "issues": []}, "errors": [], "assets": [{
        "url": url, "source": "headless" if mode == "collection-headless" else "static",
        "status_code": 200, "content_hash": hashlib.sha256(body).hexdigest(), "size": len(body),
        "content": base64.b64encode(body).decode("ascii"), "provenance": [],
    }]}


def _collection_pack(tmp_path, mode="collection-standard"):
    value, pack, root, put = _pack(tmp_path)
    url, fixture_url = "http://127.0.0.1:8765/app.js", "http://127.0.0.1:8765/fixture.js"
    body, fixture_body = b"globalThis.asset=true;", b"globalThis.fixture=true;"
    source, fixture_source = put(body), put(fixture_body)
    inputs = _set_lane_inputs(value, root, put, "B-COLLECT", [{"filename": url, "sha256": source}])
    fixture_inputs = put({"schema_revision": "comparison-inputs-v1", "samples": [{
        "sample_id": "fixture", "group_id": "fixture-group",
        "files": [{"filename": fixture_url, "sha256": fixture_source}],
    }]})
    value.update(input_kind="deterministic-loopback", allowed_trace_sha256=put(b"synthetic loopback trace declaration"))
    for side in ("candidate", "comparator"):
        value[side]["mode"] = mode
        value[side]["run"]["profile"] = "cold-browser" if mode == "collection-headless" else "cold-application"
        value[side]["run"]["budget"]["request_limit"] = 10
    value["comparator"].update(tool="katana", repository="projectdiscovery/katana",
                               revision=collection_adapters.KATANA_REVISION)
    expected = [{"resource_sha256": fixture_source, "url_sha256": hashlib.sha256(fixture_url.encode()).hexdigest(),
                 "discovered": True, "response_observed": True, "collected": True,
                 "body_bytes": len(fixture_body), "body_sha256": fixture_source}]
    for name in ("candidate", "comparator"):
        native = name == "candidate"
        flags = ({"schema_revision": "native-collection-flags-v1", "mode": mode, "include_raw_assets": True}
                 if native else {"schema_revision": "katana-collection-flags-v1", "mode": mode,
                                 "jsonl": True, "exclude_output_fields": []})
        _repin_adapter(
            value, pack, root, put, name,
            revision=collection_adapters.NATIVE_COLLECTION_ADAPTER if native else collection_adapters.KATANA_ADAPTER,
            implementation=Path(collection_adapters.__file__).read_bytes(), flags=flags,
            output=_native_collection_output(url, body, mode) if native else _json({
                "request": {"endpoint": url}, "response": {"status_code": 200, "body": body.decode()},
            }),
            fixture_output=_native_collection_output(fixture_url, fixture_body, mode) if native else _json({
                "request": {"endpoint": fixture_url}, "response": {"status_code": 200, "body": fixture_body.decode()},
            }),
            expected_records=expected, fixture_inputs=fixture_inputs,
        )
    value["oracle_manifest_sha256"] = put({
        "schema_revision": "comparison-collection-oracle-v1", "input_manifest_sha256": inputs,
        "label_population": "development_visible", "author_ids": ["fixture-author"], "labels": [{
            "sample_id": "sample-1", "resource_sha256": source,
            "url_sha256": hashlib.sha256(url.encode()).hexdigest(), "expected_discovery": True,
            "is_asset": True, "is_late_script": True, "expected_body_bytes": len(body),
        }],
    })
    _rebind(value, pack)
    return value, pack, root, put


@pytest.mark.parametrize("mode", ["collection-standard", "collection-headless"])
def test_collection_lane_keeps_body_evidence_separate_from_unobserved_requests_and_discovery(tmp_path, mode):
    value, pack, root, _put = _collection_pack(tmp_path, mode)
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    assert all(row["adapter_status"] == "SUPPORTED" for row in receipt["attempts"])
    for side in ("candidate", "comparator"):
        metrics = receipt["lane_metrics"][side]
        assert metrics["asset_coverage"]["value"] == metrics["late_script_coverage"]["value"] == 1
        assert metrics["collected_bytes"]["value"] == len(b"globalThis.asset=true;")
        assert metrics["request_count"]["value"] is None
    assert receipt["lane_metrics"]["candidate"]["discovery_coverage"]["value"] is None
    assert receipt["lane_metrics"]["comparator"]["discovery_coverage"]["value"] == 1
    assert "COLLECTION_NETWORK_TRACE_UNOBSERVED" in receipt["blockers"]
    assert "http://127.0.0.1" not in json.dumps(receipt)
    assert "globalThis.asset" not in json.dumps(receipt)
    assert not receipt["execution_authorized"] and not receipt["release_approved"]


def test_collection_missing_body_is_unknown_instead_of_a_zero_byte_success(tmp_path):
    value, pack, root, put = _collection_pack(tmp_path)
    output = json.loads((root / (pack["attempts"][1]["output_sha256"] + ".artifact")).read_bytes())
    output["response"].pop("body")
    output["response"]["content_length"] = 9999
    pack["attempts"][1]["output_sha256"] = put(_json(output))
    receipt = evidence.validate_comparison_evidence(value, pack, root)
    metrics = receipt["lane_metrics"]["comparator"]
    assert metrics["discovery_coverage"]["value"] == 1
    assert metrics["asset_coverage"]["value"] is metrics["collected_bytes"]["value"] is None


@pytest.mark.parametrize("fault", ["mode", "url", "body_size"])
def test_collection_contract_rejects_mode_and_oracle_resource_drift(tmp_path, fault):
    value, pack, root, put = _collection_pack(tmp_path)
    if fault == "mode":
        flags = json.loads((root / (value["comparator"]["flags_manifest_sha256"] + ".artifact")).read_bytes())
        flags["mode"] = "collection-headless"
        value["comparator"]["flags_manifest_sha256"] = put(flags)
    else:
        oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
        oracle["labels"][0]["url_sha256" if fault == "url" else "expected_body_bytes"] = "0" * 64 if fault == "url" else 9999
        value["oracle_manifest_sha256"] = put(oracle)
    _rebind(value, pack)
    with pytest.raises(ValueError):
        evidence.validate_comparison_evidence(value, pack, root)
