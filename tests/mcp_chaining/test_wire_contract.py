"""VAL-030 (schema/goldens for the wire envelopes) + VAL-031 (canonicalization, version matrix).

Phase I0 scope: the common non-crypto wire contract (success/error envelopes, availability union,
truncation, capability document) and the canonical serializer. The crypto DTO goldens that complete
VAL-030 land with phase I3/W2.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract import (
    ERROR_SCHEMA_VERSION,
    SUCCESS_SCHEMA_VERSION,
    AnalysisSubject,
    AvailabilityComponent,
    AvailabilityState,
    CanonicalizationError,
    CapabilityTier,
    Completeness,
    CompletenessComponent,
    ErrorCode,
    ErrorDetail,
    ErrorEnvelope,
    SuccessEnvelope,
    TotalItemsKnown,
    TotalItemsUnknown,
    Truncation,
    canonical_json_bytes,
    canonical_json_text,
    decoded_byte_digest,
    parse_strict_json,
)
from bundleInspector.mcp_server.contract.envelopes import ReasonCode
from bundleInspector.mcp_server.contract.schema_export import (
    JSON_SCHEMA_DIALECT,
    SCHEMA_MODELS,
    all_schemas,
)
from bundleInspector.mcp_server.privileged.wire import _OUTPUT_MODELS

GOLDEN = Path(__file__).parent / "golden"
SCHEMAS = GOLDEN / "schemas"


def _valid_truncation() -> Truncation:
    return Truncation(
        truncated=False,
        returned_items=0,
        total_items=TotalItemsKnown(state="known", value=0),
        estimated_context_tokens=8,
    )


def _valid_success() -> SuccessEnvelope:
    return SuccessEnvelope(
        request_id="request-0001",
        capability_tier=CapabilityTier.PASSIVE,
        subject=AnalysisSubject(analysis_id="analysis-0001"),
        completeness=Completeness(status="complete"),
        truncation=_valid_truncation(),
    )


# --- VAL-030: schemas and goldens ---------------------------------------------------------------


def test_generated_schemas_match_committed_goldens() -> None:
    generated = all_schemas()
    assert set(generated) == set(SCHEMA_MODELS)
    for name, schema in generated.items():
        committed = json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert schema == committed, f"schema drift for {name}; regenerate the golden"


def test_every_evidence_bearing_schema_reaches_evidence_ref() -> None:
    evidence_bearing = {
        "analysis_manifest",
        "finding_summary",
        "finding_context",
        "analysis_completeness_view",
        "finding_query_page",
        "source_slice",
        "provenance_view",
        "correlation_neighborhood_view",
        "request_contract_view",
        "flow_path_view",
    }

    for name in evidence_bearing:
        schema = all_schemas()[name]
        encoded = json.dumps(schema, sort_keys=True)
        assert '"EvidenceRef"' in encoded, name
        assert '"evidence_ref"' in encoded, name


def test_all_19_tool_outputs_have_the_exact_evidence_ref_reachability_set() -> None:
    evidence_bearing_tools = {
        "get_analysis_manifest",
        "query_findings",
        "get_finding_context",
        "get_completeness",
        "get_source_slice",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_flow_path",
    }

    def reaches_evidence_ref(node: object) -> bool:
        if isinstance(node, list):
            return any(reaches_evidence_ref(item) for item in node)
        if not isinstance(node, dict):
            return False
        properties = node.get("properties")
        return (
            isinstance(properties, dict)
            and "evidence_ref" in properties
        ) or any(reaches_evidence_ref(item) for item in node.values())

    assert len(_OUTPUT_MODELS) == 19
    reached = {
        name
        for name, model in _OUTPUT_MODELS.items()
        if reaches_evidence_ref(model.model_json_schema())
    }
    assert reached == evidence_bearing_tools


def test_every_schema_declares_the_2020_12_dialect() -> None:
    for name in SCHEMA_MODELS:
        schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert schema["$schema"] == JSON_SCHEMA_DIALECT


def test_every_dto_object_schema_is_closed() -> None:
    """Every named DTO ($def with properties) forbids additional properties (extra=forbid)."""
    for name in SCHEMA_MODELS:
        schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
        if "properties" in schema:
            assert schema.get("additionalProperties") is False, name
        for def_name, definition in schema.get("$defs", {}).items():
            if "properties" in definition:
                assert definition.get("additionalProperties") is False, f"{name}:{def_name}"


def test_success_and_error_envelopes_pin_schema_versions() -> None:
    assert _valid_success().schema_version == SUCCESS_SCHEMA_VERSION == "mcp-ai-1"
    error = ErrorEnvelope(
        request_id="r",
        error=ErrorDetail(code=ErrorCode.REVISION_CONFLICT, message="stale", retryable=True),
    )
    assert error.schema_version == ERROR_SCHEMA_VERSION == "mcp-ai-error-1"


def test_dtos_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        AnalysisSubject.model_validate({"analysis_id": "a", "unexpected": 1})
    payload = _valid_success().model_dump(mode="json")
    payload["unexpected"] = 1
    with pytest.raises(ValidationError):
        SuccessEnvelope.model_validate(payload)


def test_total_items_is_an_exact_tagged_union() -> None:
    ok = _valid_truncation().model_dump(mode="json")
    assert ok["total_items"] == {"state": "known", "value": 0}
    for bad in ({"state": "maybe", "value": 1}, {"value": 1}, {"state": "known"}, 5, "5"):
        payload = _valid_truncation().model_dump(mode="json")
        payload["total_items"] = bad
        with pytest.raises(ValidationError):
            Truncation.model_validate(payload)


@pytest.mark.parametrize("bad", [True, False, 1.5, "3", -1])
def test_security_integers_are_strict_and_non_negative(bad: object) -> None:
    payload = _valid_truncation().model_dump(mode="json")
    payload["returned_items"] = bad
    with pytest.raises(ValidationError):
        Truncation.model_validate(payload)


def test_envelopes_are_frozen() -> None:
    envelope = _valid_success()
    with pytest.raises(ValidationError):
        envelope.__setattr__("request_id", "changed")


# --- VAL-031: canonicalization vectors and version matrix ---------------------------------------


def _vectors() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in (GOLDEN / "canonicalization_vectors.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def test_canonicalization_vectors_are_byte_and_digest_stable() -> None:
    rows = _vectors()
    assert len(rows) >= 10
    names = [row["name"] for row in rows]
    assert len(names) == len(set(names))
    for row in rows:
        value = row["value"]
        assert canonical_json_text(value) == row["canonical"], row["name"]
        assert decoded_byte_digest(value) == row["digest"], row["name"]


def test_canonical_bytes_round_trip_through_strict_parser() -> None:
    for row in _vectors():
        canonical = canonical_json_bytes(row["value"])
        parsed = parse_strict_json(canonical)
        assert canonical_json_bytes(parsed) == canonical, row["name"]


def test_canonical_form_is_order_independent() -> None:
    assert canonical_json_text({"b": 1, "a": 2}) == canonical_json_text({"a": 2, "b": 1})
    assert canonical_json_text({"a": 2, "b": 1}) == '{"a":2,"b":1}'


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        {"key": float("-inf")},
        1.0,  # a finite float has no unique encoding (1 vs 1.0); rejected outright
        0.0,
        -0.0,
        {"n": 1.5},
        {("tuple",): 1},
        {1: "int-key"},
        {"n": (1 << 53)},
        {"bytes": b"raw"},
    ],
)
def test_canonicalizer_fails_closed_on_non_ijson_values(value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes(value)


def test_numbers_have_a_single_canonical_encoding() -> None:
    # Only exact integers are representable, so 'zero' and 'one' each have exactly one encoding.
    assert canonical_json_bytes(0) == b"0"
    assert canonical_json_bytes(1) == b"1"
    for equal_but_float in (0.0, -0.0, 1.0):
        with pytest.raises(CanonicalizationError):
            canonical_json_bytes(equal_but_float)


def test_canonicalizer_and_parser_reject_excessive_nesting() -> None:
    nested: list[object] = []
    cursor = nested
    for _ in range(200):
        child: list[object] = []
        cursor.append(child)
        cursor = child
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes(nested)
    with pytest.raises(CanonicalizationError):
        parse_strict_json(b"[" * 20000 + b"]" * 20000)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"state": AvailabilityState.AVAILABLE},  # available needs value + provenance
        {"state": AvailabilityState.AVAILABLE, "value": 1, "provenance_ref": "p", "reason_code": "r"},
        {"state": AvailabilityState.FAILED},  # non-available needs a reason_code
        {"state": AvailabilityState.FAILED, "reason_code": "r", "value": 1},  # ...and no value
        {"state": AvailabilityState.NOT_COLLECTED, "reason_code": "r", "provenance_ref": "p"},
    ],
)
def test_availability_component_rejects_invalid_state_shapes(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        AvailabilityComponent.model_validate({"name": "component", **kwargs})


def test_availability_component_accepts_valid_state_shapes() -> None:
    available = AvailabilityComponent(
        name="source_slice",
        state=AvailabilityState.AVAILABLE,
        value=42,
        provenance_ref="prov-1",
    )
    assert available.reason_code is None
    unavailable = AvailabilityComponent(
        name="runtime_observation",
        state=AvailabilityState.NOT_COLLECTED,
        reason_code="analysis_mode_local",
    )
    assert unavailable.value is None and unavailable.provenance_ref is None


@pytest.mark.parametrize(
    "reason",
    [
        r"C:\Users\alice\private\report.json",
        "/home/alice/project<secret>/report.json",
        "sk_live_secret_canary",
        "UNKNOWN_TOTAL_REASON",
        "PAGE_LIMIT",
    ],
)
def test_unknown_total_rejects_every_non_extent_reason(reason: str) -> None:
    with pytest.raises(ValidationError):
        TotalItemsUnknown(state="unknown", reason_code=reason)


@pytest.mark.parametrize(
    "reason",
    [
        ReasonCode.TOTAL_NOT_COMPUTED,
        ReasonCode.SOURCE_EXTENT_NOT_DISCLOSED,
        ReasonCode.REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED,
    ],
)
def test_unknown_total_accepts_exact_extent_reasons(reason: ReasonCode) -> None:
    unknown = TotalItemsUnknown(state="unknown", reason_code=reason)
    assert unknown.reason_code is reason


def test_truncation_reasons_are_closed_atomic_and_unique() -> None:
    base = {
        "returned_items": 1,
        "total_items": {"state": "known", "value": 2},
        "estimated_context_tokens": 10,
    }
    for payload in (
        {**base, "truncated": True, "reason_codes": []},
        {
            **base,
            "truncated": False,
            "reason_codes": ["PAGE_LIMIT"],
        },
        {
            **base,
            "truncated": True,
            "reason_codes": ["PAGE_LIMIT", "PAGE_LIMIT"],
        },
        {
            **base,
            "truncated": True,
            "reason_codes": ["analysis_mode_local"],
        },
        {
            **base,
            "truncated": True,
            "reason_codes": [r"C:\Users\alice\private"],
        },
    ):
        with pytest.raises(ValidationError):
            Truncation.model_validate(payload)


def test_completeness_component_rejects_cross_component_reason() -> None:
    with pytest.raises(ValidationError):
        CompletenessComponent(
            name="source_slice",
            state=AvailabilityState.UNAVAILABLE,
            reason_code=ReasonCode.REQUEST_CONTRACT_NOT_DETECTED,
        )
    component = CompletenessComponent(
        name="source_slice",
        state=AvailabilityState.TRUNCATED,
        reason_code=ReasonCode.SOURCE_SLICE_LIMIT,
    )
    assert component.reason_code is ReasonCode.SOURCE_SLICE_LIMIT


@pytest.mark.parametrize(
    "data",
    [
        b"\xef\xbb\xbf{}",  # BOM
        b'{"a":1,"a":2}',  # duplicate member
        b'{"a":NaN}',  # non-finite constant
        b"\xff\xfe",  # invalid UTF-8
        b'{"a":}',  # invalid JSON
    ],
)
def test_strict_parser_fails_closed(data: bytes) -> None:
    with pytest.raises(CanonicalizationError):
        parse_strict_json(data)


def test_lone_surrogate_is_rejected() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes({"bad": "\ud800"})


def test_version_matrix_rejects_unknown_major_and_enum() -> None:
    # Unknown schema_version major fails closed (Literal pin).
    payload = _valid_success().model_dump(mode="json")
    payload["schema_version"] = "mcp-ai-2"
    with pytest.raises(ValidationError):
        SuccessEnvelope.model_validate(payload)
    # Unknown security enum (error code) fails closed.
    with pytest.raises(ValidationError):
        ErrorDetail.model_validate({"code": "TEAPOT", "message": "m", "retryable": False})
