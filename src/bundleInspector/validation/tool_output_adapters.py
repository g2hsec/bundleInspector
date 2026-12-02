"""Offline B-URL adapters. Parse supplied bytes; never invoke the named tools."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, NoReturn

from pydantic import Field, StrictBool, StrictInt, StrictStr, model_validator

from bundleInspector.validation.tool_comparison import (
    Digest,
    NonnegativeInt,
    _ClosedModel,
    _unique_object,
)

JSLUICE_REVISION = "0ddfab153e060a9eeaded4d8669233f7c071e7e4"
JSLUICE_ADAPTER = "jsluice-urls-jsonl-v2"
NATIVE_ADAPTER = "bundleinspector-endpoints-json-v2"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 20_000
Text = Annotated[StrictStr, Field(max_length=16_384)]
CoordinateBase = Annotated[StrictInt, Field(ge=0, le=1)]


def strict_json(data: bytes) -> object:
    def reject_constant(_value: str) -> NoReturn:
        raise ValueError("nonfinite_json_value")

    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=reject_constant)


def adapter_implementation_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class EndpointLocationV1(_ClosedModel):
    """Explicit coordinates whose basis and units must match before comparison."""

    basis: Literal["raw", "normalized", "original"]
    line_base: CoordinateBase
    column_base: CoordinateBase
    column_unit: Literal["utf8_byte", "utf16_code_unit", "unicode_code_point"]
    line: NonnegativeInt
    column: NonnegativeInt | None = None

    @model_validator(mode="after")
    def coordinates_at_or_above_base(self) -> EndpointLocationV1:
        if self.line < self.line_base or self.column is not None and self.column < self.column_base:
            raise ValueError("source_location_before_coordinate_base")
        return self

    def coordinate_system(self) -> tuple[str, int, int, str]:
        return self.basis, self.line_base, self.column_base, self.column_unit


class EndpointRecordV1(_ClosedModel):
    source_sha256: Digest
    url: Annotated[StrictStr, Field(min_length=1, max_length=16_384)]
    # A static candidate classification is not a claim that the request executes.
    semantic_kind: Text
    producer_kind: Text
    method: Text | None
    query_parameters: tuple[Text, ...] | None
    body_parameters: tuple[Text, ...] | None
    source_location: EndpointLocationV1 | None = None

    def endpoint_key(self) -> tuple[str, str, str]:
        return self.source_sha256, self.semantic_kind, self.url


class _JSLuiceURL(_ClosedModel):
    url: Annotated[StrictStr, Field(min_length=1, max_length=16_384)]
    queryParams: Annotated[tuple[Text, ...], Field(max_length=2048)]
    bodyParams: Annotated[tuple[Text, ...], Field(max_length=2048)]
    method: Text
    type: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    headers: dict[Text, Text] | None = None
    contentType: Text | None = None
    source: Text | None = None


class JSLuiceFlagsV1(_ClosedModel):
    """Pinned normalization-relevant CLI options, never an executable command."""

    schema_revision: Literal["jsluice-urls-flags-v1"]
    mode: Literal["urls"]
    expression_placeholder: Literal["EXPR"]
    resolve_paths: None
    unique: StrictBool
    ignore_strings: StrictBool
    include_source: StrictBool


@dataclass(frozen=True)
class AdaptedEndpoints:
    records: tuple[EndpointRecordV1, ...]
    unsupported_kinds: tuple[str, ...]
    ignored_nonendpoint_records: int = 0
    metric_capabilities: tuple[str, ...] = ("request_method_accuracy", "request_parameter_accuracy")


def _native_body_parameters(contract: object) -> tuple[str, ...] | None:
    body = contract.get("body") if type(contract) is dict else None
    if type(body) is not dict or type(body.get("shape")) is not dict:
        return None
    shape = body["shape"]
    if "__truncated__" in shape:
        return None
    if body.get("kind") == "none" and not shape:
        return ()
    if body.get("kind") in {"json", "form", "urlencoded"} and shape:
        return tuple(shape)
    # Native empty json/form shapes also represent unresolved runtime bodies.
    # Only the explicit `none` kind establishes an observed empty parameter set.
    return None


def _bound_source(filename: object, sources: dict[str, str]) -> str:
    if type(filename) is not str or filename not in sources:
        raise ValueError("output_source_not_in_frozen_input")
    return sources[filename]


def adapt_jsluice_urls(data: bytes, sources: dict[str, str]) -> AdaptedEndpoints:
    """The pinned URL struct/CLI format, without resolving paths or EXPR tokens."""
    if len(data) > MAX_OUTPUT_BYTES:
        raise ValueError("tool_output_size_limit")
    records: list[EndpointRecordV1] = []
    unsupported = set()
    for line in data.splitlines():
        if not line.strip():
            raise ValueError("empty_jsonl_record")
        if len(records) >= MAX_RECORDS:
            raise ValueError("tool_output_record_limit")
        value = _JSLuiceURL.model_validate(strict_json(line))
        kind = {
            "fetch": "request_candidate",
            "locationAssignment": "navigation_candidate",
            "locationReplacement": "navigation_candidate",
            "window.open": "navigation_candidate",
            "stringLiteral": "literal_candidate",
        }.get(value.type)
        if kind is None:
            kind = "jsluice:" + value.type
            unsupported.add("unmapped_jsluice_kind")
        if "EXPR" in value.url:
            # The wire format cannot distinguish a real literal EXPR from its
            # expression placeholder. Neither is silently made a literal match.
            kind = "ambiguous_expression:" + kind
            unsupported.add("ambiguous_expression_semantics")
        records.append(EndpointRecordV1(
            source_sha256=_bound_source(value.filename, sources), url=value.url,
            semantic_kind=kind, producer_kind=value.type,
            method=value.method or None,
            query_parameters=value.queryParams, body_parameters=value.bodyParams,
        ))
    return AdaptedEndpoints(tuple(records), tuple(sorted(unsupported)))


def adapt_native_endpoints(data: bytes, sources: dict[str, str]) -> AdaptedEndpoints:
    """Read native Report JSON fields without hydrating models or private authority.

    A caller pins the native tool bytes separately. Only api_endpoint request
    candidates have a shared semantic mapping in this first adapter; route,
    websocket, GraphQL and generic path records remain explicitly unsupported.
    """
    if len(data) > MAX_OUTPUT_BYTES:
        raise ValueError("tool_output_size_limit")
    report = strict_json(data)
    if type(report) is not dict or type(report.get("findings")) is not list:
        raise ValueError("invalid_native_report")
    completeness = report.get("completeness")
    if (
        type(completeness) is not dict or completeness.get("status") != "complete"
        or completeness.get("issues") != [] or report.get("errors") != []
    ):
        raise ValueError("native_output_not_complete")
    if len(report["findings"]) > MAX_RECORDS:
        raise ValueError("tool_output_record_limit")
    records = []
    unsupported = set()
    ignored = 0
    for finding in report["findings"]:
        if type(finding) is not dict or type(finding.get("category")) is not str:
            raise ValueError("invalid_native_finding")
        if finding["category"] != "endpoint":
            ignored += 1
            continue
        evidence = finding.get("evidence")
        metadata = finding.get("metadata", {})
        if type(evidence) is not dict or type(metadata) is not dict:
            raise ValueError("invalid_native_endpoint_evidence")
        # Reporter substitutions of original map locations need a separate map adapter.
        if evidence.get("original_file_url") or "normalized_evidence" in metadata:
            raise ValueError("native_mapped_source_not_supported")
        source = _bound_source(evidence.get("file_url"), sources)
        if evidence.get("file_hash") != source:
            raise ValueError("native_endpoint_source_hash_mismatch")
        producer = finding.get("value_type")
        if type(producer) is not str or not producer:
            raise ValueError("invalid_native_endpoint_type")
        kind = "request_candidate" if producer == "api_endpoint" else "native:" + producer
        if producer != "api_endpoint":
            unsupported.add("unmapped_native_kind")
        url = finding.get("extracted_value")
        if type(url) is not str:
            raise ValueError("invalid_native_endpoint_url")
        if type(url) is str and "${" in url:
            kind = "ambiguous_expression:" + kind
            unsupported.add("ambiguous_expression_semantics")
        contract = metadata.get("request_contract")
        query = contract.get("query_params") if type(contract) is dict else None
        method = metadata.get("method")
        contract_method = contract.get("method") if type(contract) is dict else None
        if method is None:
            method = contract_method
        elif contract_method is not None and contract_method != method:
            method = None
        records.append(EndpointRecordV1(
            source_sha256=source, url=url,
            semantic_kind=kind, producer_kind=producer,
            method=method,
            query_parameters=tuple(query) if type(query) is dict and "__truncated__" not in query else None,
            body_parameters=_native_body_parameters(contract),
            # Stock Evidence does not declare raw/normalized/original basis,
            # coordinate bases, or column units. Numbers alone cannot establish
            # a comparable location, even when they equal the oracle numbers.
            source_location=None,
        ))
    return AdaptedEndpoints(
        tuple(records), tuple(sorted(unsupported)), ignored,
    )
