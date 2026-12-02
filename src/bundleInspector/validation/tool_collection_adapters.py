"""Offline B-COLLECT observations with no inferred traffic or missing-body bytes.

Frozen URLs are matched exactly and immediately replaced with digests. A request
row/provenance path is discovery only. Completed asset coverage requires a successful
response and a body identity matching the frozen resource; missing bodies remain
unknown. Bytes count emitted body bytes, never Content-Length or request estimates.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import StrictBool, model_validator

from bundleInspector.validation.tool_comparison import Digest, NonnegativeInt, _ClosedModel
from bundleInspector.validation.tool_output_adapters import strict_json

KATANA_REVISION = "256346a046bd63a96dd1df4db6ff878d0dce68f3"
KATANA_ADAPTER = "katana-collection-jsonl-v1"
NATIVE_COLLECTION_ADAPTER = "bundleinspector-collection-json-v1"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 20_000
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def adapter_implementation_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class NativeCollectionFlagsV1(_ClosedModel):
    schema_revision: Literal["native-collection-flags-v1"]
    mode: Literal["collection-standard", "collection-headless"]
    include_raw_assets: StrictBool


class KatanaFlagsV1(_ClosedModel):
    schema_revision: Literal["katana-collection-flags-v1"]
    mode: Literal["collection-standard", "collection-headless"]
    jsonl: StrictBool
    exclude_output_fields: tuple[()]

    @model_validator(mode="after")
    def json_observations(self) -> KatanaFlagsV1:
        if not self.jsonl:
            raise ValueError("katana_requires_jsonl_observations")
        return self


class CollectionRecordV1(_ClosedModel):
    resource_sha256: Digest
    url_sha256: Digest
    discovered: StrictBool
    response_observed: StrictBool
    collected: StrictBool | None
    body_bytes: NonnegativeInt | None
    body_sha256: Digest | None

    @model_validator(mode="after")
    def observed_body(self) -> CollectionRecordV1:
        if not self.discovered:
            raise ValueError("collection_record_requires_discovery")
        if not self.response_observed and (
            self.collected is not False or self.body_bytes is not None or self.body_sha256 is not None
        ):
            raise ValueError("discovery_is_not_a_collected_response")
        if self.body_bytes is not None and self.body_sha256 is None:
            raise ValueError("body_bytes_require_body_identity")
        if self.collected is True and self.body_sha256 != self.resource_sha256:
            raise ValueError("collected_resource_identity_mismatch")
        return self

    def key(self) -> tuple[str, str]:
        return self.resource_sha256, self.url_sha256


@dataclass(frozen=True)
class AdaptedCollection:
    records: tuple[CollectionRecordV1, ...]
    unsupported_kinds: tuple[str, ...]
    request_count: None = None
    metric_capabilities: tuple[str, ...] = (
        "discovery_coverage", "asset_coverage", "late_script_coverage", "collected_bytes",
    )


def _inputs(data: bytes, resources: dict[str, str]) -> None:
    if type(data) is not bytes or len(data) > MAX_OUTPUT_BYTES:
        raise ValueError("collection_output_size_limit")
    if type(resources) is not dict or not 1 <= len(resources) <= 256:
        raise ValueError("invalid_collection_resource_manifest")
    for url, digest in resources.items():
        if (
            type(url) is not str or not 1 <= len(url) <= 4096
            or any(character in url for character in "\r\n\x00")
            or type(digest) is not str or _DIGEST.fullmatch(digest) is None
        ):
            raise ValueError("invalid_collection_resource_manifest")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.fragment:
            raise ValueError("invalid_collection_resource_url")


def _identity(url: object, resources: dict[str, str]) -> tuple[str, str]:
    if type(url) is not str or url not in resources:
        raise ValueError("collection_resource_not_in_frozen_input")
    return resources[url], hashlib.sha256(url.encode("utf-8", errors="strict")).hexdigest()


def _record(
    url: object, resources: dict[str, str], *, status: object = None,
    body: bytes | None = None, digest: object = None, failed: bool = False,
) -> CollectionRecordV1:
    identity, url_digest = _identity(url, resources)
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("invalid_collection_response_status")
    response = status is not None
    if digest is not None and (type(digest) is not str or _DIGEST.fullmatch(digest) is None):
        raise ValueError("invalid_collection_body_digest")
    observed_hash = hashlib.sha256(body).hexdigest() if body is not None else digest
    if digest is not None and body is not None and observed_hash != digest:
        raise ValueError("native_collection_body_hash_mismatch")
    collected: bool | None
    if status is None or failed or not 200 <= status < 300:
        collected = False
    else:
        collected = observed_hash == identity if observed_hash is not None else None
    return CollectionRecordV1(
        resource_sha256=identity, url_sha256=url_digest, discovered=True,
        response_observed=response, collected=collected,
        body_bytes=len(body) if body is not None else None, body_sha256=observed_hash,
    )


def adapt_native_collection(data: bytes, resources: dict[str, str], *, flags: object) -> AdaptedCollection:
    """Native Report asset observations; provenance aliases establish discovery only."""
    try:
        _inputs(data, resources)
        config = NativeCollectionFlagsV1.model_validate(flags)
        report = strict_json(data)
        if (
            type(report) is not dict or type(report.get("assets")) is not list
            or report.get("errors") != []
            or type(report.get("completeness")) is not dict
            or report["completeness"].get("status") != "complete"
            or report["completeness"].get("issues") != []
            or len(report["assets"]) > MAX_RECORDS
        ):
            raise ValueError("invalid_native_collection_report")
        records, unsupported = [], {
            "request_count_unobserved", "network_trace_unobserved",
            "native_discovery_population_unobserved",
        }
        capabilities = {"asset_coverage", "late_script_coverage", "collected_bytes"}
        for asset in report["assets"]:
            if type(asset) is not dict or asset.get("source") not in {"static", "headless", "manifest"}:
                raise ValueError("invalid_native_collection_asset")
            status = asset.get("status_code")
            if status is None:
                # A serialized default or absent status cannot prove a response.
                record = _record(asset.get("url"), resources)
                unsupported.add("native_response_unobserved")
                capabilities -= {"asset_coverage", "late_script_coverage", "collected_bytes"}
            else:
                content = asset.get("content")
                body = None
                if config.include_raw_assets and content is not None:
                    if type(content) is not str:
                        raise ValueError("invalid_native_collection_body")
                    body = base64.b64decode(content, validate=True)
                    if type(asset.get("size")) is not int or len(body) != asset["size"]:
                        raise ValueError("native_collection_body_size_mismatch")
                if body is None:
                    unsupported.add("response_body_bytes_unobserved")
                content_hash = asset.get("content_hash")
                if content_hash is not None and type(content_hash) is not str:
                    raise ValueError("invalid_native_collection_hash")
                record = _record(
                    asset.get("url"), resources, status=status, body=body,
                    digest=content_hash or None,
                )
            records.append(record)
            provenance = asset.get("provenance", [])
            if type(provenance) is not list or len(provenance) > MAX_RECORDS:
                raise ValueError("invalid_native_collection_provenance")
            for entry in provenance:
                if type(entry) is not dict:
                    raise ValueError("invalid_native_collection_provenance")
                if entry.get("url") != asset.get("url"):
                    records.append(_record(entry.get("url"), resources))
            if len(records) > MAX_RECORDS:
                raise ValueError("collection_output_record_limit")
        return AdaptedCollection(
            tuple(records), tuple(sorted(unsupported)), metric_capabilities=tuple(sorted(capabilities)),
        )
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_native_collection_output") from None


def adapt_katana_collection(data: bytes, resources: dict[str, str], *, flags: object) -> AdaptedCollection:
    """Pinned Katana Result JSONL; neither content_length nor raw HTTP is byte evidence."""
    try:
        _inputs(data, resources)
        KatanaFlagsV1.model_validate(flags)
        records: list[CollectionRecordV1] = []
        unsupported = {"request_count_unobserved", "network_trace_unobserved"}
        for line in data.splitlines():
            if not line.strip() or len(records) >= MAX_RECORDS:
                raise ValueError("invalid_katana_jsonl")
            row = strict_json(line)
            if type(row) is not dict or type(row.get("request")) is not dict:
                raise ValueError("invalid_katana_request")
            url = row["request"].get("endpoint")
            response = row.get("response")
            error = row.get("error", "")
            if type(error) is not str:
                raise ValueError("invalid_katana_error")
            if error:
                unsupported.add("collection_error_observed")
            if response is None:
                records.append(_record(url, resources))
                continue
            if type(response) is not dict or "status_code" not in response:
                raise ValueError("invalid_katana_response")
            body = None
            if "body" in response:
                if type(response["body"]) is not str:
                    raise ValueError("invalid_katana_body")
                body = response["body"].encode("utf-8", errors="strict")
            else:
                unsupported.add("response_body_bytes_unobserved")
            records.append(_record(
                url, resources, status=response["status_code"], body=body, failed=bool(error),
            ))
        return AdaptedCollection(tuple(records), tuple(sorted(unsupported)))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_katana_collection_output") from None
