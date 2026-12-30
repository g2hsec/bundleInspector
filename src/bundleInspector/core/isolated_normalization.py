"""Pure normalization in the existing bounded, killable asset workers.

Only source hydration, decoding, beautification and line mapping run here.
Network access, metadata persistence and durable normalization acknowledgement
remain with the caller. Results carry one byte body, never the original and
normalized text together, and are released after the parent callback.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from bundleInspector.config import Config
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerFailure,
    run_configured_asset_slots,
)
from bundleInspector.core.source_limits import CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.normalizer.beautify import Beautifier, NormalizationLevel
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.worker_transport import WorkerResourceError

_artifacts: ArtifactStore | None = None
_beautifier: Beautifier | None = None
_beautify = True
_max_bytes = 0
# The largest stored body (a chunked artifact above 64 MiB, F-05 §8); the result's transport is
# held to `performance.serialized_payload_max_mib` on its own.
_MAX_SOURCE_BYTES = CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
_FAILURES = {"asset_source_unavailable", "normalization_source_identity_mismatch", "normalization_failed"}


@dataclass(frozen=True)
class NormalizationRequest:
    index: int
    asset: JSAsset = field(repr=False)
    mode: Literal["remote", "local"] = "remote"
    content: bytes | None = field(default=None, repr=False)
    source: SourceReference | None = None


@dataclass
class NormalizedAssetResult:
    index: int
    asset_id: str
    content_hash: str
    source_hash: str
    content: bytes | None = field(default=None, repr=False)
    normalized_hash: str | None = None
    line_mapper: LineMapper | None = field(default=None, repr=False)
    failure_code: str | None = None
    fatal_storage_error: bool = False
    skip_reason: str = ""


def initialize_normalization_worker(
    beautify: bool, max_bytes: int, artifact_path: Path | None,
) -> None:
    global _artifacts, _beautifier, _beautify, _max_bytes
    _artifacts = ArtifactStore.attach(artifact_path) if artifact_path is not None else None
    _beautifier = Beautifier()
    _beautify, _max_bytes = beautify, max_bytes


def normalize_asset_task(request: NormalizationRequest) -> NormalizedAssetResult:
    asset = request.asset
    source_hash = asset.normalized_hash or asset.content_hash
    result = NormalizedAssetResult(request.index, asset.id, asset.content_hash, source_hash)
    content = request.content
    if request.source is not None:
        try:
            if type(request.source) is not SourceReference or _artifacts is None or content is not None:
                raise SourceUnavailable()
            content = asyncio.run(request.source.load(_artifacts, asset))
        except (AtomicCommitError, UnsafePathError):
            result.fatal_storage_error = True
            return result
        except MemoryError:
            raise
        except Exception:
            result.failure_code = "asset_source_unavailable"
            return result
    if (
        request.mode not in {"remote", "local"}
        or type(content) is not bytes
        or len(content) != asset.size
        or len(content) > _MAX_SOURCE_BYTES
        or hashlib.sha256(content).hexdigest() != source_hash
    ):
        result.failure_code = "normalization_source_identity_mismatch"
        return result

    # The local disabled path has always retained the original encoding and no
    # new line mapper. Remote normalization historically creates UTF-8 identity
    # output and a mapper even when beautification is disabled.
    if not _beautify and request.mode == "local":
        result.content = content
        result.normalized_hash = asset.normalized_hash
        result.skip_reason = "disabled"
        return result
    skip_reason = (
        "disabled" if not _beautify
        else "language hint"
        if request.mode == "local" and asset.language_hint in {"jsx", "typescript", "tsx"}
        else "size limit" if _max_bytes > 0 and len(content) > _max_bytes
        else ""
    )
    assert _beautifier is not None
    normalized = _beautifier.beautify(
        decode_js_bytes(content, encoding=asset_text_encoding(asset)),
        level=NormalizationLevel.NONE if skip_reason else None,
    )
    if not normalized.success:
        # Beautifier's exception text can contain source. Do not send it back or
        # acknowledge its fallback as a completed normalization.
        result.failure_code = "normalization_failed"
        return result
    body = normalized.content.encode("utf-8")
    if len(body) > _MAX_SOURCE_BYTES:
        raise WorkerResourceError("asset_normalization_output_limit")
    result.content = body
    result.normalized_hash = hashlib.sha256(body).hexdigest()
    result.line_mapper = normalized.line_mapper
    result.skip_reason = skip_reason
    return result


def _request(
    index: int, asset: JSAsset, source: SourceReference | None, mode: Literal["remote", "local"],
) -> NormalizationRequest:
    return NormalizationRequest(
        index=index,
        asset=asset.model_copy(update={
            # Keep a contradictory live body visible to SourceReference.load;
            # an invalid descriptor must not silently replace the parent input.
            "content": asset.content if source is not None else b"",
            "sourcemap_content": None,
        }),
        mode=mode,
        content=asset.content if source is None else None,
        source=source,
    )


def _validate_result(
    outcome: SlotOutcome, asset: JSAsset, *, mode: str, beautify: bool,
) -> NormalizedAssetResult:
    result = outcome.value
    if (
        type(result) is not NormalizedAssetResult
        or type(result.index) is not int
        or result.index != outcome.index
        or (result.asset_id, result.content_hash, result.source_hash)
        != (asset.id, asset.content_hash, asset.normalized_hash or asset.content_hash)
        or type(result.fatal_storage_error) is not bool
        or type(result.skip_reason) is not str
        or result.skip_reason not in {"", "disabled", "size limit", "language hint"}
    ):
        raise WorkerFailure("normalization_result_identity_invalid")
    if result.fatal_storage_error:
        raise WorkerFailure("normalization_storage_integrity_failed")
    if result.failure_code is not None:
        if (
            type(result.failure_code) is not str or result.failure_code not in _FAILURES
            or result.content is not None
            or result.line_mapper is not None or result.normalized_hash is not None
        ):
            raise WorkerFailure("normalization_result_invalid")
        return result
    if type(result.content) is not bytes or len(result.content) > _MAX_SOURCE_BYTES:
        raise WorkerFailure("normalization_result_invalid")
    source_hash = result.normalized_hash or result.content_hash
    if hashlib.sha256(result.content).hexdigest() != source_hash:
        raise WorkerFailure("normalization_result_content_invalid")
    if mode == "local" and not beautify:
        if result.normalized_hash != asset.normalized_hash or result.line_mapper is not None:
            raise WorkerFailure("normalization_result_invalid")
    else:
        mapper = result.line_mapper
        if type(result.normalized_hash) is not str or type(mapper) is not LineMapper:
            raise WorkerFailure("normalization_result_invalid")
        for mapping in mapper.mappings:
            if type(mapping) is not LineMapping or any(
                type(value) is not int or value < minimum
                for value, minimum in (
                    (mapping.original_line, 1), (mapping.original_column, 0),
                    (mapping.normalized_line, 1), (mapping.normalized_column, 0),
                )
            ):
                raise WorkerFailure("normalization_result_mapping_invalid")
    return result


async def run_isolated_normalization(
    assets: list[JSAsset],
    *,
    config: Config,
    artifact_path: Path | None,
    source_references: dict[str, SourceReference],
    mode: Literal["remote", "local"],
    on_result: Callable[[SlotOutcome], Awaitable[bool | None]],
) -> None:
    """Normalize with one reusable pool and a serialized parent-owned writer.

The caller applies a validated result and decides when persistence authorizes
an ACK. Failed tasks retain their input unchanged. Cancellation and uncertain
worker cleanup propagate through the shared executor; no replacement work is
admitted after cancellation, and no result-body list is retained here.
"""
    if mode not in {"remote", "local"}:
        raise ValueError("normalization_mode_invalid")
    delivered: set[int] = set()

    async def receive(outcome: SlotOutcome) -> bool | None:
        if (
            type(outcome.index) is not int or not 0 <= outcome.index < len(assets)
            or outcome.index in delivered
        ):
            raise WorkerFailure("normalization_result_identity_invalid")
        if outcome.error is None:
            _validate_result(
                outcome, assets[outcome.index], mode=mode, beautify=config.parser.beautify,
            )
        acknowledged = await on_result(outcome)
        delivered.add(outcome.index)
        return acknowledged

    await run_configured_asset_slots(
        normalize_asset_task,
        (_request(index, asset, source_references.get(asset.id), mode)
         for index, asset in enumerate(assets)),
        config=config,
        initializer=initialize_normalization_worker,
        initargs=(config.parser.beautify, config.parser.beautify_max_bytes, artifact_path),
        on_result=receive,
        retain_values=False,
        referenced_input_bytes=lambda request: request.source.size if request.source else 0,
    )
    if len(delivered) != len(assets):
        raise WorkerFailure("normalization_result_missing")
