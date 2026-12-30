"""Local source-map preparation inside the existing bounded asset workers.

The controller receives only checked references and closed diagnostics. Source
text, inline decoding and the parsed map stay in the child. Native local maps
can be reconstructed from their authenticated raw artifact by analysis workers.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from bundleInspector.config import Config
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerFailure,
    run_configured_asset_slots,
)
from bundleInspector.core.source_limits import CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import (
    ParsedSourceMapReference,
    SourceMapReference,
    SourceMapUnavailable,
)

_artifacts: ArtifactStore | None = None
_RESOLVER_HOOKS = {
    name: getattr(SourceMapResolver, name) for name, value in vars(SourceMapResolver).items()
    if callable(value) or name.startswith("MAX_") or name.endswith("_PATTERN")
}
_STORE_HOOKS = {
    name: getattr(ArtifactStore, name) for name, value in vars(ArtifactStore).items()
    if callable(value)
}
_DIAGNOSTICS = {"vlq_unterminated_value", "vlq_invalid_character", "vlq_value_too_long"}
_PARSE_FAILURES = {
    "invalid_map_encoding", "local_external_map_unavailable", "local_map_artifact_unavailable",
    "inline_decode_or_parse_error", "malformed_sourcemap", "response_too_large",
}
_INPUT_FAILURES = {"asset_source_unavailable", "asset_sourcemap_unavailable"}


def supports_local_sourcemap_worker(store: ArtifactStore, resolver_type: type) -> bool:
    """Leave custom storage, resolver hooks and changed limits on their caller path."""
    return (
        type(store) is ArtifactStore and resolver_type is SourceMapResolver
        and all(getattr(resolver_type, name, None) is value for name, value in _RESOLVER_HOOKS.items())
        and all(
            name not in vars(store) and getattr(type(store), name, None) is value
            for name, value in _STORE_HOOKS.items()
        )
    )


@dataclass(frozen=True)
class LocalSourceMapRequest:
    index: int
    asset: JSAsset = field(repr=False)
    source: SourceReference | None = None
    raw_map: SourceMapReference | None = None
    # The map size limit the controller decided (F-05: lifted for local first-party input); None
    # keeps the resolver's own bound. The resolver's class limits are never changed for a worker.
    max_sourcemap_bytes: int | None = None

    @property
    def referenced_bytes(self) -> int:
        return (self.source.size if self.source else 0) + (self.raw_map.size if self.raw_map else 0)


@dataclass(frozen=True)
class LocalSourceMapResult:
    index: int
    asset_id: str
    content_hash: str
    source_hash: str
    status: str
    parsed: ParsedSourceMapReference | None = None
    reason: str | None = None
    diagnostics: tuple[str, ...] = ()


def initialize_sourcemap_worker(artifact_path: Path) -> None:
    global _artifacts
    _artifacts = ArtifactStore.attach(artifact_path)


def prepare_local_sourcemap_task(request: LocalSourceMapRequest) -> LocalSourceMapResult:
    asset = request.asset

    def result(
        status: str, *, parsed: ParsedSourceMapReference | None = None,
        reason: str | None = None, diagnostics: tuple[str, ...] = (),
    ) -> LocalSourceMapResult:
        return LocalSourceMapResult(
            request.index, asset.id, asset.content_hash,
            asset.normalized_hash or asset.content_hash, status,
            parsed=parsed, reason=reason, diagnostics=diagnostics,
        )

    assert _artifacts is not None
    try:
        body = asset.content
        if request.source is not None:
            if type(request.source) is not SourceReference:
                raise SourceUnavailable()
            body = asyncio.run(request.source.load(_artifacts, asset))
        if (
            type(body) is not bytes or len(body) != asset.size
            # A script body may be a chunked artifact (F-05 §8).
            or len(body) > CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
            or hashlib.sha256(body).hexdigest() != (asset.normalized_hash or asset.content_hash)
        ):
            raise SourceUnavailable()
        raw = asset.sourcemap_content
        if request.raw_map is not None:
            if type(request.raw_map) is not SourceMapReference:
                raise SourceMapUnavailable()
            raw = asyncio.run(request.raw_map.load(_artifacts, asset))
    except (AtomicCommitError, UnsafePathError):
        return result("fatal")
    except (SourceUnavailable, SourceMapUnavailable) as exc:
        return result("input_failed", reason=str(exc))

    resolver = SourceMapResolver(max_sourcemap_bytes=request.max_sourcemap_bytes)
    info = None
    reason = None
    if raw is not None:
        try:
            info = resolver.parse_content(decode_js_bytes(raw), url=asset.sourcemap_url)
        except (UnicodeError, ValueError):
            reason = "invalid_map_encoding"
    else:
        source = decode_js_bytes(body, encoding=asset_text_encoding(asset))
        reference = resolver.find_sourcemap_url(source)
        if reference and reference.lower().startswith("data:"):
            # Calling resolve on an arbitrary data: value could enter its fetch
            # path. Local preparation never performs network I/O.
            match = resolver.DATA_SOURCEMAP_PATTERN.match(reference)
            if match is None:
                return result("fallback")
            info = resolver._parse_inline_sourcemap(
                match.group("payload"), base64_encoded=bool(match.group("base64")),
            )
            if info is None:
                reason = "inline_decode_or_parse_error"
        elif reference:
            reason = "local_external_map_unavailable"
        elif asset.has_sourcemap or asset.sourcemap_hash:
            reason = "local_map_artifact_unavailable"
    if info is None:
        if reason is None and resolver.last_diagnostic.status == "failed":
            reason = resolver.last_diagnostic.reason or "malformed_sourcemap"
        return result("failed" if reason else "not_found", reason=reason)

    if raw is None:
        raw = info.content.encode("utf-8") if info.content is not None else None
    if raw is None:
        return result("fallback")
    raw_reference = SourceMapReference(
        asset.id, asset.content_hash, hashlib.sha256(raw).hexdigest(), len(raw),
    )
    parsed = ParsedSourceMapReference.from_info(raw_reference, info)
    if parsed is None:
        return result("fallback")
    try:
        if request.raw_map is None:
            stored_hash = asyncio.run(_artifacts.store_sourcemap(raw, asset.content_hash))
            if stored_hash != raw_reference.map_digest[:16]:
                raise SourceMapUnavailable()
    except (AtomicCommitError, UnsafePathError):
        return result("fatal")
    except MemoryError:
        raise
    except Exception:
        # An ordinary write failure preserves the established in-memory path.
        return result("fallback")
    return result("resolved", parsed=parsed, diagnostics=tuple(sorted(set(info.diagnostics))))


def _validate_result(outcome: SlotOutcome, asset: JSAsset) -> LocalSourceMapResult:
    result = outcome.value
    if (
        type(result) is not LocalSourceMapResult or type(result.index) is not int
        or result.index != outcome.index
        or (result.asset_id, result.content_hash, result.source_hash)
        != (asset.id, asset.content_hash, asset.normalized_hash or asset.content_hash)
        or type(result.status) is not str
        or result.status not in {"not_found", "resolved", "failed", "input_failed", "fallback", "fatal"}
        or (result.reason is not None and type(result.reason) is not str)
        or type(result.diagnostics) is not tuple
        or any(type(code) is not str or code not in _DIAGNOSTICS for code in result.diagnostics)
        or len(result.diagnostics) > len(_DIAGNOSTICS)
    ):
        raise WorkerFailure("sourcemap_result_identity_invalid")
    if result.status == "fatal":
        raise WorkerFailure("sourcemap_storage_integrity_failed")
    if result.status == "resolved":
        parsed = result.parsed
        if (
            type(parsed) is not ParsedSourceMapReference
            or type(parsed.source) is not SourceMapReference
            or (parsed.source.asset_id, parsed.source.content_hash) != (asset.id, asset.content_hash)
            or (parsed.url is not None and type(parsed.url) is not str)
            or type(parsed.is_inline) is not bool or result.reason is not None
            or parsed.url != (None if parsed.is_inline else asset.sourcemap_url)
        ):
            raise WorkerFailure("sourcemap_result_reference_invalid")
        try:
            parsed.source.__post_init__()
        except SourceMapUnavailable:
            raise WorkerFailure("sourcemap_result_reference_invalid") from None
    elif (
        result.parsed is not None or result.diagnostics
        or (result.status == "failed" and result.reason not in _PARSE_FAILURES)
        or (result.status == "input_failed" and result.reason not in _INPUT_FAILURES)
        or (result.status not in {"failed", "input_failed"} and result.reason is not None)
    ):
        raise WorkerFailure("sourcemap_result_invalid")
    return result


async def run_local_sourcemap_preparation(
    assets: list[JSAsset], *, config: Config, artifact_path: Path,
    source_references: dict[str, SourceReference],
    sourcemap_references: dict[str, SourceMapReference],
    on_result: Callable[[SlotOutcome], Awaitable[bool | None]],
    max_sourcemap_bytes: int | None = None,
) -> None:
    delivered: set[int] = set()

    async def receive(outcome: SlotOutcome) -> bool | None:
        if (
            type(outcome.index) is not int or not 0 <= outcome.index < len(assets)
            or outcome.index in delivered
        ):
            raise WorkerFailure("sourcemap_result_identity_invalid")
        if outcome.error is None:
            result = _validate_result(outcome, assets[outcome.index])
            existing = sourcemap_references.get(assets[outcome.index].id)
            if result.parsed is not None and existing is not None and result.parsed.source != existing:
                raise WorkerFailure("sourcemap_result_reference_invalid")
        acknowledged = await on_result(outcome)
        delivered.add(outcome.index)
        return acknowledged

    await run_configured_asset_slots(
        prepare_local_sourcemap_task,
        (LocalSourceMapRequest(
            index, asset.model_copy(), source_references.get(asset.id),
            sourcemap_references.get(asset.id), max_sourcemap_bytes,
        ) for index, asset in enumerate(assets)),
        config=config, initializer=initialize_sourcemap_worker, initargs=(artifact_path,),
        on_result=receive, retain_values=False,
        referenced_input_bytes=lambda request: request.referenced_bytes,
    )
    if len(delivered) != len(assets):
        raise WorkerFailure("sourcemap_result_missing")
