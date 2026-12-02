"""Small, source-bound input observations for admission estimates.

The primary AST count is unique native dictionaries with a string ``type``
field, captured during the parser's existing bounded seal walk. No extra AST
walk or AST transfer is performed. Missing observations are
unknown, including cache hits that did not execute that walk.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.core.remote_asset_lifetime import RemoteAnalysisRequest
    from bundleInspector.storage.models import JSAsset


@dataclass(frozen=True)
class AdmissionDimensions:
    ast_nodes: int | None = None
    virtual_sources: int | None = None

    def __post_init__(self) -> None:
        for value in (self.ast_nodes, self.virtual_sources):
            if value is not None and (type(value) is not int or not 0 <= value <= 2**63 - 1):
                raise ValueError("invalid_admission_dimensions")


@dataclass(frozen=True)
class SealedASTCount:
    count: int
    structural_digest: str


class _ASTCountCapture:
    def __init__(self) -> None:
        self._root: dict[str, Any] | None = None
        self._count: SealedASTCount | None = None

    def record(self, root: dict[str, Any], count: int, digest: str) -> None:
        self._root = root
        self._count = SealedASTCount(count, digest)

    def for_ast(self, ast: Any) -> SealedASTCount | None:
        from bundleInspector.parser.js_string_codec import AST_STRUCTURAL_SHA256_METADATA_KEY

        if (
            type(ast) is dict and ast is self._root and self._count is not None
            and ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY) == self._count.structural_digest
        ):
            return self._count
        return None

    def close(self) -> None:
        self._root = None
        self._count = None


_AST_COUNT_CAPTURE: ContextVar[_ASTCountCapture | None] = ContextVar(
    "bundleinspector_admission_ast_count", default=None,
)


@contextmanager
def capture_ast_node_count() -> Iterator[_ASTCountCapture]:
    capture = _ASTCountCapture()
    token = _AST_COUNT_CAPTURE.set(capture)
    try:
        yield capture
    finally:
        _AST_COUNT_CAPTURE.reset(token)
        capture.close()


def current_ast_count_capture() -> _ASTCountCapture | None:
    return _AST_COUNT_CAPTURE.get()


def parser_dimension_policy(config: Config, parser_used: str, language_hint: Any = None) -> str | None:
    """Bind an observation to its backend, parser options and native environment."""
    if language_hint is not None and type(language_hint) is not str:
        return None
    document = {
        "parser": parser_used,
        "language_hint": language_hint,
        "options": config.parser.model_dump(mode="json"),
        "native_environment": {
            name: os.environ.get(name) for name in (
                "BUNDLEINSPECTOR_NATIVE_PARSER", "NODE_OPTIONS", "NODE_PATH",
            )
        },
    }
    return hashlib.sha256(json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def known_virtual_source_count(value: Any, *, asset: JSAsset | None = None) -> int | None:
    """Count complete flat metadata; complex/custom or ambiguous maps stay unknown.

    Distinct resolved names prove that source-content de-duplication cannot merge
    entries. The count is the nonblank candidates before virtual-source budgets.
    Large metadata and indexed/supplemental maps deliberately use the fallback.
    """
    from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
    from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
    from bundleInspector.storage.sourcemap_reference import (
        ParsedSourceMapReference,
        SourceMapReference,
    )

    if value is None:
        return 0
    if type(value) in {ParsedSourceMapReference, SourceMapSnapshotReference}:
        if type(value) is ParsedSourceMapReference and type(value.source) is not SourceMapReference:
            return None
        reference = value.source if type(value) is ParsedSourceMapReference else value
        count = value.virtual_sources
        identity: tuple[Any, ...] = (reference.asset_id, reference.content_hash, reference.map_digest, reference.size, count)
        if type(value) is ParsedSourceMapReference:
            identity += (value.url, value.is_inline)
        if (
            type(count) is not int or not 0 <= count <= 2**63 - 1 or asset is None
            or (reference.asset_id, reference.content_hash) != (asset.id, asset.content_hash)
            or type(value._virtual_source_identity) is not tuple
            or value._virtual_source_identity != identity
            or (type(value) is ParsedSourceMapReference and asset.sourcemap_hash != reference.map_digest[:16])
        ):
            return None
        return count
    if (
        type(value) is not SourceMapInfo or type(value.sections) is not list or value.sections
        or type(value.supplemental_sources) is not dict or value.supplemental_sources
        or type(value.diagnostics) is not list or value.diagnostics
        or (value.url is not None and type(value.url) is not str)
        or (value.source_root is not None and type(value.source_root) is not str)
        or type(value.sources) is not list
        or type(value.sources_content) is not list
        or len(value.sources) != len(value.sources_content) or len(value.sources) > 4096
        or any(type(name) is not str for name in value.sources)
        or any(len(name) > 4096 for name in value.sources)
        or (value.url is not None and len(value.url) > 4096)
        or (value.source_root is not None and len(value.source_root) > 4096)
        or any(content is not None and type(content) is not str for content in value.sources_content)
    ):
        return None
    resolver = SourceMapResolver()
    resolved = [resolver._resolve_source_name(value, name) for name in value.sources]
    if len(set(resolved)) != len(resolved):
        return None
    count = 0
    for content in value.sources_content:
        if content and content[:1024].strip():
            count += 1
        elif content and len(content) > 1024:
            # A bounded all-whitespace prefix cannot prove a long value empty.
            return None
    return count


@dataclass(frozen=True)
class ParseDimensionObservation:
    content_hash: str
    source_hash: str
    ast_hash: str
    parser_used: str
    policy: str
    ast_nodes: int


def _parse_dimension_observation(summary: Any) -> ParseDimensionObservation | None:
    from bundleInspector.core.remote_asset_parse import RemoteParseSummary

    if (
        type(summary) is RemoteParseSummary and summary.success and summary.has_ast
        and not summary.partial and not summary.errors
        and summary.ast_persisted and summary.ast_hash is not None
        and type(summary.parser_used) is str
        and type(summary.ast_nodes) is int and 0 <= summary.ast_nodes <= 2**63 - 1
        and summary.ast_dimension_policy is not None
    ):
        return ParseDimensionObservation(
            summary.content_hash, summary.source_hash, summary.ast_hash, summary.parser_used,
            summary.ast_dimension_policy, summary.ast_nodes,
        )
    return None


def snapshot_parse_dimensions(summaries: Mapping[str, Any]) -> dict[str, ParseDimensionObservation]:
    """Keep scalar observations while the frontier's larger import lists expire."""
    return {
        key: observed for key, summary in summaries.items()
        if (observed := _parse_dimension_observation(summary)) is not None
    }


def remote_analysis_dimensions(
    request: RemoteAnalysisRequest, summaries: Mapping[str, Any], config: Config,
) -> AdmissionDimensions:
    asset, sourcemap = request.payload[1], request.payload[3]
    summary = summaries.get(asset.content_hash)
    if type(summary) is not ParseDimensionObservation:
        summary = _parse_dimension_observation(summary)
    count = None
    if (
        summary is not None and summary.ast_hash == asset.ast_hash
        and summary.parser_used == asset.parser_used and summary.content_hash == asset.content_hash
        and summary.source_hash == (asset.normalized_hash or asset.content_hash)
        and summary.policy == parser_dimension_policy(
            config, summary.parser_used, asset.language_hint,
        )
    ):
        count = summary.ast_nodes
    return AdmissionDimensions(count, known_virtual_source_count(sourcemap, asset=asset))
