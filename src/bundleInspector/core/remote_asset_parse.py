"""Opt-in remote parse boundary: AST/IR stay in a bounded, killable worker.

The parent receives only parse metadata, an encrypted AST reference, and the
existing IR builder's import sources. URL resolution, scope, download policy and
checkpoint publication remain owned by the orchestrator. No network runs here.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from bundleInspector.config import Config
from bundleInspector.core.admission_dimensions import (
    capture_ast_node_count,
    parser_dimension_policy,
)
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerFailure,
    run_configured_asset_slots,
)
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule
from bundleInspector.core.collection_limits import analysis_unbounded
from bundleInspector.core.ir_cache_runtime import build_cached_ir
from bundleInspector.core.parse_cache_runtime import (
    CachedWorkerParser,
    _known_parser,
    bind_parser_source,
    ir_cache_access,
    worker_parser,
)
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.source_limits import AstStorageLimit
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.parser.bundle_runtime import BundleRuntimeFacts, analyze_parsed_bundle
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.orchestrator import Orchestrator

_parser: JSParser | CachedWorkerParser | None = None
_builder: IRBuilder | None = None
_artifacts: ArtifactStore | None = None
_parse_config: Config | None = None


@dataclass(frozen=True)
class RemoteParseRequest:
    index: int
    content_hash: str
    source_hash: str
    url: str
    mode: Literal["parse", "restore"] = "parse"
    content: bytes | None = field(default=None, repr=False)
    language_hint: Any = None
    ast_hash: str | None = None
    errors: tuple[str, ...] = ()
    source: SourceReference | None = None
    asset: JSAsset | None = field(default=None, repr=False)
    # FIX-RX3: the declared WHATWG encoding of the body to parse (``asset_text_encoding``).
    text_encoding: str | None = None


@dataclass
class RemoteParseSummary:
    index: int
    content_hash: str
    source_hash: str
    success: bool = False
    has_ast: bool = False
    partial: bool = False
    errors: list[str] = field(default_factory=list)
    parser_used: str | None = None
    ast_hash: str | None = None
    ast_persisted: bool = False
    ast_skipped_large: bool = False
    imports: tuple[str, ...] = ()
    frontier_error: str | None = None
    failure_code: str | None = None
    fatal_storage_error: bool = False
    ast_nodes: int | None = None
    ast_dimension_policy: str | None = None
    # Statically evaluated bundler-runtime references (chunk maps, workers, preload tables).
    # Plain data: like `imports`, resolution and policy stay with the orchestrator.
    runtime_facts: BundleRuntimeFacts | None = None


def initialize_remote_parse_worker(config: Config, artifact_path: Path | None) -> None:
    global _parser, _builder, _artifacts, _parse_config
    _parse_config = config
    _artifacts = ArtifactStore.attach(artifact_path) if artifact_path is not None else None
    _parser = worker_parser(config, _artifacts)
    _builder = IRBuilder.from_parser_config(config.parser)


def parse_remote_asset_task(request: RemoteParseRequest) -> RemoteParseSummary:
    """Parse/store or authenticate/restore one AST, returning no AST or IR."""
    assert _parser is not None and _builder is not None
    summary = RemoteParseSummary(request.index, request.content_hash, request.source_hash)
    cache_access = None
    source: str | None = None
    if request.mode == "restore":
        try:
            ast = (
                asyncio.run(_artifacts.get_ast(request.content_hash, request.ast_hash))
                if _artifacts is not None and request.ast_hash is not None
                else None
            )
        except (AtomicCommitError, UnsafePathError):
            summary.fatal_storage_error = True
            return summary
        except Exception:
            ast = None
        if not ast:
            summary.failure_code = "resume_ast_unavailable"
            return summary
        summary.success = summary.has_ast = summary.ast_persisted = True
        summary.ast_hash = request.ast_hash
        summary.partial = bool(ast.get("partial") or ast.get("regex_fallback"))
        summary.parser_used = "cache"
        summary.errors = list(request.errors)
    else:
        content = request.content
        if request.source is not None:
            try:
                if (
                    type(request.source) is not SourceReference or _artifacts is None
                    or request.asset is None or request.content is not None
                    or request.asset.content_hash != request.content_hash
                    or request.source.source_hash != request.source_hash
                ):
                    raise SourceUnavailable()
                content = asyncio.run(request.source.load(_artifacts, request.asset))
            except (AtomicCommitError, UnsafePathError):
                summary.fatal_storage_error = True
                return summary
            except MemoryError:
                raise
            except Exception:
                summary.failure_code = "asset_source_unavailable"
                return summary
        if (
            request.mode != "parse"
            or type(content) is not bytes
            or hashlib.sha256(content).hexdigest() != request.source_hash
        ):
            summary.failure_code = "parse_source_identity_mismatch"
            return summary
        with bind_parser_source(_parser, request.content_hash, request.source_hash, content):
            source = decode_js_bytes(content, encoding=request.text_encoding)
            with capture_ast_node_count() as node_capture:
                parsed = _parser.parse(source, language_hint=request.language_hint)
                node_count = node_capture.for_ast(parsed.ast)
                if (
                    node_count is not None and _parse_config is not None
                    and (
                        _known_parser(_parser) if type(_parser) is JSParser else
                        type(_parser) is CachedWorkerParser and _known_parser(_parser._parser)
                    )
                    and parsed.success and not parsed.partial and not parsed.errors
                ):
                    policy = parser_dimension_policy(_parse_config, parsed.parser_used, request.language_hint)
                    if policy is not None:
                        summary.ast_nodes = node_count.count
                        summary.ast_dimension_policy = policy
            cache_access = ir_cache_access(_parser, parsed, source, request.language_hint)
        summary.success = parsed.success
        summary.partial = parsed.partial
        summary.errors = list(parsed.errors)
        summary.parser_used = parsed.parser_used
        ast = parsed.ast
        if not (parsed.success and ast):
            return summary
        summary.has_ast = True
        if _artifacts is not None:
            try:
                summary.ast_hash = asyncio.run(_artifacts.store_ast(ast, request.content_hash))
                summary.ast_persisted = True
            except AstStorageLimit:
                summary.ast_skipped_large = True
            except (AtomicCommitError, UnsafePathError):
                summary.fatal_storage_error = True
                return summary
            except Exception:
                summary.failure_code = "ast_persistence_failed"
    try:
        ir = (
            build_cached_ir(
                _builder, parsed, request.url, request.content_hash, cache_access=cache_access,
            )
            if request.mode == "parse"
            else _builder.build(ast, request.url, request.content_hash)
        )
        summary.imports = tuple(declaration.source for declaration in ir.imports)
    except Exception as exc:
        # Match the existing frontier's failure evidence without shipping the
        # exception/traceback or changing parser diagnostics into IR diagnostics.
        summary.frontier_error = type(exc).__name__
    finally:
        # This dedicated builder otherwise retains its last IR and raw AST while
        # the reusable slot is idle, including when an IR visit raises.
        _builder._current_ir = None
    try:
        # Independent of the IR: a restored AST has no source text, so the lexical fallback
        # for a structure-less AST is only available while parsing.
        summary.runtime_facts = analyze_parsed_bundle(ast, source)
    except Exception as exc:
        if summary.frontier_error is None:
            summary.frontier_error = type(exc).__name__
    return summary


def _request(
    index: int, asset: JSAsset, *, restore: bool = False, source: SourceReference | None = None,
) -> RemoteParseRequest:
    return RemoteParseRequest(
        index=index,
        content_hash=asset.content_hash,
        source_hash=asset.normalized_hash or asset.content_hash,
        url=asset.url,
        mode="restore" if restore else "parse",
        content=None if restore or source is not None else asset.content,
        language_hint=asset.language_hint,
        ast_hash=asset.ast_hash if restore else None,
        errors=tuple(asset.parse_errors) if restore else (),
        source=source if not restore else None,
        asset=asset.model_copy(update={"sourcemap_content": None})
        if source is not None and not restore else None,
        text_encoding=asset_text_encoding(asset) if not restore else None,
    )


def _validated_summary(outcome: SlotOutcome, asset: JSAsset) -> RemoteParseSummary:
    result = outcome.value
    if (
        type(result) is not RemoteParseSummary
        or type(result.index) is not int
        or result.index != outcome.index
        or result.content_hash != asset.content_hash
        or result.source_hash != (asset.normalized_hash or asset.content_hash)
        or type(result.runtime_facts) not in (type(None), BundleRuntimeFacts)
    ):
        raise WorkerFailure("remote_parse_result_identity_invalid")
    if result.fatal_storage_error:
        raise WorkerFailure("remote_parse_storage_integrity_failed")
    return result


async def restore_remote_parse_results(
    owner: Orchestrator,
    assets: list[JSAsset],
    allowed_hashes: set[str] | None,
) -> None:
    """Authenticate saved ASTs and recover imports in children, never in parent."""
    if owner._artifact_store is None:
        return
    selected = []
    for asset in assets:
        if allowed_hashes is not None and asset.content_hash not in allowed_hashes:
            continue
        owner._parse_summaries.pop(asset.content_hash, None)
        if asset.ast_hash:
            selected.append(asset)
        elif asset.parse_success:
            owner._resume_missing_ast_hashes.add(asset.content_hash)

    async def receive(outcome: SlotOutcome) -> bool:
        asset = selected[outcome.index]
        if outcome.error is not None:
            owner._resume_missing_ast_hashes.add(asset.content_hash)
            return False
        summary = _validated_summary(outcome, asset)
        if summary.ast_persisted:
            owner._parse_summaries[asset.content_hash] = summary
        else:
            owner._resume_missing_ast_hashes.add(asset.content_hash)
        # Restore is not a new durable publication.
        return False

    await run_configured_asset_slots(
        parse_remote_asset_task,
        (_request(index, asset, restore=True) for index, asset in enumerate(selected)),
        config=owner.config,
        initializer=initialize_remote_parse_worker,
        initargs=(owner.config, owner._artifact_store.base_path),
        on_result=receive,
        retain_values=False,
    )


async def run_remote_parse_stage(
    owner: Orchestrator,
    assets: list[JSAsset],
    processed_hashes: set[str] | None,
) -> None:
    """Single parent writer commits completion-order metadata and checkpoints."""
    owner.progress.start_stage(PipelineStage.PARSE, len(assets))
    hashes = {asset.content_hash for asset in assets if asset.content_hash}
    processed = set(processed_hashes or ()) & hashes & set(owner._parse_summaries)
    for asset in assets:
        if asset.content_hash in processed:
            summary = owner._parse_summaries[asset.content_hash]
            if not summary.has_ast or summary.source_hash != (
                asset.normalized_hash or asset.content_hash
            ):
                processed.discard(asset.content_hash)
    schedule = DurableCheckpointSchedule(
        observed_count=len(processed), durable_count=len(processed)
    )
    pending = [asset for asset in assets if asset.content_hash not in processed]
    handled = 0
    checkpoint_enabled = owner._finding_store is not None
    for asset in assets:
        if asset.content_hash in processed:
            owner.progress.update(1)

    async def record_attempt() -> bool:
        nonlocal handled
        handled += 1
        terminal = handled == len(pending)
        if terminal and hashes.issubset(processed):
            owner._retry_barriers.discard(PipelineStage.NORMALIZE.value)
            owner._resolve_restored_retryable_stage(PipelineStage.PARSE.value)
        due = schedule.observe() if checkpoint_enabled else False
        committed = False
        if checkpoint_enabled and (due or terminal):
            failures = owner._checkpoint_persistence_failures
            await owner._store_checkpoint(
                PipelineStage.PARSE if terminal else PipelineStage.NORMALIZE,
                owner._seed_urls,
                assets=assets,
                stage_state={"parse_complete_hashes": sorted(processed)},
            )
            schedule.acknowledge()
            # A checkpoint that could not be stored is no commit (R4-01).
            committed = owner._checkpoint_persistence_failures == failures
        owner.progress.update(1)
        return committed

    def failed(asset: JSAsset, code: str, message: str, *, timeout: bool = False) -> None:
        asset.parse_success = False
        asset.ast_hash = None
        owner._parse_summaries.pop(asset.content_hash, None)
        if message not in asset.parse_errors:
            asset.parse_errors.append(message)
        owner._retry_barriers.add(PipelineStage.NORMALIZE.value)
        owner._add_completeness_issue(
            code=code,
            stage=PipelineStage.PARSE.value,
            message=message,
            retryable=True,
            affected_count=1,
            details={"timeout_seconds": owner.config.parser.analysis_worker_timeout}
            if timeout
            else {},
        )

    eligible = []
    for asset in pending:
        owner._parse_summaries.pop(asset.content_hash, None)
        if (
            asset.content_hash in owner._resume_missing_ast_hashes
            and asset.id not in owner._asset_bodies.sources
            and not owner._asset_parse_source_available(asset)
        ):
            failed(
                asset,
                "resume_parse_source_missing",
                "resume AST and JavaScript source artifacts are unavailable",
            )
            await record_attempt()
        else:
            eligible.append(asset)

    async def receive(outcome: SlotOutcome) -> bool:
        asset = eligible[outcome.index]
        if outcome.error is not None:
            timeout = isinstance(outcome.error, TimeoutError)
            code = (
                outcome.error.code
                if isinstance(outcome.error, WorkerResourceError)
                else "parse_worker_timeout"
                if timeout
                else "parse_worker_failed"
            )
            asset.parser_used = None
            failed(
                asset, code, "A JavaScript asset did not complete isolated parsing", timeout=timeout
            )
        else:
            summary = _validated_summary(outcome, asset)
            asset.parse_success = summary.success
            asset.parser_used = summary.parser_used
            asset.parse_errors = list(summary.errors)
            asset.ast_hash = summary.ast_hash if summary.ast_persisted else None
            if not summary.success or summary.partial:
                owner._add_completeness_issue(
                    code="parse_incomplete",
                    stage=PipelineStage.PARSE.value,
                    message="A JavaScript asset could not be fully parsed",
                    affected_count=1,
                    details={"partial": summary.partial},
                )
            if summary.success and summary.has_ast:
                owner._parse_summaries[asset.content_hash] = summary
            else:
                owner._retry_barriers.add(PipelineStage.NORMALIZE.value)
            if summary.ast_skipped_large:
                owner._retry_barriers.add(PipelineStage.NORMALIZE.value)
                owner._add_completeness_issue(
                    code=AstStorageLimit.code, stage=PipelineStage.PARSE.value,
                    message=AstStorageLimit.message, affected_count=1,
                    details={"coverage_preserved": True},
                )
            if summary.failure_code is not None:
                owner._retry_barriers.add(PipelineStage.NORMALIZE.value)
                owner._add_completeness_issue(
                    code=summary.failure_code,
                    stage=PipelineStage.PARSE.value,
                    message="A JavaScript parse result could not be durably completed",
                    retryable=True,
                    affected_count=1,
                )
            if summary.ast_persisted:
                if await owner._persist_asset_metadata(asset) is not False:
                    processed.add(asset.content_hash)
                    if asset.content_hash in owner._resume_missing_ast_hashes:
                        owner._resume_rebuilt_ast_hashes.add(asset.content_hash)
                else:
                    asset.ast_hash = None
        return await record_attempt()

    await run_configured_asset_slots(
        parse_remote_asset_task,
        (_request(index, asset, source=owner._asset_bodies.sources.get(asset.id))
         for index, asset in enumerate(eligible)),
        config=owner.config,
        initializer=initialize_remote_parse_worker,
        initargs=(owner.config, owner._artifact_store.base_path if owner._artifact_store else None),
        on_result=receive,
        retain_values=False,
        referenced_input_bytes=lambda request: request.source.size if request.source else 0,
        unbounded=lambda request: analysis_unbounded(
            owner.config.crawler, eligible[request.index].is_first_party,
        ),
        text_fallback=True,
    )
    owner._parse_stage_state = {"parse_complete_hashes": sorted(processed)}
    if checkpoint_enabled and not pending:
        if hashes.issubset(processed):
            owner._retry_barriers.discard(PipelineStage.NORMALIZE.value)
            owner._resolve_restored_retryable_stage(PipelineStage.PARSE.value)
        await owner._store_checkpoint(
            PipelineStage.PARSE,
            owner._seed_urls,
            assets=assets,
            stage_state=owner._parse_stage_state,
        )
    owner.progress.complete_stage()
