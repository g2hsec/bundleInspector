"""Admission dimensions are native observations, never inferred from source bytes."""

import asyncio
import hashlib
from dataclasses import replace
from types import SimpleNamespace

import pytest

from bundleInspector.config import Config
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.admission_dimensions import (
    AdmissionDimensions,
    capture_ast_node_count,
    known_virtual_source_count,
    remote_analysis_dimensions,
)
from bundleInspector.core.asset_analyzer import VirtualSourceOutcome
from bundleInspector.core.remote_asset_lifetime import RemoteAnalysisRequest
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver, SourceMapSection
from bundleInspector.parser.js_string_codec import (
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    canonical_ast_structural_digest,
)
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.sourcemap_reference import ParsedSourceMapReference, SourceMapReference


def test_native_parse_returns_only_scalar_ast_dimension_from_its_existing_seal_walk(tmp_path):
    source = b'fetch("/api/dimensions");'
    digest = hashlib.sha256(source).hexdigest()
    parsing.initialize_remote_parse_worker(Config(), tmp_path / "artifacts")
    summary = parsing.parse_remote_asset_task(parsing.RemoteParseRequest(
        0, digest, digest, "dimensions.js", content=source,
    ))
    assert summary.success and summary.ast_persisted
    assert getattr(summary, "ast_nodes", None) == 5
    assert len(summary.ast_dimension_policy) == 64


def test_complete_flat_map_reference_keeps_known_virtual_source_cardinality():
    source = '{"version":3,"sources":["a.js","b.js","empty.js"],"sourcesContent":["fetch(1)","fetch(2)"," "],"mappings":""}'
    info = SourceMapResolver().parse_content(source, url="https://example.test/app.js.map")
    reference = SourceMapReference("asset", "a" * 64, hashlib.sha256(source.encode()).hexdigest(), len(source))
    parsed = ParsedSourceMapReference.from_info(reference, info)
    assert getattr(parsed, "virtual_sources", None) == 2


def _native_input(tmp_path):
    config = Config()
    source = b'fetch("/api/dimensions");'
    digest = hashlib.sha256(source).hexdigest()
    parsing.initialize_remote_parse_worker(config, tmp_path / "artifacts")
    summary = parsing.parse_remote_asset_task(parsing.RemoteParseRequest(
        0, digest, digest, "https://example.test/dimensions.js", content=source,
    ))
    asset = JSAsset(
        id="dimensions", url="https://example.test/dimensions.js", content=source,
        content_hash=digest, ast_hash=summary.ast_hash, parser_used=summary.parser_used,
    )
    request = RemoteAnalysisRequest((0, asset, None, None))
    return config, summary, request


@pytest.mark.parametrize("change", [
    {"source_hash": "0" * 64}, {"content_hash": "0" * 64}, {"ast_hash": "0" * 16},
    {"parser_used": "other"}, {"ast_dimension_policy": "0" * 64}, {"ast_nodes": True},
    {"ast_nodes": -1}, {"ast_nodes": None}, {"partial": True}, {"errors": ["partial"]},
    {"ast_persisted": False}, {"success": False},
])
def test_stale_or_unknown_parse_dimensions_do_not_select_a_bucket(tmp_path, change):
    config, summary, request = _native_input(tmp_path)
    assert remote_analysis_dimensions(request, {summary.content_hash: summary}, config) == AdmissionDimensions(5, 0)
    changed = replace(summary, **change)
    assert remote_analysis_dimensions(request, {summary.content_hash: changed}, config) == AdmissionDimensions(None, 0)


def test_parser_configuration_and_native_environment_changes_invalidate_dimensions(tmp_path, monkeypatch):
    config, summary, request = _native_input(tmp_path)
    changed_config = config.model_copy(deep=True)
    changed_config.parser.tolerant = not config.parser.tolerant
    summaries = {summary.content_hash: summary}
    assert remote_analysis_dimensions(request, summaries, changed_config).ast_nodes is None
    changed_asset = request.payload[1].model_copy(update={"language_hint": "tsx"})
    changed_request = RemoteAnalysisRequest((0, changed_asset, None, None))
    assert remote_analysis_dimensions(changed_request, summaries, config).ast_nodes is None
    monkeypatch.setenv("NODE_OPTIONS", "--stack-trace-limit=19")
    assert remote_analysis_dimensions(request, summaries, config).ast_nodes is None


def test_custom_parser_and_restore_do_not_claim_native_ast_dimensions(tmp_path, monkeypatch):
    config, summary, request = _native_input(tmp_path)
    native = parsing._parser
    monkeypatch.setattr(parsing, "_parser", SimpleNamespace(parse=native.parse))
    custom = parsing.parse_remote_asset_task(parsing.RemoteParseRequest(
        0, summary.content_hash, summary.source_hash, request.payload[1].url,
        content=request.payload[1].content,
    ))
    assert custom.success and custom.ast_nodes is None and custom.ast_dimension_policy is None
    restored = parsing.parse_remote_asset_task(parsing.RemoteParseRequest(
        0, summary.content_hash, summary.source_hash, request.payload[1].url,
        mode="restore", ast_hash=summary.ast_hash,
    ))
    assert restored.success and restored.ast_nodes is None and restored.ast_dimension_policy is None


@pytest.mark.parametrize("kind", ["cap", "custom", "cycle", "mutated_seal"])
def test_only_complete_exact_builtin_seal_walks_produce_counts(kind):
    ast = {"type": "Program", "body": [{"type": "Literal", "value": "a"}]}
    maximum = 1 if kind == "cap" else None
    if kind == "custom":
        ast["body"][0] = type("CustomNode", (dict,), {})(ast["body"][0])
    if kind == "cycle":
        ast["body"].append(ast)
    with capture_ast_node_count() as capture:
        digest = canonical_ast_structural_digest(ast, max_work=maximum)
        ast[AST_STRUCTURAL_SHA256_METADATA_KEY] = "wrong" if kind == "mutated_seal" else digest.sha256
        assert capture.for_ast(ast) is None


def test_capture_preserves_digest_and_existing_work_count_and_releases_ast():
    ast = {"type": "Program", "body": [{"type": "Literal", "value": "a"}]}
    before = canonical_ast_structural_digest(ast)
    with capture_ast_node_count() as capture:
        after = canonical_ast_structural_digest(ast)
        ast[AST_STRUCTURAL_SHA256_METADATA_KEY] = after.sha256
        assert after == before and capture.for_ast(ast).count == 2
    assert capture._root is None and capture._count is None


def test_failed_count_record_does_not_replace_native_digest(monkeypatch):
    ast = {"type": "Program", "body": []}
    expected = canonical_ast_structural_digest(ast)
    with capture_ast_node_count() as capture:
        monkeypatch.setattr(capture, "record", lambda *_args: (_ for _ in ()).throw(MemoryError()))
        assert canonical_ast_structural_digest(ast) == expected
        assert capture.for_ast(ast) is None


@pytest.mark.parametrize("change", [
    {"sections": [SourceMapSection(0, 0, None)]}, {"supplemental_sources": {"a.js": "fetch(1)"}},
    {"diagnostics": ["truncated"]}, {"sources_content": []}, {"sources": ["a.js", "./a.js"]},
    {"source_root": object()}, {"sources": ["a.js"] * 4097, "sources_content": [None] * 4097},
])
def test_complex_incomplete_or_ambiguous_maps_keep_virtual_count_unknown(change):
    info = SourceMapInfo("https://example.test/a.map", None, False, ["a.js", "b.js"], ["a", "b"], "")
    assert known_virtual_source_count(info) == 2
    assert known_virtual_source_count(replace(info, **change)) is None


@pytest.mark.parametrize("content,expected", [
    (" " * 1024, 0), (" " * 1025, None), ("x" + " " * 100000, 1),
    (" " * 1024 + "x", None), ("\u2003" * 20, 0),
], ids=["short_blank", "long_unknown", "prefix_nonblank", "late_unknown", "unicode_blank"])
def test_map_nonblank_proof_is_bounded_and_preserves_unicode_whitespace(content, expected):
    info = SourceMapInfo(None, None, False, ["a.js"], [content], "")
    assert known_virtual_source_count(info) == expected


def test_map_reference_count_is_bound_to_producer_identity_and_current_asset():
    info = SourceMapInfo(None, None, False, ["a.js"], ["fetch(1)"], "")
    source = SourceMapReference("asset", "a" * 64, "b" * 64, 17)
    asset = JSAsset(id="asset", url="file:///a.js", content_hash="a" * 64, sourcemap_hash="b" * 16)
    issued = ParsedSourceMapReference.from_info(source, info)
    assert known_virtual_source_count(issued, asset=asset) == 1
    assert known_virtual_source_count(issued) is None
    assert known_virtual_source_count(replace(issued, virtual_sources=0), asset=asset) is None
    assert known_virtual_source_count(replace(issued, url="https://changed.test/a.map"), asset=asset) is None
    assert known_virtual_source_count(ParsedSourceMapReference(source, None, False, 1), asset=asset) is None
    assert known_virtual_source_count(ParsedSourceMapReference(object(), None, False, 1), asset=asset) is None
    assert known_virtual_source_count(issued, asset=asset.model_copy(update={"id": "other"})) is None
    assert known_virtual_source_count(issued, asset=asset.model_copy(update={"sourcemap_hash": "c" * 16})) is None


@pytest.mark.parametrize("referenced_bytes", [False, True])
async def test_configured_adapter_carries_dimensions_into_real_reservation(tmp_path, monkeypatch, referenced_bytes):
    from bundleInspector.core import asset_executor as executor
    from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
    from bundleInspector.core.resource_admission import ReferencedPayload

    config = Config(cache_dir=tmp_path, performance={"admission_profile": {
        "evidence_sha256": "a" * 64, "fixed_worker_overhead_bytes": 0,
        "buckets": [{"input_max_bytes": 100000, "observed_peak_bytes": 8000, "samples": 1,
                     "ast_nodes_max": 5, "virtual_sources_max": 2}],
    }})
    seen = []

    async def slots(_task, payloads, *, resources, **_kwargs):
        for payload in payloads:
            assert type(payload) is ReferencedPayload
            assert payload.source_bytes == (123 if referenced_bytes else 0)
            lease = await resources.acquire(payload)
            seen.append(lease.estimate.basis)
            resources.observe_estimate(lease, None)
            await resources.release(lease)
        await resources.close()
        return []

    monkeypatch.setattr(executor, "run_isolated_slots", slots)
    monkeypatch.setattr("bundleInspector.core.performance_worker.create_worker_observer", lambda: None)
    collector = PerformanceCollector()
    with activate_collector(collector):
        await executor.run_configured_asset_slots(
            int, [1, 2], config=config, initializer=int, initargs=(),
            input_dimensions=lambda item: AdmissionDimensions(5 if item == 1 else None, 2),
            **({"referenced_input_bytes": lambda _item: 123} if referenced_bytes else {}),
        )
    assert seen == ["measured_bucket", "multiplier_fallback"]
    rows = collector.finish()["estimation_observations"]["rows"]
    assert rows[0]["max_known_ast_nodes"] == 5 and rows[0]["unknown_ast_node_attempts"] == 0
    assert rows[1]["max_known_ast_nodes"] is None and rows[1]["unknown_ast_node_attempts"] == 1
    assert all(row["max_known_virtual_sources"] == 2 for row in rows)


async def test_real_remote_analysis_producer_supplies_source_bound_dimensions(tmp_path, monkeypatch):
    from bundleInspector.core import orchestrator as orchestration
    from bundleInspector.core.asset_executor import SlotOutcome
    from tests.test_core.test_remote_analysis_prefix import _owner, _result

    config, summary, request = await asyncio.to_thread(_native_input, tmp_path)
    owner = _owner(tmp_path / "owner", monkeypatch)
    owner._parse_summaries[summary.content_hash] = summary
    observed = []

    async def slots(_task, requests, *, input_dimensions, on_result, **_kwargs):
        for request in requests:
            observed.append(input_dimensions(request))
            await on_result(SlotOutcome(request.payload[0], _result(request.payload)))
        return []

    monkeypatch.setattr(orchestration, "run_configured_asset_slots", slots)
    await owner._stage_analyze([request.payload[1]])
    assert observed == [AdmissionDimensions(5, 0)]


async def test_real_local_analysis_producer_supplies_known_map_dimension(tmp_path, monkeypatch):
    from bundleInspector.core import local_asset_execution as execution
    from bundleInspector.core.asset_executor import SlotOutcome

    config, _summary, request = await asyncio.to_thread(_native_input, tmp_path)
    asset = request.payload[1]
    info = SourceMapInfo(None, None, False, ["a.js"], ["fetch(1)"], "")
    observed = []

    async def slots(task, payloads, *, input_dimensions, on_result, **_kwargs):
        for payload in payloads:
            observed.append((task.__name__, input_dimensions(payload)))
            value = (
                VirtualSourceOutcome("completed") if task is execution.analyze_local_virtual_source
                else execution.LocalAssetResult(payload[0])
            )
            await on_result(SlotOutcome(payload[0], value))
        return []

    async def success(*_args, **_kwargs):
        return True

    monkeypatch.setattr(execution, "run_configured_asset_slots", slots)
    await execution.run_local_isolated_analysis(
        [asset], config=config, artifact_path=None, line_mappers={}, sourcemaps={asset.id: info},
        checkpoint=None, store_asset=success, publish_checkpoint=success,
        add_issue=lambda **_kwargs: None, promote_events=lambda _events: None,
        record_asset=lambda *_args: None, retry_barriers=set(), update=lambda *_args: None,
        checkpoint_enabled=False,
    )
    # FIX-R4T2 (R4-04, option 3): the map's one original source is its own work item, before the
    # script's; each declares the map dimension it carries.
    assert observed == [
        ("analyze_local_virtual_source", AdmissionDimensions(None, 1)),
        ("analyze_local_asset_task", AdmissionDimensions(None, 1)),
    ]
