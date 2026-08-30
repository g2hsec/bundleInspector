"""
Parallel per-asset analysis worker.

Runs the FULL per-asset pipeline (parse -> IR -> rules -> annotate -> map) inside a worker
process and returns only the small findings list. The large AST is created and consumed
entirely inside the worker, so it never crosses the process boundary -- this is what lets
multicore analysis scale (a naive parse-only pool is bottlenecked pickling multi-MB ASTs back
to the main process).

Opt-in via BUNDLEINSPECTOR_PARALLEL; the serial default path is unchanged and uses the exact
same Orchestrator.analyze_asset_standalone logic, so findings are byte-identical.
"""

from __future__ import annotations

from typing import Any, TypeAlias

from bundleInspector.config import Config
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.semantic_sarg import SargMaterialization
from bundleInspector.normalizer.line_mapping import LineMapper
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding, JSAsset

# Per-worker-process analyzer, built once by the pool initializer.
_ANALYZER: AssetAnalyzer | None = None

LegacyWorkerPayload: TypeAlias = tuple[
    int,
    JSAsset,
    LineMapper | None,
    SourceMapInfo | None,
    Config,
]
CanaryWorkerPayload: TypeAlias = tuple[
    int,
    JSAsset,
    LineMapper | None,
    SourceMapInfo | None,
    Config,
    object | None,
    str | None,
    str | None,
]
AuthorityWorkerPayload: TypeAlias = tuple[
    int,
    JSAsset,
    LineMapper | None,
    SourceMapInfo | None,
    Config,
    object | None,
    str | None,
    str | None,
    bytes | None,
]
WorkerPayload: TypeAlias = LegacyWorkerPayload | CanaryWorkerPayload | AuthorityWorkerPayload
LegacyWorkerResult: TypeAlias = tuple[int, bool, list[str], str | None, list[Finding]]
HttpAuthorityWorkerRecord: TypeAlias = dict[str, str]
TelemetryWorkerResult: TypeAlias = tuple[
    int,
    bool,
    list[str],
    str | None,
    str | None,
    list[Finding],
    list[dict[str, Any]],
    dict[str, object],
    tuple[SargMaterialization, ...],
    HttpAuthorityWorkerRecord | None,
]


def _build_analyzer(config: Config) -> AssetAnalyzer:
    """Build the light per-asset analyzer from its 4 stateless collaborators.

    Imports only the analysis stack (parser/IR/rules) -- deliberately NOT the Orchestrator,
    so a spawned worker never re-imports the collector (playwright) / httpx stack it will
    never use. Findings stay byte-identical to the serial path (same AssetAnalyzer code)."""
    parser = JSParser.from_parser_config(config.parser, temp_dir=config.temp_dir)
    ir_builder = IRBuilder.from_parser_config(config.parser)
    rule_engine = RuleEngine(config.rules)
    rule_engine.register_defaults()
    return AssetAnalyzer(parser, ir_builder, rule_engine, DedupCache())


def init_worker(config: Config) -> None:
    """ProcessPoolExecutor initializer: build the analyzer once per worker process."""
    global _ANALYZER
    _ANALYZER = _build_analyzer(config)


def _analyze_asset_task_with_telemetry(payload: WorkerPayload) -> TelemetryWorkerResult:
    """Worker task.

    payload = (index, asset, line_mapper, sourcemap, config)
           or (..., canary, report_id, revision)
    returns = (
        index,
        parse_success,
        parse_errors,
        ast_hash,
        parser_used,
        findings,
        incomplete_events,
        canary_telemetry,
        semantic_sarg_materializations,
        http_authority_record,
    )
    """
    global _ANALYZER
    if len(payload) == 5:
        index, asset, line_mapper, sourcemap, config = payload
        canary_request = None
        canary_report_id = None
        canary_report_revision = None
        authority_binding_key = None
    elif len(payload) == 8:
        (
            index,
            asset,
            line_mapper,
            sourcemap,
            config,
            canary_request,
            canary_report_id,
            canary_report_revision,
        ) = payload
        authority_binding_key = None
    elif len(payload) == 9:
        (
            index,
            asset,
            line_mapper,
            sourcemap,
            config,
            canary_request,
            canary_report_id,
            canary_report_revision,
            authority_binding_key,
        ) = payload
    else:  # pragma: no cover - closed tuple union; defensive at process boundary
        raise ValueError("asset_analysis_worker_payload_shape_invalid")
    if _ANALYZER is None:  # defensive: build if the initializer did not run
        _ANALYZER = _build_analyzer(config)
    incomplete_events: list[dict[str, Any]] = []
    canary_telemetry: dict[str, object] = {}
    semantic_sarg_materializations: list[SargMaterialization] = []
    http_authority_records: list[HttpAuthorityWorkerRecord] = []
    analysis_kwargs: dict[str, Any] = {
        "secret_suppression_canary": canary_request,
        "canary_report_id": canary_report_id,
        "canary_report_revision": canary_report_revision,
        "canary_telemetry_sink": canary_telemetry,
        "semantic_sarg_sink": semantic_sarg_materializations,
    }
    if authority_binding_key is not None:
        analysis_kwargs.update(
            {
                "http_authority_binding_key": authority_binding_key,
                "http_authority_sink": http_authority_records,
            }
        )
    findings = _ANALYZER.analyze_asset_standalone(
        asset,
        line_mapper,
        sourcemap,
        incomplete_events,
        **analysis_kwargs,
    )
    return (
        index,
        asset.parse_success,
        asset.parse_errors,
        asset.ast_hash,
        asset.parser_used,
        findings,
        incomplete_events,
        canary_telemetry,
        tuple(semantic_sarg_materializations),
        http_authority_records[0] if http_authority_records else None,
    )


def analyze_asset_task(payload: WorkerPayload) -> LegacyWorkerResult:
    """Compatibility worker contract returning the historical five-tuple."""
    result = _analyze_asset_task_with_telemetry(payload)
    return result[:4] + (result[5],)


def analyze_asset_task_with_telemetry(payload: WorkerPayload) -> TelemetryWorkerResult:
    """Worker contract including structured partial-analysis telemetry."""
    return _analyze_asset_task_with_telemetry(payload)
