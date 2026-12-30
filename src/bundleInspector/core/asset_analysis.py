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

from typing import TYPE_CHECKING, Any, TypeAlias

from bundleInspector.config import Config
from bundleInspector.core.asset_analyzer import AssetAnalyzer, VirtualSourceOutcome
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.parse_cache_runtime import bind_parser_asset, worker_parser
from bundleInspector.core.semantic_sarg import SargMaterialization
from bundleInspector.core.virtual_source_work import (
    VirtualSourceItem,
    VirtualSourceOutcomes,
    run_virtual_source,
)
from bundleInspector.normalizer.line_mapping import LineMapper
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding, JSAsset
from bundleInspector.utils.process_tuning import tune_garbage_collection

if TYPE_CHECKING:
    from bundleInspector.storage.artifact_store import ArtifactStore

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
# R4-04: a script whose original sources were analyzed by their own work items.
OutcomeWorkerPayload: TypeAlias = tuple[
    int,
    JSAsset,
    LineMapper | None,
    SourceMapInfo | None,
    Config,
    VirtualSourceOutcomes,
]
WorkerPayload: TypeAlias = LegacyWorkerPayload | CanaryWorkerPayload | OutcomeWorkerPayload
VirtualSourcePayload: TypeAlias = tuple[VirtualSourceItem, bool, Config]
LegacyWorkerResult: TypeAlias = tuple[int, bool, list[str], str | None, list[Finding]]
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
]


def _build_analyzer(config: Config, artifacts: ArtifactStore | None = None) -> AssetAnalyzer:
    """Build the light per-asset analyzer from its 4 stateless collaborators.

    Imports only the analysis stack (parser/IR/rules) -- deliberately NOT the Orchestrator,
    so a spawned worker never re-imports the collector (playwright) / httpx stack it will
    never use. Findings stay byte-identical to the serial path (same AssetAnalyzer code)."""
    parser = worker_parser(config, artifacts)
    ir_builder = IRBuilder.from_parser_config(config.parser)
    rule_engine = RuleEngine(config.rules)
    rule_engine.register_defaults()
    return AssetAnalyzer(
        parser, ir_builder, rule_engine, DedupCache(), config.parser.local_base_url,
        first_party_unbounded=config.crawler.first_party_unbounded,
    )


def init_worker(config: Config, artifacts: ArtifactStore | None = None) -> None:
    """ProcessPoolExecutor initializer: build the analyzer once per worker process."""
    tune_garbage_collection()
    global _ANALYZER
    _ANALYZER = _build_analyzer(config, artifacts)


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
    )

    `findings` is a list in every shape. For an asset with cross-module facts or bundler module
    exports it is an `AssetFindings`, whose `cross_module_summary` and `module_export_summary`
    cross the process boundary with it.
    """
    global _ANALYZER
    virtual_source_outcomes = None
    if len(payload) == 5:
        index, asset, line_mapper, sourcemap, config = payload
        canary_request = None
        canary_report_id = None
        canary_report_revision = None
    elif len(payload) == 6:
        index, asset, line_mapper, sourcemap, config, outcomes = payload
        if type(outcomes) is not VirtualSourceOutcomes:  # pragma: no cover - process boundary
            raise ValueError("asset_analysis_worker_payload_shape_invalid")
        virtual_source_outcomes = outcomes.outcomes
        canary_request = None
        canary_report_id = None
        canary_report_revision = None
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
    else:  # pragma: no cover - closed tuple union; defensive at process boundary
        raise ValueError("asset_analysis_worker_payload_shape_invalid")
    if _ANALYZER is None:  # defensive: build if the initializer did not run
        _ANALYZER = _build_analyzer(config)
    incomplete_events: list[dict[str, Any]] = []
    canary_telemetry: dict[str, object] = {}
    semantic_sarg_materializations: list[SargMaterialization] = []
    analysis_kwargs: dict[str, Any] = {
        "secret_suppression_canary": canary_request,
        "canary_report_id": canary_report_id,
        "canary_report_revision": canary_report_revision,
        "canary_telemetry_sink": canary_telemetry,
        "semantic_sarg_sink": semantic_sarg_materializations,
    }
    if virtual_source_outcomes is not None:
        analysis_kwargs["virtual_source_outcomes"] = virtual_source_outcomes
    with bind_parser_asset(_ANALYZER.parser, asset):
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
    )


def analyze_asset_task(payload: WorkerPayload) -> LegacyWorkerResult:
    """Compatibility worker contract returning the historical five-tuple."""
    result = _analyze_asset_task_with_telemetry(payload)
    return result[:4] + (result[5],)


def analyze_asset_task_with_telemetry(payload: WorkerPayload) -> TelemetryWorkerResult:
    """Worker contract including structured partial-analysis telemetry."""
    return _analyze_asset_task_with_telemetry(payload)


def analyze_virtual_source_task(payload: VirtualSourcePayload) -> VirtualSourceOutcome:
    """Worker task (R4-04): one original source of a script's map, in its own work item."""
    global _ANALYZER
    item, is_first_party, config = payload
    if type(item) is not VirtualSourceItem or item.content is None:  # pragma: no cover - process boundary
        raise ValueError("virtual_source_worker_payload_shape_invalid")
    if _ANALYZER is None:  # defensive: build if the initializer did not run
        _ANALYZER = _build_analyzer(config)
    return run_virtual_source(_ANALYZER, item.source_path, item.content, is_first_party)
