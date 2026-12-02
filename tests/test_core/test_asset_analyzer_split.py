"""Light-module split: per-asset analysis is extracted from the Orchestrator into
core.asset_analyzer so spawned parallel workers do not re-import the browser (playwright) /
network (httpx) stack. These tests guard (a) the import graph stays light, (b) findings are
byte-identical to the serial path, and (c) the public API still resolves via lazy hooks.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from typing import Any, cast

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_analysis
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.semantic_sarg import (
    AnalyzerCompletionState,
    SargMaterialization,
    SargMaterializationStatus,
)
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import JSAsset

_HEAVY_CHECK = (
    "import sys;"
    "heavy=[m for m in sys.modules if m=='httpx' or m.startswith('playwright')"
    " or m.startswith('bundleInspector.collector') or m=='bundleInspector.core.orchestrator'];"
    "print('HEAVY' if heavy else 'LIGHT', heavy[:3])"
)


def _run_fresh(code: str) -> str:
    """Run code in a fresh interpreter (spawn-equivalent) and return stdout."""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def test_asset_analyzer_import_graph_is_light():
    out = _run_fresh("import bundleInspector.core.asset_analyzer;" + _HEAVY_CHECK)
    assert out.startswith("LIGHT"), out


def test_asset_analysis_worker_import_is_light():
    # Mirrors the spawned worker: import the task module AND run init_worker.
    out = _run_fresh(
        "import bundleInspector.core.asset_analysis as a;"
        "from bundleInspector.config import Config;"
        "a.init_worker(Config());" + _HEAVY_CHECK
    )
    assert out.startswith("LIGHT"), out


def test_sourcemap_import_is_httpx_free():
    out = _run_fresh(
        "import sys, bundleInspector.normalizer.sourcemap as s;"
        "print('HTTPX' if 'httpx' in sys.modules else 'CLEAN');"
        # sanity: offline position mapping still works without httpx loaded
        "r=s.SourceMapResolver();"
        "print('RESOLVER_OK' if hasattr(r,'get_original_position') else 'BAD')"
    )
    assert "CLEAN" in out and "RESOLVER_OK" in out, out


def test_public_api_lazy_still_resolves():
    out = _run_fresh(
        "from bundleInspector import BundleInspector, Config;"
        "from bundleInspector.core import Orchestrator, PipelineStage, DedupCache;"
        "print(BundleInspector.__name__, Orchestrator.__name__, PipelineStage.__name__)"
    )
    assert "BundleInspector Orchestrator PipelineStage" in out, out


# --------------------------------------------------------------------------- parity

def _mkasset(name: str, src: str) -> JSAsset:
    b = src.encode("utf-8")
    return JSAsset(
        url=f"https://x/{name}.js", content=b,
        content_hash=hashlib.sha256(b).hexdigest()[:16], is_first_party=True,
    )


def _serial_analyzer() -> AssetAnalyzer:
    cfg = Config()
    parser = JSParser(tolerant=cfg.parser.tolerant)
    engine = RuleEngine(cfg.rules)
    engine.register_defaults()
    return AssetAnalyzer(parser, IRBuilder(), engine, DedupCache())


def _sig(findings):
    return sorted(
        (f.rule_id, str(f.category), str(f.severity), str(f.confidence), f.value_type,
         f.extracted_value, f.evidence.line,
         tuple(sorted((k, str(v)) for k, v in (f.metadata or {}).items())))
        for f in findings
    )


def test_empty_finding_metadata_annotation_skips_ir_projection() -> None:
    analyzer = _serial_analyzer()

    analyzer._annotate_finding_metadata(None, cast(Any, object()), [])


@pytest.mark.parametrize("src", [
    'const api = axios.create({baseURL:"https://api.x.com"}); api.get("/users"); axios.post("/api/v1/items/42",{});',
    'import("./mod").then(m => m.doThing()); const api = await import("./api"); api.get("/api/v1/hidden");',
    'import * as ns from "./ns"; const fn = ns.callEndpoint; fn("/api/admin/secret");',
    'const x = require("./x"); module.exports = require("./barrel"); fetch("/api/internal/reexport");',
    '(function(){function outer(){const c=window.axios;function inner(){const d=c;d.get("/api/nested/scope");}inner();}outer();})();',
    'function h(u){ if(u.isAdmin){ fetch("/api/v1/admin/users"); } }',
])
def test_serial_parallel_findings_identical(src):
    cfg = Config()
    asset_analysis.init_worker(cfg)
    a1, a2 = _mkasset("t", src), _mkasset("t", src)
    serial = _serial_analyzer().analyze_asset_standalone(a1, None, None)
    _, _, _, _, parallel = asset_analysis.analyze_asset_task((0, a2, None, None, cfg))
    assert _sig(serial) == _sig(parallel)
    assert a1.ast_hash == a2.ast_hash


def test_caller_selected_canary_context_reaches_serial_and_worker(monkeypatch) -> None:
    analyzer = _serial_analyzer()
    request = object()
    semantic_sarg_marker = object()
    observed: list[tuple[object | None, str | None, str | None]] = []

    def analyze_with_probe(_ir: object, context: object) -> list[object]:
        typed_context = cast(Any, context)
        observed.append(
            (
                typed_context.secret_suppression_canary,
                typed_context.canary_report_id,
                typed_context.canary_report_revision,
            )
        )
        typed_context.metadata["secret_suppression_canary_v1"] = {
            "schema_revision": "secret-suppression-canary-telemetry-v1",
            "authorized": 1,
        }
        typed_context.semantic_sarg_materialization = semantic_sarg_marker
        return []

    monkeypatch.setattr(analyzer.rule_engine, "analyze", analyze_with_probe)
    direct_telemetry: dict[str, object] = {}
    direct_semantic_sargs: list[Any] = []
    analyzer.analyze_asset_standalone(
        _mkasset("canary-serial", "const value = 1;"),
        None,
        None,
        secret_suppression_canary=cast(Any, request),
        canary_report_id="report-1",
        canary_report_revision="revision-1",
        canary_telemetry_sink=direct_telemetry,
        semantic_sarg_sink=direct_semantic_sargs,
    )

    monkeypatch.setattr(asset_analysis, "_ANALYZER", analyzer)
    config = Config()
    worker_result = asset_analysis.analyze_asset_task_with_telemetry(
        (
            0,
            _mkasset("canary-worker", "const value = 1;"),
            None,
            None,
            config,
            request,
            "report-1",
            "revision-1",
        )
    )

    assert observed == [
        (request, "report-1", "revision-1"),
        (request, "report-1", "revision-1"),
    ]
    assert direct_telemetry == {
        "schema_revision": "secret-suppression-canary-telemetry-v1",
        "authorized": 1,
    }
    assert worker_result[7] == direct_telemetry
    assert direct_semantic_sargs == [semantic_sarg_marker]
    assert worker_result[8] == (semantic_sarg_marker,)


def test_orchestrator_uses_asset_analyzer_and_delegates():
    from bundleInspector.core.orchestrator import Orchestrator

    orch = Orchestrator(Config())
    assert isinstance(orch._analyzer, AssetAnalyzer)
    # delegator forwards to the light analyzer
    src = 'fetch("/api/v1/thing");'
    asset = _mkasset("d", src)
    via_orch = orch.analyze_asset_standalone(asset, None, None)
    asset2 = _mkasset("d", src)
    via_analyzer = orch._analyzer.analyze_asset_standalone(asset2, None, None)
    assert _sig(via_orch) == _sig(via_analyzer)


@pytest.mark.asyncio
async def test_orchestrator_retains_worker_semantic_sarg_ephemerally(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.core.orchestrator as orchestrator_module
    from bundleInspector.core.orchestrator import Orchestrator

    asset = _mkasset("sarg-carrier", "const value = 1;")
    materialization = SargMaterialization(
        source_file_hash=asset.content_hash,
        upstream_completion=AnalyzerCompletionState.OTHER_INCOMPLETE,
        status=SargMaterializationStatus.INCOMPLETE,
        relation_work=0,
        relation_work_limit=1,
        facts=(),
        incomplete_reasons=("test_incomplete",),
    )

    async def run_worker(*_args: Any, **_kwargs: Any) -> list[tuple[Any, ...]]:
        return [(0, True, [], None, "test", [], [], {}, (materialization,))]

    async def skip_checkpoint(*_args: Any, **_kwargs: Any) -> None:
        return None

    orchestrator = Orchestrator(
        Config(cache_dir=tmp_path, job_id="semantic-sarg-carrier")
    )
    monkeypatch.setattr(
        orchestrator_module,
        "_run_bounded_process_batches",
        run_worker,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", skip_checkpoint)

    assert len(await orchestrator._stage_analyze([asset])) == 0
    assert orchestrator._semantic_sarg_materializations == {
        asset.content_hash: materialization,
    }
