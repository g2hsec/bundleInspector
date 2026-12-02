"""FIX-R4T2 item 1 (R4-04): each original source of a script's map is its own work item.

The script's item merges each `VirtualSourceOutcome` in the source's place, so its output is
byte-identical to analyzing the sources itself, whatever order and worker produced the outcomes; a
source whose own window ended or that failed is disclosed exactly as before.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core.analysis_deadline import ANALYSIS_DEADLINE_REASON
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.asset_analyzer import VirtualSourceOutcome, admitted_virtual_sources
from bundleInspector.core.virtual_source_work import (
    MAX_RUN_VIRTUAL_SOURCE_ITEMS,
    VirtualSourceBudget,
    admitted_sources,
    outcome_of,
    plan_items,
    run_virtual_source,
    select_source,
)
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.models import JSAsset

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"


def _corpus_sources(limit: int) -> dict[str, str]:
    files = sorted(
        path for path in _CORPUS.rglob("*")
        if path.is_file() and path.suffix in {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"}
    )
    assert len(files) >= limit
    return {
        f"webpack:///src/{path.relative_to(_CORPUS).as_posix()}": path.read_text(encoding="utf-8")
        for path in files[:limit]
    }


def _sourcemap(sources: dict[str, str]) -> SourceMapInfo:
    return SourceMapInfo(
        url="https://example.test/app.js.map", content=None, is_inline=False,
        sources=list(sources), sources_content=list(sources.values()), mappings="",
    )


def _asset() -> JSAsset:
    script = 'fetch("/api/generated-only", {method: "POST"});\nconst token = "/api/shared";\n'
    return JSAsset(
        id="generated", url="https://example.test/app.js", content=script.encode(),
        content_hash="c" * 64, is_first_party=True,
    )


def _analyze(sourcemap, outcomes=None):
    analyzer = _build_analyzer(Config())
    asset = _asset()
    events: list[dict] = []
    findings = analyzer.analyze_asset_standalone(
        asset, None, sourcemap, events, virtual_source_outcomes=outcomes,
    )
    # Any two analyses differ in each finding's `id` (a fresh UUID) and `created_at` (the wall
    # clock); every other byte must match.
    return (
        json.dumps(
            [finding.model_dump(mode="json", exclude={"id", "created_at"}) for finding in findings],
            sort_keys=True,
        ),
        json.dumps(events, sort_keys=True, default=str),
        list(asset.parse_errors),
    )


def _outcomes(sourcemap, order_seed):
    admitted = admitted_virtual_sources(sourcemap)
    random.Random(order_seed).shuffle(admitted)
    # Two other analyzers than the script's, alternating: any worker, any order.
    workers = [_build_analyzer(Config()), _build_analyzer(Config())]
    return {
        key: run_virtual_source(workers[position % 2], path, content, True)
        for position, (path, content, key) in enumerate(admitted)
    }


@pytest.mark.parametrize("order_seed", [0, 1])
def test_outcomes_merge_byte_identically_in_any_order(order_seed):
    sourcemap = _sourcemap(_corpus_sources(6))
    inline = _analyze(sourcemap)
    merged = _analyze(sourcemap, _outcomes(sourcemap, order_seed))
    assert merged == inline
    assert any(finding["metadata"].get("virtual_source") for finding in json.loads(inline[0]))


def test_a_source_whose_window_ended_or_that_failed_is_disclosed_as_before():
    sourcemap = _sourcemap(_corpus_sources(6))
    admitted = admitted_virtual_sources(sourcemap)
    outcomes = _outcomes(sourcemap, 0)
    late, broken = admitted[1][2], admitted[3][2]
    outcomes[late] = outcome_of(TimeoutError("asset work exceeded 1.000s"))
    outcomes[broken] = outcome_of(RuntimeError("fixture"))
    assert outcomes[late] == VirtualSourceOutcome("deadline")
    assert outcomes[broken] == VirtualSourceOutcome("failed", exception_type="RuntimeError")
    findings, events, errors = _analyze(sourcemap, outcomes)
    events = json.loads(events)
    assert {"component": "virtual_source", "reason": ANALYSIS_DEADLINE_REASON,
            "skipped_sources": 1, "partial_results": True} in events
    failed = [event for event in events if event.get("component") == "virtual_source_analysis"]
    assert [(event["reason"], event["exception_type"]) for event in failed] == [("failed", "RuntimeError")]
    assert errors
    # Exactly the two sources are missing: the output equals an inline analysis without them.
    kept = {path: content for path, content, key in admitted if key not in {late, broken}}
    kept_findings = json.loads(_analyze(_sourcemap(kept))[0])
    assert json.loads(findings) == kept_findings


def test_planning_reuses_durable_outcomes_and_bounds_the_run():
    sourcemap = _sourcemap(_corpus_sources(5))
    admitted = admitted_sources(sourcemap)
    finished = VirtualSourceOutcome("completed")
    items, reused, inline_bytes = plan_items(7, admitted, {admitted[0][2]: finished}, VirtualSourceBudget())
    assert reused == {admitted[0][2]: finished}
    assert [item.key for item in items] == [key for _path, _content, key, _size in admitted[1:]]
    assert {item.asset_index for item in items} == {7} and inline_bytes == 0
    assert [select_source(sourcemap, item.key) for item in items] == [content for _p, content, _k, _s in admitted[1:]]

    budget = VirtualSourceBudget()
    budget.items = MAX_RUN_VIRTUAL_SOURCE_ITEMS - 2
    items, reused, inline_bytes = plan_items(0, admitted, {}, budget)
    assert len(items) == 2 and reused == {}
    assert inline_bytes == sum(size for _path, _content, _key, size in admitted[2:])
