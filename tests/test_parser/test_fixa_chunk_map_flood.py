"""FIX-A R2-01: a webpack chunk map is reported in bounded, aggregated form.

One finding per chunk script up to `_MAX_WEBPACK_CHUNK_FINDINGS` per file (named chunks first);
every rule that names more is one `webpack_chunk_map` summary. Ids that `X.e(<id>)` calls
supply are never multiplied into one finding per id and rule. The summary is a reporting
bound only (the dependency frontier fetches from the runtime facts): its completeness note
carries `coverage_preserved`.
"""

from __future__ import annotations

import hashlib
import json
import time

from bundleInspector.config import RuleConfig
from bundleInspector.parser import chunk_analyzer
from bundleInspector.parser.chunk_analyzer import ChunkAnalyzer
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine


def _context(source: str) -> tuple[object, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="fixa-runtime.js", file_hash=digest, source_content=source)
    return build_ir(parsed.ast, context.file_url, digest), context


def _chunk_rows(source: str) -> tuple[list, AnalysisContext, float]:
    ir, context = _context(source)
    started = time.perf_counter()
    rows = list(ChunkAnalyzer().match(ir, context))
    return rows, context, time.perf_counter() - started


def _events(context: AnalysisContext) -> list[dict]:
    return [
        event for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "chunk_analyzer"
    ]


def _flood(rules: int, ids: int, *, batched: bool = False) -> str:
    """REVIEW-R2 R2-01 repro: `rules` id-accepting runtimes and `ids` ensure calls."""
    owners = "".join(f'var r{i}={{}};r{i}.u=e=>"d{i}/"+e+".js";r{i}.p="/x/";' for i in range(rules))
    if batched:
        calls = "Promise.all([" + ",".join(f"q.e({i})" for i in range(ids)) + "]).then(f);"
    else:
        calls = "".join(f"q.e({i}).then(f);" for i in range(ids))
    return owners + "self.webpackChunkapp=[];" + calls


def _size(rows: list) -> int:
    return len(json.dumps([vars(row) for row in rows], default=str))


def _named_runtime(chunks: int) -> str:
    names = ",".join(f'{i}:"page-{i}"' for i in range(0, chunks, 3))
    names = names + ',7:"admin-panel"' if chunks > 7 else names
    hashes = ",".join(f'{i}:"h{i:05d}"' for i in range(chunks))
    return (
        'n.p="/";n.u=function(e){return"static/js/"+({' + names + "}[e]||e)"
        '+"."+{' + hashes + '}[e]+".chunk.js"};'
    )


def test_hostile_ensure_ids_across_many_rules_are_bounded_and_summarized() -> None:
    rows, context, seconds = _chunk_rows(_flood(16, 1250))
    single = [row for row in rows if row.value_type == "webpack_chunk"]
    summaries = [row for row in rows if row.value_type == "webpack_chunk_map"]
    assert len(single) <= chunk_analyzer._MAX_ENSURE_ID_CHUNK_FINDINGS
    assert len(summaries) == 16
    assert all(row.metadata["chunk_id_count"] == 1250 for row in summaries)
    assert sum(row.metadata["summarized_chunk_ids"] for row in summaries) == 16 * 1250 - len(single)
    assert all(len(row.metadata["sample_urls"]) <= chunk_analyzer._CHUNK_MAP_URL_SAMPLE for row in summaries)
    assert {row.extracted_value for row in summaries} == {f"/x/d{i}/${{...}}.js" for i in range(16)}
    assert _events(context) == [{
        "component": "chunk_analyzer",
        "reason": "webpack_chunk_map_truncated",
        "partial_results": True,
        "truncated": ["findings"],
        "limit": chunk_analyzer._MAX_WEBPACK_CHUNK_FINDINGS,
        "coverage_preserved": True,
    }]
    assert _size(rows) < 200_000
    assert seconds < 10.0


def test_twenty_thousand_id_runtime_is_bounded_in_size_and_time() -> None:
    rows, _context, seconds = _chunk_rows(_flood(1, 20_000, batched=True))
    assert len(rows) <= chunk_analyzer._MAX_ENSURE_ID_CHUNK_FINDINGS + 1
    summary, = [row for row in rows if row.value_type == "webpack_chunk_map"]
    assert summary.metadata["chunk_id_count"] == 20_000
    assert summary.metadata["chunk_id_sources"] == {"chunk_table": 0, "ensure_call": 20_000}
    assert _size(rows) < 100_000
    assert seconds < 10.0


def test_named_chunks_are_reported_first_and_listed_in_the_summary() -> None:
    rows, _context, _seconds = _chunk_rows(_named_runtime(2_000))
    single = [row for row in rows if row.value_type == "webpack_chunk"]
    summary, = [row for row in rows if row.value_type == "webpack_chunk_map"]
    assert len(single) == chunk_analyzer._MAX_WEBPACK_CHUNK_FINDINGS
    assert all(row.metadata["chunk_name"] for row in single)
    assert any(row.metadata["chunk_name"] == "admin-panel" for row in single)
    assert summary.metadata["chunk_id_count"] == 2_000
    assert summary.metadata["reported_individually"] == chunk_analyzer._MAX_WEBPACK_CHUNK_FINDINGS
    assert summary.extracted_value.startswith("/static/js/") and summary.extracted_value.endswith(".chunk.js")
    assert len(summary.metadata["chunk_names"]) <= chunk_analyzer._CHUNK_MAP_NAME_SAMPLE


def test_small_map_keeps_one_finding_per_script_and_no_note() -> None:
    rows, context, _seconds = _chunk_rows(_named_runtime(12))
    assert [row.value_type for row in rows] == ["webpack_chunk"] * 12
    assert _events(context) == []


def test_full_engine_stays_bounded_on_the_flood() -> None:
    ir, context = _context(_flood(16, 1250))
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    chunk_findings = [f for f in findings if f.value_type in {"webpack_chunk", "webpack_chunk_map"}]
    assert len(chunk_findings) <= chunk_analyzer._MAX_ENSURE_ID_CHUNK_FINDINGS + 16
