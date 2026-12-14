"""F02 §6.3 / §3.3: many unique names no longer switch off request reconstruction.

Before F02-1 the IR counted property names into a 10,000 unique-name cap; past it the IR was
marked partial, the syntax index returned None without an event, and the user example of F02
§1 vanished from a 203 KiB chunk with 12,000 names and from a 1 MiB diverse bundle. The
inputs are generated (``tests/fixtures/request_reconstruction/*.gen.py``); nothing large is
committed.
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_FILE_URL = "https://app.example.com/static/js/592.chunk.js"


def _generator(file_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(file_name.replace(".", "_"), _FIXTURES / file_name)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _analyze(source: str) -> tuple[Any, list[Any], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, _FILE_URL, digest)
    context = AnalysisContext(file_url=_FILE_URL, file_hash=digest, source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return ir, list(engine.analyze(ir, context)), context


def _assert_user_example_reported(results: list[Any], path: str) -> Any:
    url = f"https://api.example.com/v1/{path}"
    rows = [
        result for result in results
        if result.value_type == "api_endpoint" and result.extracted_value == url
    ]
    assert rows, sorted(str(result.extracted_value) for result in results)
    contract = rows[0].metadata["request_contract"]
    assert contract["method"] == "POST"
    assert contract["headers"]["Content-Type"] == "application/json"
    assert contract["headers"]["Group-Seq"] == "group-7"
    return rows[0]


def _assert_no_ir_truncation(ir: Any, context: AnalysisContext) -> None:
    assert ir.partial is False
    assert ir.errors == []
    events = [event for event in context.metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    assert not [event for event in events if event.get("component") == "intermediate_representation"]
    assert not [
        event for event in events
        if str(event.get("reason", "")).startswith("syntax_index_unavailable:")
    ]


@pytest.mark.parametrize("unique_names", [12_000, 50_000])
def test_chunk_with_many_unique_names_reports_the_user_example(unique_names: int) -> None:
    source = _generator("large_identifiers.gen.py").build(unique_names)
    ir, results, context = _analyze(source)

    assert len(ir.identifiers) > unique_names
    _assert_no_ir_truncation(ir, context)
    _assert_user_example_reported(results, "lan001A05")


def test_one_mib_diverse_bundle_reports_both_user_example_calls() -> None:
    source = _generator("large_bundle.gen.py").build(1024 * 1024)
    ir, results, context = _analyze(source)

    assert len(source.encode("utf-8")) >= 1024 * 1024
    # More unique binding names than the former 10,000 cap; property names are counted apart.
    assert len(ir.identifiers) > 10_000
    assert ir.property_names
    _assert_no_ir_truncation(ir, context)
    _assert_user_example_reported(results, "lan001A05")
    _assert_user_example_reported(results, "prompt001A03")


def test_four_mib_bundle_reports_both_user_example_calls() -> None:
    # F02 §9.3 / RC7: at 4 MiB the source-bound IR view ends at its work cap. The cap stops
    # work without revoking the sealed binding: the request sites of the sealed source are
    # published as assumed rows that name the verification no walk performed.
    source = _generator("large_bundle.gen.py").build(4 * 1024 * 1024)
    _, results, context = _analyze(source)

    assert len(source.encode("utf-8")) >= 4 * 1024 * 1024
    for path in ("lan001A05", "prompt001A03"):
        row = _assert_user_example_reported(results, path)
        assert row.confidence.value == "medium"
        assert row.metadata["analysis_assumptions"] == ["request_site_unverified"]
    reasons = {
        (event.get("component"), event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", []) if isinstance(event, dict)
    }
    assert ("public_config_detector", "source_bound_ir_work_cap") in reasons
