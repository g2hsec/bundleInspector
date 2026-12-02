"""WP-L TNT-08 (per-asset part): the cross-module summary an analyzed asset returns with its findings.

A file with no finding at all (the module that only exports a source value) still has a summary,
the serial, worker and facts-only paths produce the same summary, and the list shapes of the
worker contracts are unchanged.
"""

from __future__ import annotations

import hashlib
import json
import pickle
from typing import Any

import pytest

from bundleInspector.config import Config, RuleConfig
from bundleInspector.core import asset_analysis
from bundleInspector.core.asset_analyzer import (
    _FILE_METADATA_KEYS,
    AssetAnalyzer,
    AssetFindings,
)
from bundleInspector.core.dedup import DedupCache
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding, IntermediateRepresentation, JSAsset

_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)
_PLAIN = "var a = location.hash;\ndocument.body.innerHTML = a;\n"


def _analyzer(rules: RuleConfig | None = None) -> AssetAnalyzer:
    config = Config()
    engine = RuleEngine(rules or config.rules)
    engine.register_defaults()
    return AssetAnalyzer(JSParser(tolerant=config.parser.tolerant), IRBuilder(), engine, DedupCache())


def _asset(name: str, source: str) -> JSAsset:
    content = source.encode("utf-8")
    return JSAsset(
        url=f"https://app.example/assets/{name}",
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True,
    )


def _prebuilt(name: str, source: str) -> tuple[IntermediateRepresentation, AnalysisContext]:
    asset = _asset(name, source)
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = IRBuilder().build(parsed.ast, asset.url, asset.content_hash)
    context = AnalysisContext(
        file_url=asset.url,
        file_hash=asset.content_hash,
        source_content=source,
        is_first_party=True,
    )
    return ir, context


def _own_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Events of the taint rule and of the summary (other detectors record their own notes)."""
    return [
        event
        for event in events
        if event.get("component") in {"taint_detector", "cross_module_taint"}
    ]


def _summary(findings: list[Finding]) -> dict[str, Any]:
    assert type(findings) is AssetFindings
    summary = findings.cross_module_summary
    assert isinstance(summary, dict)
    return summary


def test_file_without_findings_still_has_a_summary() -> None:
    asset = _asset("origin.js", _ORIGIN)

    findings = _analyzer().analyze_asset_standalone(asset, None, None)

    assert list(findings) == []
    assert _summary(findings) == {
        "version": 1,
        "file_url": asset.url,
        "file_hash": asset.content_hash,
        "is_first_party": True,
        "exports": [
            {
                "name": "selected",
                "local": "selected",
                "kind": "location",
                "step": ".slice()",
                "source_line": 1,
                "source_column": 24,
                "export_line": 1,
                "export_column": 13,
                "loc_prop": "hash",
                "sanitizers": [],
                "approximate": False,
                "assumptions": [],
                "original_file_url": None,
                "original_line": None,
                "original_column": None,
            }
        ],
    }


def test_import_sink_is_located_like_a_finding_of_the_file() -> None:
    asset = _asset("view.js", _VIEW)

    findings = _analyzer().analyze_asset_standalone(asset, None, None)

    (indicator,) = [finding for finding in findings if finding.value_type == "dom_html_sink"]
    summary = _summary(findings)
    (sink,) = summary["import_sinks"]
    # the record carries the evidence and annotations a finding at the sink position gets
    assert sink["evidence"] == indicator.evidence.model_dump(mode="json")
    assert sink["metadata"] == {"enclosing_scope": indicator.metadata["enclosing_scope"]}
    assert set(summary["file_metadata"]) == set(_FILE_METADATA_KEYS)
    indicator_metadata = indicator.model_dump(mode="json")["metadata"]
    assert summary["file_metadata"] == {
        key: indicator_metadata[key] for key in _FILE_METADATA_KEYS
    }
    assert summary["file_metadata"]["imports"] == ["./origin.js"]
    assert (sink["specifier"], sink["imported"], sink["local"]) == (
        "./origin.js",
        "selected",
        "selected",
    )
    assert (sink["sink"], sink["sink_line"], sink["sink_column"]) == ("innerhtml=", 2, 0)
    # the sink indicator of the same line already reports this sink
    assert sink["sink_surfaced"] is True
    assert "exports" not in summary


def test_sink_without_an_indicator_finding_is_marked_unsurfaced() -> None:
    analyzer = _analyzer()
    for rule in analyzer.rule_engine.rules:
        if rule.id == "sink-detector":
            rule.enabled = False

    findings = analyzer.analyze_asset_standalone(_asset("view.js", _VIEW), None, None)

    assert list(findings) == []
    (sink,) = _summary(findings)["import_sinks"]
    assert sink["sink_surfaced"] is False


def test_summary_is_plain_json_data() -> None:
    for name, source in (("origin.js", _ORIGIN), ("view.js", _VIEW)):
        summary = _summary(_analyzer().analyze_asset_standalone(_asset(name, source), None, None))

        assert json.loads(json.dumps(summary)) == summary


def test_assets_without_cross_module_facts_return_a_plain_list() -> None:
    findings = _analyzer().analyze_asset_standalone(_asset("plain.js", _PLAIN), None, None)

    assert type(findings) is list
    assert sorted(finding.value_type for finding in findings if finding.category.value == "sink") == [
        "dom_html_sink",
        "taint_flow",
    ]

    unparsable = _analyzer().analyze_asset_standalone(_asset("broken.js", "export const = ;;(\n"), None, None)
    assert type(unparsable) is list


@pytest.mark.parametrize("categories", [["secret"], ["endpoint", "domain"]])
def test_no_summary_when_the_sink_category_is_disabled(categories: list[str]) -> None:
    analyzer = _analyzer(RuleConfig(enabled_categories=categories))

    for name, source in (("origin.js", _ORIGIN), ("view.js", _VIEW)):
        findings = analyzer.analyze_asset_standalone(_asset(name, source), None, None)
        assert type(findings) is list
        ir, context = _prebuilt(name, source)
        assert type(analyzer.analyze_prebuilt_ir(ir, context)) is list


@pytest.mark.parametrize("categories", [["sink"], [" SINK "], ["sink", "secret"]])
def test_summary_needs_only_the_sink_category(categories: list[str]) -> None:
    analyzer = _analyzer(RuleConfig(enabled_categories=categories))

    origin = analyzer.analyze_asset_standalone(_asset("origin.js", _ORIGIN), None, None)
    view = analyzer.analyze_asset_standalone(_asset("view.js", _VIEW), None, None)

    assert [record["name"] for record in _summary(origin)["exports"]] == ["selected"]
    assert [record["sink"] for record in _summary(view)["import_sinks"]] == ["innerhtml="]


def test_disabled_taint_rule_means_no_summary() -> None:
    analyzer = _analyzer()
    for rule in analyzer.rule_engine.rules:
        if rule.id == "taint-flow-detector":
            rule.enabled = False

    findings = analyzer.analyze_asset_standalone(_asset("view.js", _VIEW), None, None)

    assert type(findings) is list
    assert [finding.value_type for finding in findings if finding.category.value == "sink"] == [
        "dom_html_sink"
    ]


@pytest.mark.parametrize(("name", "source"), [("origin.js", _ORIGIN), ("view.js", _VIEW)])
def test_prebuilt_and_standalone_paths_return_the_same_summary(name: str, source: str) -> None:
    analyzer = _analyzer()
    standalone = _summary(analyzer.analyze_asset_standalone(_asset(name, source), None, None))

    ir, context = _prebuilt(name, source)
    prebuilt = _summary(analyzer.analyze_prebuilt_ir(ir, context))

    # `analyze_prebuilt_ir` has no asset (local files carry no load context); nothing else differs
    assert prebuilt == standalone
    assert _own_events(context.metadata.get("analysis_incomplete", [])) == []


@pytest.mark.parametrize(("name", "source"), [("origin.js", _ORIGIN), ("view.js", _VIEW)])
def test_worker_contracts_keep_their_shape_and_carry_the_summary(
    name: str,
    source: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = _analyzer().analyze_asset_standalone(_asset(name, source), None, None)
    monkeypatch.setattr(asset_analysis, "_ANALYZER", None)
    config = Config()

    telemetry = asset_analysis.analyze_asset_task_with_telemetry(
        (3, _asset(name, source), None, None, config)
    )
    legacy = asset_analysis.analyze_asset_task((3, _asset(name, source), None, None, config))

    assert len(telemetry) == 9 and len(legacy) == 5
    assert telemetry[0] == legacy[0] == 3
    assert _own_events(telemetry[6]) == []
    for worker_findings in (telemetry[5], legacy[4]):
        assert isinstance(worker_findings, list)
        assert _summary(worker_findings) == _summary(serial)
        assert [finding.value_type for finding in worker_findings] == [
            finding.value_type for finding in serial
        ]
    # the process boundary keeps the summary attached to the findings
    restored = pickle.loads(pickle.dumps(telemetry))
    assert len(restored) == 9
    assert _summary(restored[5]) == _summary(serial)
    assert [finding.evidence for finding in restored[5]] == [finding.evidence for finding in serial]


def test_positions_are_mapped_like_finding_evidence() -> None:
    mapper = LineMapper()
    mapper.add_mapping(LineMapping(1, 40, 1, 0))
    mapper.add_mapping(LineMapping(1, 400, 2, 0))
    analyzer = _analyzer()

    origin = _summary(analyzer.analyze_asset_standalone(_asset("origin.js", _ORIGIN), mapper, None))
    view_findings = analyzer.analyze_asset_standalone(_asset("view.js", _VIEW), mapper, None)

    (exported,) = origin["exports"]
    assert (exported["source_line"], exported["source_column"]) == (1, 24)
    assert (exported["original_line"], exported["original_column"]) == mapper.get_original(1, 24)
    (indicator,) = [finding for finding in view_findings if finding.value_type == "dom_html_sink"]
    (sink,) = _summary(view_findings)["import_sinks"]
    assert sink["evidence"] == indicator.evidence.model_dump(mode="json")
    assert sink["evidence"]["original_line"] == 1
    assert sink["evidence"]["original_column"] == mapper.get_original(2, 0)[1]


def test_summary_failure_keeps_the_findings_and_is_disclosed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing(self: AssetAnalyzer, *args: Any) -> dict[str, Any]:
        raise RuntimeError("summary boom")

    monkeypatch.setattr(AssetAnalyzer, "_build_cross_module_summary", failing)
    analyzer = _analyzer()
    events: list[dict[str, Any]] = []

    findings = analyzer.analyze_asset_standalone(_asset("view.js", _VIEW), None, None, events)

    assert type(findings) is list
    assert [finding.value_type for finding in findings] == ["dom_html_sink"]
    failure = {"component": "cross_module_taint", "reason": "summary_failed", "partial_results": True}
    assert _own_events(events) == [failure]

    ir, context = _prebuilt("view.js", _VIEW)
    prebuilt = analyzer.analyze_prebuilt_ir(ir, context)
    assert type(prebuilt) is list
    assert [finding.value_type for finding in prebuilt] == ["dom_html_sink"]
    assert _own_events(context.metadata["analysis_incomplete"]) == [failure]


def test_barrel_file_summary_lists_the_names_it_only_passes_on() -> None:
    source = 'export { a as b } from "./x.js";\nexport * from "./y.js";\n'

    summary = _summary(_analyzer().analyze_asset_standalone(_asset("index.js", source), None, None))

    assert summary["indirect_exports"] == ["b"]
    assert summary["export_all"] is True
    assert "exports" not in summary and "import_sinks" not in summary
    assert "file_metadata" not in summary
