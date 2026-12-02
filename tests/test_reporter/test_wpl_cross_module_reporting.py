"""WP-L TNT-08 (reporting): a flow linked across two ES modules in SARIF, JSON, the chain view and MCP.

SARIF must name two distinct artifacts, JSON must round-trip both locations, the text chain view
must name the source file, and the MCP flow view -- whose contract binds every step to the one
asset of its finding -- must keep such a flow absent instead of misattributing the source line.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.correlator.cross_module_taint import (
    CrossModuleSummaries,
    analyzed_files,
    new_cross_module_flows,
)
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.reporter.chain_view import build_chains, render_chains
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding, JSAsset, Report

_ORIGIN_URL = "https://app.example/assets/origin.js"
_VIEW_URL = "https://app.example/assets/view.js"
_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)
_SINGLE_URL = "https://app.example/assets/single.js"
_SINGLE = "const own = location.hash;\ndocument.body.innerHTML = own;\n"


def _report(files: dict[str, str], line_mapper: LineMapper | None = None) -> Report:
    config = Config()
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    analyzer = AssetAnalyzer(JSParser(tolerant=config.parser.tolerant), IRBuilder(), engine, DedupCache())
    assets = []
    summaries = CrossModuleSummaries()
    findings: list[Finding] = []
    for url, source in files.items():
        content = source.encode("utf-8")
        asset = JSAsset(
            url=url,
            content=content,
            content_hash=hashlib.sha256(content).hexdigest(),
            is_first_party=True,
        )
        assets.append(asset)
        analyzed = analyzer.analyze_asset_standalone(asset, line_mapper, None)
        summaries.add(getattr(analyzed, "cross_module_summary", None))
        findings.extend(analyzed)
    flows, _events = new_cross_module_flows(findings, summaries, analyzed_files(assets))
    findings.extend(flows)
    return Report(findings=findings, assets=assets)


def _linked(report: Report) -> Finding:
    (flow,) = [finding for finding in report.findings if finding.metadata.get("cross_module")]
    return flow


def _code_flows(report: Report) -> list[list[dict[str, Any]]]:
    sarif = json.loads(SARIFReporter().generate(report))
    return [
        [step["location"]["physicalLocation"] for step in flow["threadFlows"][0]["locations"]]
        for result in sarif["runs"][0]["results"]
        for flow in result.get("codeFlows", [])
    ]


_PAIR = {_ORIGIN_URL: _ORIGIN, _VIEW_URL: _VIEW}


@pytest.mark.parametrize("exported_json", [False, True])
def test_sarif_code_flow_names_two_distinct_artifacts(exported_json: bool) -> None:
    report = _report(_PAIR)
    if exported_json:
        report = Report.model_validate_json(JSONReporter().generate(report))

    (locations,) = _code_flows(report)

    assert locations == [
        {
            "artifactLocation": {"uri": _ORIGIN_URL, "index": 0},
            "region": {"startLine": 1, "startColumn": 25},
        },
        {
            "artifactLocation": {"uri": _VIEW_URL, "index": 1},
            "region": {"startLine": 2, "startColumn": 1},
        },
    ]
    sarif = json.loads(SARIFReporter().generate(report))
    (result,) = [item for item in sarif["runs"][0]["results"] if "codeFlows" in item]
    # the result itself is located at the sink
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == _VIEW_URL
    assert result["codeFlows"][0]["properties"] == {
        "proofScope": "static_dataflow",
        "execution": "unverified",
        "approximate": False,
    }


@pytest.mark.parametrize("exported_json", [False, True])
def test_sarif_uses_the_mapped_position_of_each_file(exported_json: bool) -> None:
    mapper = LineMapper()
    mapper.add_mapping(LineMapping(1, 500, 1, 0))
    mapper.add_mapping(LineMapping(1, 900, 2, 0))
    report = _report(_PAIR, mapper)
    flow = _linked(report)
    source_column = mapper.get_original(1, 24)[1]
    assert flow.metadata["flow_locations"]["source"]["original"] == {
        "file_url": _ORIGIN_URL,
        "line": 1,
        "column": source_column,
    }
    if exported_json:
        report = Report.model_validate_json(JSONReporter().generate(report))

    (locations,) = _code_flows(report)

    assert [location["artifactLocation"]["uri"] for location in locations] == [
        _ORIGIN_URL,
        _VIEW_URL,
    ]
    assert locations[0]["region"] == {"startLine": 1, "startColumn": source_column + 1}
    assert locations[1]["region"] == {
        "startLine": 1,
        "startColumn": mapper.get_original(2, 0)[1] + 1,
    }


def test_sarif_drops_the_trace_when_the_source_asset_is_not_in_the_report() -> None:
    report = _report(_PAIR)
    report = report.model_copy(update={"assets": [report.assets[1]]})

    assert _code_flows(report) == []
    sarif = json.loads(SARIFReporter().generate(report))
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_json_round_trip_keeps_both_locations() -> None:
    report = _report(_PAIR)
    flow = _linked(report)

    restored = Report.model_validate_json(JSONReporter().generate(report))

    restored_flow = _linked(restored)
    assert restored_flow.id == flow.id
    assert restored_flow.evidence.file_url == _VIEW_URL
    for key in ("source_location", "flow_locations", "module_link", "flow_path", "cross_module"):
        assert restored_flow.metadata[key] == flow.metadata[key], key
    assert restored_flow.meaning == flow.meaning
    assert restored_flow.meaning.execution == "unverified"


def test_chain_view_names_the_source_file_and_keeps_the_chain_shape() -> None:
    report = _report({**_PAIR, _SINGLE_URL: _SINGLE})

    chains = build_chains(report)

    linked, single = sorted(chains, key=lambda chain: chain["file"] != _VIEW_URL)
    assert (linked["file"], single["file"]) == (_VIEW_URL, _SINGLE_URL)
    # same keys as a single-file chain, plus the index every recorded-location flow carries
    assert set(linked) == set(single) | {"finding_index"}
    assert report.findings[linked["finding_index"]] is _linked(report)
    assert (linked["kind"], linked["source_line"], linked["sink_line"]) == ("confirmed", 1, 2)

    text = render_chains(chains, report)
    assert text.count("location @L1 in origin.js") == 2  # source row and flow row
    assert "location @L1  →  `own`" in text
    # without the report the rendering is the legacy one
    legacy = render_chains(chains)
    assert "in origin.js" not in legacy
    assert legacy == text.replace(" in origin.js", "")
    assert render_chains([], report) == ""


def test_chain_view_ignores_a_stale_finding_index() -> None:
    report = _report(_PAIR)
    chains = build_chains(report)
    other = Report(findings=[report.findings[0]], assets=report.assets)

    assert "in origin.js" not in render_chains(chains, other)
    assert "in origin.js" not in render_chains(chains, Report())
    assert "in origin.js" not in render_chains([{**chains[0], "finding_index": "1"}], report)


def test_mcp_flow_view_keeps_a_two_file_flow_absent() -> None:
    report = _report({**_PAIR, _SINGLE_URL: _SINGLE})
    steps = PrivilegedAnalysisProjector._stored_flow_steps(report)
    (single_flow,) = [
        finding
        for finding in report.findings
        if finding.value_type == "taint_flow" and not finding.metadata.get("cross_module")
    ]

    # The v9 flow view binds every step to the finding's one asset; a step in another file
    # cannot be carried, so the flow path stays unavailable rather than misattributed.
    linked = _linked(report)
    assert steps(linked) == ()
    assert steps(single_flow) == tuple(single_flow.metadata["flow_path"])

    # The projection serves the linked finding like every other one; only its flow view is absent.
    projector = PrivilegedAnalysisProjector(b"k" * 32)

    def flow_link_state(owner: Report, finding: Finding) -> str:
        context = projector.finding_context(
            owner, finding, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="wpl-job"
        )
        assert context.summary.value_type == "taint_flow"
        assert context.summary.asset_ref is not None
        (link,) = [item for item in context.links if item.component.value == "flow_path"]
        return str(link.state.value)

    def flow_feature_state(owner: Report) -> str:
        manifest = projector.build_manifest(
            owner, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="wpl-job"
        )
        (feature,) = [
            item for item in manifest.feature_availability if item.feature == "flow_path"
        ]
        return str(feature.state.value)

    assert projector.flow_path(report, linked, raw_analysis_key="wpl-job") is None
    assert flow_link_state(report, linked) == "unavailable"
    view = projector.flow_path(report, single_flow, raw_analysis_key="wpl-job")
    assert view is not None and (view.source.line, view.sink.line) == (1, 2)
    assert flow_link_state(report, single_flow) == "available"
    assert flow_feature_state(report) == "available"
    # a report whose only flow spans two files offers no flow view at all
    pair_only = _report(_PAIR)
    assert flow_link_state(pair_only, _linked(pair_only)) == "unavailable"
    assert flow_feature_state(pair_only) == "unavailable"
