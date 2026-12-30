"""A position a report shows is a place in the delivered file, not in the beautified text.

The files here are one line each, so a position of the text the rules read (its line 14) does not
exist in them. Every position must stand at the code it is about.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached
from bundleInspector.core.delivered_positions import (
    deliver_finding_positions,
    deliver_summary_positions,
)
from bundleInspector.correlator.member_path_linker import parse_member_path_summary
from bundleInspector.normalizer.beautify import Beautifier
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.rules.location_urls import MEMBER_PATH_SUMMARY_KEY
from bundleInspector.storage.models import Finding, Report
from tests.test_core.test_fixt_asset_deadline import _analyzer, _asset
from tests.test_core.test_member_path_orchestrator import PAGE, _orchestrator

_STATIC = "https://example.com/static/"
_WRITER = (
    'var NX=NX||{};NX.api={};var q=1;NX.api.BASE="https://api.example.com";'
    'function send(b){return fetch(NX.api.BASE+"/own/save",{method:"POST",body:JSON.stringify(b)})}'
    'function one(){send({a:1})}function two(){send({b:2})}one();two();'
)
_READER = 'var z=0;function go(){return fetch(NX.api.BASE+"/v1/list")}go();'
_EXPORTER = (
    '(self.webpackChunka=self.webpackChunka||[]).push([[1],{1:function(e,t,n){t.L={u:"https://m.example.com"};var w=1},'
    '2:function(e,t,n){var r=n(1);fetch(r.L.u+"/mod/x")}}]);'
)
_IMPORTER = (
    '(self.webpackChunka=self.webpackChunka||[]).push([[2],{3:function(e,t,n){var v=5;var r=n(1);fetch(r.L.u+"/mod/y")}}]);'
)
_LOCATION = 'var q=1;var BASE=location.origin+"/svc/api";function f(){return fetch(BASE+"/a/b")}f();'
FILES = {
    _STATIC + name: (source, PAGE) for name, source in {
        "a.js": _WRITER, "b.js": _READER, "c.js": _EXPORTER, "d.js": _IMPORTER, "e.js": _LOCATION,
    }.items()
}
# What stands at each kind of position.
CODE = {
    "url_resolution.absolute.basis_location": r"NX\.api\.BASE=",
    # A column may be off by the blanks the beautified line has before it (`u: "..."`).
    "request_reconstruction.url.absolute.basis_location": r"NX\.api\.BASE=|\"?https://m\.example\.com\"",
    "request_reconstruction.body.variants.caller": r"send\(\{[ab]:",
    "member_path_resolution.references.location": r"NX\.api\.BASE=",
    "member_path_resolution.references.writes": r"NX\.api\.BASE=",
    "module_export_resolution.references.location": r"\"?https://m\.example\.com\"",
    "readers": r"BASE\+",
}


def _positions(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, dict[str, Any]]]:
    if isinstance(value, dict):
        if "line" in value and "column" in value:
            yield ".".join(path), value
        for key, item in value.items():
            yield from _positions(item, (*path, key))
    elif isinstance(value, list):
        for item in value:
            yield from _positions(item, path)


def _shown(findings: list[Finding], sources: dict[str, str]) -> dict[str, set[str]]:
    """The code at every position of the findings' metadata, by the kind of the position."""
    found: dict[str, set[str]] = {}
    for finding in findings:
        for kind, position in _positions(finding.metadata):
            if kind in {"normalized_evidence"}:
                continue
            source = sources[position.get("asset_url", finding.evidence.file_url)]
            lines = source.split("\n")
            assert 1 <= position["line"] <= len(lines), (kind, position)
            found.setdefault(kind, set()).add(lines[position["line"] - 1][position["column"]:])
    return found


@pytest.mark.parametrize("mode", ["workers", "serial", "isolated"])
async def test_every_shown_position_is_in_the_delivered_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str,
) -> None:
    orchestrator = _orchestrator(
        monkeypatch, tmp_path, f"positions-{mode}", FILES, serial=mode == "serial", isolated=mode == "isolated",
    )
    report: Report = await orchestrator.run(["https://example.com/"])
    found = _shown(report.findings, {url: source for url, (source, _page) in FILES.items()})
    assert set(found) == set(CODE)
    for kind, code in CODE.items():
        assert all(re.match(code, text) for text in found[kind]), (kind, found[kind])
    assert len(found["request_reconstruction.body.variants.caller"]) == 2


def test_an_interrupted_annotation_still_maps_the_positions(monkeypatch: pytest.MonkeyPatch) -> None:
    normalized = Beautifier().beautify(_WRITER)
    analyzer = _analyzer()

    def interrupted(*_args: Any) -> None:
        raise AnalysisDeadlineReached

    monkeypatch.setattr(analyzer, "_annotate_finding_metadata", interrupted)
    asset = _asset(normalized.content)
    findings = analyzer.analyze_asset_standalone(asset, normalized.line_mapper, None, [])
    found = _shown(findings, {asset.url: _WRITER})
    callers = found["request_reconstruction.body.variants.caller"]
    assert len(callers) == 2 and all(re.match(r"send\(\{[ab]:", text) for text in callers)


async def test_a_summary_of_an_older_checkpoint_is_not_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Its positions are those of the beautified text."""
    orchestrator = _orchestrator(monkeypatch, tmp_path, "positions-old", FILES, serial=True)
    await orchestrator.run(["https://example.com/"])
    summaries = orchestrator._module_export_summaries.to_state()
    writer = next(item for item in summaries if item["file_url"].endswith("a.js"))
    assert parse_member_path_summary(writer) is not None
    older = copy.deepcopy(writer)
    older[MEMBER_PATH_SUMMARY_KEY]["version"] = 1
    with pytest.raises(ValueError, match="unsupported"):
        parse_member_path_summary(older)


def _mapper() -> LineMapper:
    mapper = LineMapper()
    mapper.add_mapping(LineMapping(original_line=1, original_column=100, normalized_line=7, normalized_column=4))
    return mapper


def test_a_position_is_mapped_once_and_only_in_its_own_file() -> None:
    from tests.test_reporter.test_dashboard_reporter import _request_finding

    shared = {"line": 7, "column": 6}
    finding = _request_finding(0, {
        "url_resolution": {"absolute": [{"basis_location": shared}, {"url": "https://x.example/"}]},
        "request_reconstruction": {
            "url": {"absolute": [{"basis_location": shared}, None]},
            "body": {"variants": [{"caller": {"line": 7, "column": 4}}, {"caller": None}]},
        },
        "module_export_resolution": {"references": [
            {"location": {"asset_url": "https://other.example/x.js", "line": 7, "column": 4}},
        ]},
        "readers": [{"line": 0, "column": 4}, {"line": True, "column": 4}, "x"],
        "call_sites": [[7, 4]], "normalized_evidence": {"line": 7, "column": 4},
    })
    finding.metadata["module_export_resolution"]["references"].append(
        {"location": {"asset_url": finding.evidence.file_url, "line": 7, "column": 5}},
    )
    deliver_finding_positions([finding, finding], _mapper())
    metadata = finding.metadata
    assert shared == {"line": 1, "column": 102}
    assert metadata["request_reconstruction"]["body"]["variants"][0]["caller"] == {"line": 1, "column": 100}
    assert [item["location"]["line"] for item in metadata["module_export_resolution"]["references"]] == [7, 1]
    assert metadata["readers"] == [{"line": 0, "column": 4}, {"line": True, "column": 4}, "x"]
    assert metadata["call_sites"] == [[7, 4]] and metadata["normalized_evidence"] == {"line": 7, "column": 4}


def test_a_summary_without_exports_or_paths_is_left_alone() -> None:
    summary: dict[str, Any] = {"modules": [{"id": "1", "exports": [
        {"path": ["L"], "line": 7, "column": 4, "leaves": [[["u"], "v", 7, 9], [["w"], "v", 0, 0], "x"]},
        {"path": ["M"], "line": 0, "column": 0, "forward": {"module_id": "2", "path": []}},
    ]}]}
    deliver_summary_positions(summary, None, _mapper())
    assert summary["modules"][0]["exports"][0] == {
        "path": ["L"], "line": 1, "column": 100, "leaves": [[["u"], "v", 1, 105], [["w"], "v", 0, 0], "x"],
    }
    empty: dict[str, Any] = {"modules": "x"}
    deliver_summary_positions(empty, {"paths": None, "reads": [None]}, _mapper())
    assert empty == {"modules": "x"}
