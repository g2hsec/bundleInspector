"""FIX-R3Z (review R4 S-1): a reused TaintFlowDetector starts every file from a fresh state.

One detector serves every file of its engine, worker or validation run. When it abstained on a file
(partial or regex-fallback AST, a context not bound to the IR), `match` returned before resetting
its tables, so the previous file's whole AST graph (scopes, functions, the program itself, results)
stayed alive through that file. `_forget_previous_file` (FIX-A3's pattern) now removes every name in
`_PER_FILE_STATE` as the first statement of `match`: names only, never the containers results of
the earlier file may hold, and a file's own state stays readable after its `match`.
"""

from __future__ import annotations

import ast as python_ast
import copy
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY, TaintFlowDetector

_FILES: dict[str, str] = {
    # flows, a class, an exported entry point reading module state, a followed import
    "flows_module": (
        'import { selected } from "./origin.js";\n'
        "const s = location.hash;\n"
        "class View { paint(v) { document.body.innerHTML = v; } }\n"
        "new View().paint(location.search);\n"
        "export function render() { el.innerHTML = s; el.outerHTML = selected; }\n"
    ),
    # a classic script with a dormant function and a message handler
    "script": (
        "function show(e) { document.getElementById('o').innerHTML = e.data; }\n"
        "window.addEventListener('message', show);\n"
        "var q = new URLSearchParams(location.search).get('q');\n"
        "document.write(q);\n"
    ),
    # an unresolved eval: a probable flow and an analysis note
    "eval_note": "eval(window.code);\ndocument.body.innerHTML = location.hash;\n",
    # the R3-08 bundler sanitizer, demoted
    "bundler_sanitize": (
        "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{1:function(e,t,n){"
        "var r=n(7856);t.r=function(){document.body.innerHTML=r.Z.sanitize(location.hash)}}}]);\n"
    ),
    # no statements: a complete, empty program
    "empty": "",
    # a syntax error: partial AST, the detector abstains
    "partial": "var a = ;\nfunction (\n",
    # a complete file whose context is not bound to the IR: the detector abstains
    "unbound": "document.body.innerHTML = location.hash;\n",
}
_ABSTAINING = ("partial", "unbound")


def _inputs(name: str) -> tuple[Any, AnalysisContext]:
    source = _FILES[name]
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, f"{name}.js", f"{name}-hash")
    context = AnalysisContext(
        file_url=f"{name}.js",
        file_hash="another-hash" if name == "unbound" else f"{name}-hash",
        source_content=source,
    )
    return ir, context


def _run(detector: TaintFlowDetector, name: str) -> tuple[list[RuleResult], AnalysisContext]:
    ir, context = _inputs(name)
    return list(detector.match(ir, context)), context


def _rows(results: list[RuleResult]) -> list[str]:
    return [
        json.dumps(
            {
                "value_type": result.value_type,
                "value": result.extracted_value,
                "line": result.line,
                "column": result.column,
                "severity": result.severity.value,
                "confidence": result.confidence.value,
                "tags": result.tags,
                "description": result.description,
                "metadata": result.metadata,
            },
            sort_keys=True,
            default=str,
        )
        for result in results
    ]


def _notes(context: AnalysisContext) -> str:
    return json.dumps(
        {
            "analysis_incomplete": context.metadata.get("analysis_incomplete", []),
            "module_facts": context.metadata.get(MODULE_FACTS_METADATA_KEY),
        },
        sort_keys=True,
        default=str,
    )


def test_every_file_of_the_set_behaves_as_intended() -> None:
    # Guards the pairs below: flows where expected, abstention where expected.
    for name in _FILES:
        results, _context = _run(TaintFlowDetector(), name)
        assert bool(results) is (name not in {"empty", *_ABSTAINING}), name


@pytest.mark.parametrize(("first", "second"), list(itertools.permutations(_FILES, 2)))
def test_a_reused_detector_reports_what_a_fresh_one_reports(first: str, second: str) -> None:
    reused = TaintFlowDetector()
    _run(reused, first)

    reused_results, reused_context = _run(reused, second)
    fresh_results, fresh_context = _run(TaintFlowDetector(), second)

    assert _rows(reused_results) == _rows(fresh_results)
    assert _notes(reused_context) == _notes(fresh_context)


@pytest.mark.parametrize("second", _ABSTAINING)
@pytest.mark.parametrize("first", ["flows_module", "script", "bundler_sanitize"])
def test_no_attribute_of_the_previous_file_survives_an_abstention(first: str, second: str) -> None:
    reused = TaintFlowDetector()
    _run(reused, first)
    assert vars(reused)  # the analyzed file's state

    _run(reused, second)
    fresh = TaintFlowDetector()
    _run(fresh, second)

    assert vars(reused) == {}
    assert vars(reused) == vars(fresh)


def test_per_file_state_names_every_attribute_the_detector_assigns() -> None:
    # Static: every `self.<name> = ...` in the class is registered, so a new table cannot be
    # forgotten by `_forget_previous_file`.
    source = Path(taint_module.__file__).read_text(encoding="utf-8")
    module = python_ast.parse(source)
    detector_class = next(
        node
        for node in module.body
        if isinstance(node, python_ast.ClassDef) and node.name == "TaintFlowDetector"
    )
    assigned: set[str] = set()

    def collect(target: python_ast.AST) -> None:
        if (
            isinstance(target, python_ast.Attribute)
            and isinstance(target.value, python_ast.Name)
            and target.value.id == "self"
        ):
            assigned.add(target.attr)
        elif isinstance(target, (python_ast.Tuple, python_ast.List)):
            for element in target.elts:
                collect(element)

    for node in python_ast.walk(detector_class):
        if isinstance(node, python_ast.Assign):
            for target in node.targets:
                collect(target)
        elif isinstance(node, (python_ast.AnnAssign, python_ast.AugAssign)):
            collect(node.target)

    assert assigned == set(TaintFlowDetector._PER_FILE_STATE)
    assert len(TaintFlowDetector._PER_FILE_STATE) == len(set(TaintFlowDetector._PER_FILE_STATE))
    # Dynamic: what a full match leaves behind is exactly that set.
    detector = TaintFlowDetector()
    _run(detector, "flows_module")
    assert set(vars(detector)) <= assigned


def test_forgetting_never_mutates_containers_the_previous_results_may_hold() -> None:
    detector = TaintFlowDetector()
    results, _context = _run(detector, "flows_module")
    rows_before = _rows(results)
    metadata_snapshot = copy.deepcopy([result.metadata for result in results])
    held = {
        name: getattr(detector, name)
        for name in ("_findings", "_seen", "_all_funcs", "_scopes", "_module_state_program")
    }
    held_snapshot = {
        name: (
            len(value) if hasattr(value, "__len__") else None,
            [id(item) for item in value] if isinstance(value, list) else None,
        )
        for name, value in held.items()
    }

    _run(detector, "partial")

    assert not any(hasattr(detector, name) for name in held)
    assert _rows(results) == rows_before
    assert [result.metadata for result in results] == metadata_snapshot
    assert held["_findings"] == results
    assert {
        name: (
            len(value) if hasattr(value, "__len__") else None,
            [id(item) for item in value] if isinstance(value, list) else None,
        )
        for name, value in held.items()
    } == held_snapshot


def test_a_files_state_stays_readable_after_its_match_until_the_next_match() -> None:
    detector = TaintFlowDetector()
    results, _context = _run(detector, "script")

    assert detector._findings == results
    assert detector._scopes and detector._all_funcs

    iterator = detector.match(*_inputs("partial"))
    # A generator: the previous file's state goes when the next file's analysis begins.
    assert detector._findings == results
    assert list(iterator) == []
    assert not hasattr(detector, "_findings")
