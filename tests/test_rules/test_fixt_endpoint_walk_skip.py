"""FIX-T D9-P3: the provenance walk is not run where it cannot reach a request.

A complete program without any string value, computed property name, async/generator function or
denied name has nothing the walk could authenticate or suppress. The walk is skipped there; the
findings are those of the walk, every other program keeps the walk.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_REPO = Path(__file__).resolve().parents[2]

_STRING_FREE = (
    "const f0 = (x) => x; const g0 = !f0(a0); const h0 = -id(0);\n"
    "function walk(n){ let total = 0; for (let i = 0; i < n; i++) { total += i % 3 ? i : -i; } return total; }\n"
    "class Counter { start(v){ this.value = v; return this; } next(){ return ++this.value; } }\n"
    "const counter = new Counter().start(1); const list = [1, 2, 3].map(walk); list[0] = counter.next();\n"
    "if (list.length > 2) { helper(list[1], ...list); } else { while (false) {} }\n"
    "try { risky(); } catch (error) { report(error); } finally { done(); }\n"
)
_TSX = "".join(
    f"const f{i} = <T,>(x: T): T => x; const g{i} = !f{i}<string>(a{i}); "
    f"const h{i} = -id<number>({i}); type A{i} = Array<Map<string, Set<number>>>;\n"
    for i in range(30)
)


def _analyze(source: str, name: str = "bundle.js") -> tuple[list[Any], AnalysisContext, EndpointDetector]:
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url=name, file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, name, digest)
    detector = EndpointDetector()
    return list(detector.match(ir, context)), context, detector


def _rows(results: list[Any]) -> list[tuple[Any, ...]]:
    return [
        (r.value_type, r.extracted_value, r.confidence.value, tuple(r.tags), r.line, r.column,
         r.metadata.get("method"))
        for r in results
    ]


def _skipped(source: str, name: str = "bundle.js") -> bool:
    calls: list[bool] = []
    native = EndpointDetector._http_provenance_cannot_reach_a_request

    def spy(self: EndpointDetector, *args: Any) -> bool:
        decided = native(self, *args)
        calls.append(decided)
        return decided

    EndpointDetector._http_provenance_cannot_reach_a_request = spy  # type: ignore[method-assign]
    try:
        _analyze(source, name)
    finally:
        EndpointDetector._http_provenance_cannot_reach_a_request = native  # type: ignore[method-assign]
    return calls == [True]


@pytest.mark.parametrize(("source", "name"), [(_STRING_FREE, "bundle.js"), (_TSX, "generics.tsx")])
def test_string_free_programs_skip_the_walk_with_the_walks_findings(monkeypatch, source: str, name: str) -> None:
    skipped, skipped_context, detector = _analyze(source, name)
    assert detector._flow_work == 0
    monkeypatch.setattr(EndpointDetector, "_http_provenance_cannot_reach_a_request", lambda *_: False)
    walked, walked_context, walker = _analyze(source, name)
    assert walker._flow_work > 0
    assert _rows(skipped) == _rows(walked)
    # Only the walk's own notes about itself disappear with it; they are never coverage loss.
    remaining = [event for event in walked_context.metadata.get("analysis_incomplete", [])
                 if event.get("phase") != "http_provenance"]
    assert skipped_context.metadata.get("analysis_incomplete", []) == remaining
    assert all(
        event.get("coverage_preserved") is True
        for event in walked_context.metadata.get("analysis_incomplete", [])
        if event.get("phase") == "http_provenance"
    )


@pytest.mark.parametrize(
    "addition",
    [
        "fetch(x);", "window.x = 1;", "self.y();", "globalThis.z;", "eval(x);", "Function(x);",
        "axios(x);", "new XMLHttpRequest();", "new WebSocket(x);", "x.toString(36);",
        "String.fromCharCode(102);", "Reflect.get(a, b);", "obj.constructor(x);", "require(x);",
        "navigator.sendBeacon(x);", "document.body;", "top.frames;", "new Proxy(a, b);",
        "class K { constructor() {} }",
        "obj[key];", "obj[key] = 1;", "({ [key]: 1 });", "const { [key]: v } = obj;",
        "async function f() {}", "function* g() {}", "const a = async () => 1;",
        'const s = "text";', "const t = `x`;", "const r = /x/;", "const big = 10n;",
        "with (obj) { x; }", "import(x);", "label: for (;;) { break label; } x.$fetch;",
    ],
)
def test_any_way_to_a_request_keeps_the_walk(addition: str) -> None:
    assert not _skipped(_STRING_FREE + addition + "\n")


def test_numeric_computed_members_are_allowed() -> None:
    assert _skipped(_STRING_FREE + "list[1] = list[0] + list[2];\n")


def test_a_request_site_keeps_the_walk(monkeypatch) -> None:
    from types import SimpleNamespace

    from bundleInspector.rules import request_sites
    from bundleInspector.rules.detectors.public_config import (
        public_static_analysis,
        source_bound_ir_view,
    )

    digest = hashlib.sha256(_STRING_FREE.encode("utf-8")).hexdigest()
    ir = build_ir(parse_js(_STRING_FREE).ast, "bundle.js", digest)
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=_STRING_FREE)
    analysis = public_static_analysis(ir, context)
    view = source_bound_ir_view(ir, context, analysis=analysis)
    detector = EndpointDetector()

    def decide() -> bool:
        return detector._http_provenance_cannot_reach_a_request(ir.raw_ast, ir, context, analysis, view)

    assert decide() is True
    monkeypatch.setattr(
        request_sites, "request_site_inventory", lambda *_args, **_kwargs: SimpleNamespace(sites=(object(),))
    )
    assert decide() is False
    monkeypatch.setattr(request_sites, "request_site_inventory", lambda *_args, **_kwargs: None)
    assert decide() is False


def test_an_unverifiable_client_call_without_strings_has_the_walks_findings(monkeypatch) -> None:
    source = _STRING_FREE + "client.post(base, body); api.get(path);\n"
    assert _skipped(source)
    skipped, _, _ = _analyze(source)
    monkeypatch.setattr(EndpointDetector, "_http_provenance_cannot_reach_a_request", lambda *_: False)
    walked, _, _ = _analyze(source)
    assert _rows(skipped) == _rows(walked)


@pytest.mark.parametrize(
    "path",
    sorted((_REPO / "tests" / "corpus" / "generated").glob("*.js"))
    + sorted((_REPO / "tests" / "corpus" / "manual").glob("*.js")),
    ids=lambda path: path.name,
)
def test_corpus_files_keep_their_findings(monkeypatch, path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    current, _, _ = _analyze(source, path.name)
    monkeypatch.setattr(EndpointDetector, "_http_provenance_cannot_reach_a_request", lambda *_: False)
    walked, _, _ = _analyze(source, path.name)
    assert _rows(current) == _rows(walked)
