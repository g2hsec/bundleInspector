"""WP-L TNT-08 (detector part): per-file cross-module facts and the cross-module verdict.

`TaintFlowDetector` contributes two kinds of facts per ES module, stored in the analysis context
(never as findings): exported bindings that hold a source value once the module body has run, and
sinks reached by a relatively imported named binding. `cross_module_flow` turns one record of
each kind into the verdict the same flow would get inside a single file.
"""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import (
    MODULE_FACTS_METADATA_KEY,
    MODULE_FACTS_VERSION,
    TaintFlowDetector,
)
from bundleInspector.storage.models import IntermediateRepresentation

_PRELUDE = 'const el = document.getElementById("o");\n'


def _context(source: str, name: str) -> tuple[IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    ir = build_ir(parsed.ast, name, f"{name}-hash")
    return ir, AnalysisContext(file_url=name, file_hash=f"{name}-hash", source_content=source)


def _analyze(
    source: str,
    name: str = "module.js",
) -> tuple[list[RuleResult], dict[str, Any] | None, list[dict[str, Any]]]:
    """(own flows, cross-module facts, analysis events) of one file."""
    ir, context = _context(source, name)
    flows = list(TaintFlowDetector().match(ir, context))
    facts = context.metadata.get(MODULE_FACTS_METADATA_KEY)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    assert facts is None or isinstance(facts, dict)
    return flows, facts, events


def _exports(source: str) -> list[dict[str, Any]]:
    facts = _analyze(source, "origin.js")[1]
    return list((facts or {}).get("exports", []))


def _import_sinks(source: str) -> list[dict[str, Any]]:
    facts = _analyze(source, "view.js")[1]
    return list((facts or {}).get("import_sinks", []))


def _verdict(result: RuleResult) -> tuple[Any, ...]:
    metadata = result.metadata
    return (
        result.extracted_value,
        result.severity.value,
        result.confidence.value,
        metadata["confirmed"],
        metadata["evidence"],
        metadata["sink"],
        metadata["sink_attr"],
        metadata["sink_source"],
        metadata["sink_line"],
        metadata["security_impact"],
        tuple(metadata.get("provenance_assumptions", ())),
        metadata.get("sink_semantics"),
        metadata.get("sink_evidence"),
    )


def _linked(exports: list[dict[str, Any]], sinks: list[dict[str, Any]]) -> list[RuleResult]:
    return [
        result
        for exported, sink in itertools.product(exports, sinks)
        if (result := TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js"))
        is not None
    ]


# ----------------------------------------------------------------- reference pair


_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)


def test_reference_pair_facts() -> None:
    origin_flows, origin_facts, origin_events = _analyze(_ORIGIN, "origin.js")
    view_flows, view_facts, view_events = _analyze(_VIEW, "view.js")

    # neither file has a flow of its own, and the facts are not findings
    assert origin_flows == [] and view_flows == []
    assert origin_events == [] and view_events == []
    assert origin_facts == {
        "version": MODULE_FACTS_VERSION,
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
            }
        ],
    }
    assert view_facts == {
        "version": MODULE_FACTS_VERSION,
        "import_sinks": [
            {
                "specifier": "./origin.js",
                "imported": "selected",
                "local": "selected",
                "import_line": 1,
                "import_column": 9,
                "sink": "innerhtml=",
                "sink_attr": "",
                "sink_line": 2,
                "sink_column": 0,
                "sink_source": "selected",
                "member_path": [],
                "string_coerced": False,
                "sanitizers": [],
                "approximate": False,
                "assumptions": [],
                "nav_filtered": False,
                "sink_profile": None,
            }
        ],
    }


def test_reference_pair_verdict_matches_the_single_file_flow() -> None:
    (linked,) = _linked(_exports(_ORIGIN), _import_sinks(_VIEW))
    single = _analyze(
        "const selected = location.hash.slice(1);\n"
        'document.getElementById("panel").innerHTML = selected;\n'
    )[0]

    assert _verdict(linked) == _verdict(single[0])
    assert (linked.rule_id, linked.category, linked.value_type) == (
        single[0].rule_id,
        single[0].category,
        "taint_flow",
    )
    assert (linked.line, linked.column) == (2, 0)
    assert linked.metadata["cross_module"] is True
    assert linked.metadata["proof_scope"] == "static_dataflow"
    assert linked.metadata["source_kind"] == "location"
    assert (linked.metadata["source_line"], linked.metadata["sink_line"]) == (1, 2)
    assert linked.metadata["flow_path"] == [
        "source: URL/location (.slice()) @L1 in origin.js",
        'module link: export `selected` -> import `selected` from "./origin.js"',
        "tainted value `selected`",
        "sink: innerhtml= @L2",
    ]
    assert linked.description.startswith("CONFIRMED dataflow: URL/location flows into sink")
    assert "The source is read in another module" in linked.description
    assert linked.tags == ["taint_flow", "dataflow_xss", "source:location", "cross_module"]
    # the single-file wording is unchanged
    assert "another module" not in single[0].description
    assert single[0].metadata["flow_path"][0] == "source: URL/location (.slice()) @L1"
    assert "cross_module" not in single[0].metadata


# ----------------------------------------------------------------- parity with single-file analysis

_SOURCES = {
    "hash": "location.hash",
    "hash-slice": "location.hash.slice(1)",
    "pathname": "location.pathname",
    "location": "location",
    "window-location": "window.location",
    "href": "location.href",
    "cookie": "document.cookie",
    "referrer": "document.referrer",
    "window-name": "window.name",
    "history-state": "history.state",
    "storage": 'localStorage.getItem("k")',
    "search-param": 'new URLSearchParams(location.search).get("q")',
    "decoded": "decodeURIComponent(location.hash)",
    "uri-encoded": "encodeURIComponent(location.hash)",
    "numeric": "parseInt(location.hash, 10)",
    "purified": "DOMPurify.sanitize(location.hash)",
    "dom-input": 'document.getElementById("i").value',
    "json": "JSON.parse(location.hash)",
    "constant": '"constant"',
}
_USES = {
    "innerhtml": "el.innerHTML = v;",
    "innerhtml-slice": "el.innerHTML = v.slice(1);",
    "innerhtml-hash-member": "el.innerHTML = v.hash;",
    "innerhtml-pathname-member": "el.innerHTML = v.pathname;",
    "innerhtml-other-member": "el.innerHTML = v.other;",
    "innerhtml-length": "el.innerHTML = v.length;",
    "innerhtml-string": "el.innerHTML = String(v);",
    "innerhtml-tostring": "el.innerHTML = v.toString();",
    "innerhtml-encoded": "el.innerHTML = encodeURIComponent(v);",
    "innerhtml-purified": "el.innerHTML = DOMPurify.sanitize(v);",
    "innerhtml-template": "el.innerHTML = `<b>${v}</b>`;",
    "innerhtml-destructured": "const { hash } = v;\nel.innerHTML = hash;",
    "innerhtml-destructured-alias": "const { pathname: p } = v;\nel.innerHTML = p;",
    "innerhtml-nested-destructured": "const { a: { hash: nested } } = v;\nel.innerHTML = nested;",
    "innerhtml-overwritten-alias": 'let w = v;\nw = "safe";\nel.innerHTML = w;',
    "innerhtml-conditionally-overwritten": 'let w = v;\nif (flag) { w = "safe"; }\nel.innerHTML = w;',
    "innerhtml-in-loop": "for (const item of items) { el.innerHTML = v; }",
    "innerhtml-through-call": "function render(value) { el.innerHTML = value; }\nrender(v);",
    "innerhtml-in-listener": 'el.addEventListener("click", () => { el.innerHTML = v; });',
    "href-assignment": "location.href = v;",
    "href-assignment-pathname-member": "location.href = v.pathname;",
    "href-assignment-concat": 'location.href = "/next/" + v;',
    "location-assign": "location.assign(v);",
    "window-open": "window.open(v);",
    "eval": "eval(v);",
    "new-function": "new Function(v)();",
    "settimeout": "setTimeout(v, 10);",
    "href-attribute": 'el.setAttribute("href", v);',
    "href-attribute-encoded": 'el.setAttribute("href", encodeURIComponent(v));',
    "onclick-attribute": 'el.setAttribute("onclick", v);',
    "jquery-html": '$("#x").html(v);',
    "jquery-selector": "$(v);",
    "document-write": "document.write(v);",
    "insert-adjacent-html": 'el.insertAdjacentHTML("beforeend", v);',
    "element-href": 'document.getElementById("a").href = v;',
    "json-parse": "el.innerHTML = JSON.parse(v).html;",
    "atob": "el.innerHTML = atob(v);",
    "number": "el.innerHTML = Number(v);",
}


@pytest.fixture(scope="module")
def _importer_sinks() -> dict[str, list[dict[str, Any]]]:
    # An importing file is analyzed without knowing what the other module exports.
    return {
        name: _import_sinks(f'import {{ v }} from "./origin.js";\n{_PRELUDE}{use}\n')
        for name, use in _USES.items()
    }


@pytest.mark.parametrize("source_name", sorted(_SOURCES))
def test_cross_module_verdict_equals_the_single_file_verdict(
    source_name: str,
    _importer_sinks: dict[str, list[dict[str, Any]]],
) -> None:
    """`export const v = S` + `import {v}; USE` is judged exactly like `const v = S; USE`."""
    source = _SOURCES[source_name]
    exporter_flows, exporter_facts, _events = _analyze(f"export const v = {source};\n", "origin.js")
    assert exporter_flows == []
    exports = list((exporter_facts or {}).get("exports", []))

    for use_name, use in _USES.items():
        single = _analyze(f"const v = {source};\n{_PRELUDE}{use}\n")[0]
        linked = _linked(exports, _importer_sinks[use_name])

        assert sorted(map(_verdict, linked)) == sorted(map(_verdict, single)), (
            source_name,
            use_name,
        )


def test_parity_matrix_covers_confirmed_probable_and_suppressed_cases(
    _importer_sinks: dict[str, list[dict[str, Any]]],
) -> None:
    verdicts: dict[tuple[str, str], list[bool]] = {}
    for source_name, source in _SOURCES.items():
        exports = _exports(f"export const v = {source};\n")
        for use_name in _USES:
            verdicts[source_name, use_name] = [
                result.metadata["confirmed"]
                for result in _linked(exports, _importer_sinks[use_name])
            ]

    linked = [key for key, value in verdicts.items() if value]
    assert len(linked) >= 400
    assert sum(1 for value in verdicts.values() if value == [True]) >= 300
    assert sum(1 for value in verdicts.values() if value == [False]) >= 40
    # kind-specific rules the importing file could not apply by itself
    assert verdicts["hash", "innerhtml"] == [True]
    assert verdicts["location", "innerhtml-hash-member"] == [True]
    assert verdicts["location", "innerhtml-other-member"] == []
    assert verdicts["cookie", "innerhtml-other-member"] == [True]
    assert verdicts["location", "innerhtml-nested-destructured"] == []
    assert verdicts["pathname", "href-assignment"] == []
    assert verdicts["location", "href-assignment-pathname-member"] == []
    assert verdicts["hash", "href-assignment"] == [True]
    assert verdicts["cookie", "innerhtml-string"] == [True]
    assert verdicts["dom-input", "innerhtml-string"] == []
    assert verdicts["uri-encoded", "innerhtml"] == []
    assert verdicts["uri-encoded", "eval"] == [True]
    assert verdicts["purified", "href-attribute"] == [True]
    assert verdicts["numeric", "eval"] == []
    assert verdicts["constant", "innerhtml"] == []
    assert verdicts["hash", "innerhtml-overwritten-alias"] == []
    assert verdicts["hash", "innerhtml-conditionally-overwritten"] == [False]
    assert verdicts["hash", "innerhtml-in-loop"] == [False]
    assert verdicts["hash", "innerhtml-in-listener"] == [False]
    assert verdicts["hash", "innerhtml-through-call"] == [True]
    assert verdicts["hash", "jquery-selector"] == [False]


# ----------------------------------------------------------------- importing file


@pytest.mark.parametrize(
    "source",
    [
        # a parameter or a local declaration shadows the import
        'import { v } from "./m.js";\nfunction render(v) { document.body.innerHTML = v; }\nrender("x");\n',
        'import { v } from "./m.js";\n{ const v = "local"; document.body.innerHTML = v; }\n',
        # the tainted copy is overwritten or sanitized before the sink
        'import { v } from "./m.js";\nlet w = v;\nw = "safe";\ndocument.body.innerHTML = w;\n',
        'import { v } from "./m.js";\ndocument.body.innerHTML = encodeURIComponent(v);\n',
        'import { v } from "./m.js";\ndocument.body.innerHTML = Number(v);\n',
        'import { v } from "./m.js";\ndocument.body.innerHTML = v.length;\n',
        # the import is never written to a sink
        'import { v } from "./m.js";\nconsole.log(v);\ndocument.body.textContent = v;\n',
        'import { v } from "./m.js";\ndocument.body.innerHTML = "<b>static</b>";\n',
        # out of scope: default, namespace, package, type-only and dynamic imports
        'import v from "./m.js";\ndocument.body.innerHTML = v;\n',
        'import * as ns from "./m.js";\ndocument.body.innerHTML = ns.v;\n',
        'import { default as v } from "./m.js";\ndocument.body.innerHTML = v;\n',
        'import { v } from "some-package";\ndocument.body.innerHTML = v;\n',
        'import { v } from "/absolute/m.js";\ndocument.body.innerHTML = v;\n',
        'import type { v } from "./m.js";\ndocument.body.innerHTML = v;\n',
        'import("./m.js").then((m) => { document.body.innerHTML = m.v; });\n',
    ],
)
def test_importer_shapes_without_an_import_sink(source: str) -> None:
    flows, facts, events = _analyze(source, "view.js")

    assert flows == []
    assert (facts or {}).get("import_sinks") is None
    assert [event for event in events if event.get("component") == "taint_detector"] == []


def test_dormant_function_rule_matches_the_file_local_rule() -> None:
    # A function the module body neither calls nor registers runs after the module body: the
    # file's own analysis starts it from the completed module-level state (WP-Z Z-3), and the
    # cross-module facts follow an import read there the same way -- neither rule is stricter.
    single = _analyze(
        "const v = location.hash;\nexport function render() { document.body.innerHTML = v; }\n"
    )[0]
    sinks = _import_sinks(
        'import { v } from "./m.js";\nexport function render() { document.body.innerHTML = v; }\n'
    )

    assert [(flow.line, flow.metadata["evidence"]) for flow in single] == [(2, "confirmed")]
    assert [(sink["sink"], sink["sink_line"], sink["approximate"]) for sink in sinks] == [
        ("innerhtml=", 2, False)
    ]


def test_each_import_is_followed_on_its_own() -> None:
    sinks = _import_sinks(
        'import { prefix, selected as s } from "./m.js";\n'
        "document.body.innerHTML = prefix + s;\n"
    )

    # A clean import in front must not hide the tainted one behind it: one record per import.
    assert [(sink["imported"], sink["local"], sink["sink_source"]) for sink in sinks] == [
        ("prefix", "prefix", "prefix"),
        ("selected", "s", "s"),
    ]
    assert {(sink["sink"], sink["sink_line"]) for sink in sinks} == {("innerhtml=", 2)}


def test_own_source_and_import_in_one_sink_keep_the_own_flow() -> None:
    flows, facts, _events = _analyze(
        'import { v } from "./m.js";\ndocument.body.innerHTML = location.hash + v;\n',
        "view.js",
    )

    assert [(flow.line, flow.extracted_value) for flow in flows] == [
        (2, "URL/location -> innerhtml=")
    ]
    # the file's own source represents the concatenation, exactly as two own sources would
    assert facts is None


def test_import_sinks_keep_the_importer_side_evidence() -> None:
    sinks = _import_sinks(
        'import { u } from "./m.js";\n'
        "location.href = u;\n"
        'document.getElementById("a").href = u;\n'
        "$(u);\n"
        "for (const item of items) { document.body.innerHTML = u; }\n"
        'document.addEventListener("click", () => { document.body.innerHTML = u; });\n'
        "eval(mystery);\n"
        "document.write(u);\n"
        "const { hash: h, deep: { value } } = u;\n"
        "document.body.outerHTML = h + value;\n"
        "document.body.innerHTML = String(u);\n"
    )

    assert [
        (
            sink["sink_line"],
            sink["sink"],
            sink["sink_profile"],
            sink["nav_filtered"],
            sink["approximate"],
            sink["assumptions"],
            sink["member_path"],
            sink["string_coerced"],
        )
        for sink in sinks
    ] == [
        (2, "location.href=", None, True, False, [], [], False),
        (3, "element.href=", "unknown_element_url", True, False, [], [], False),
        (4, "$() selector", "jquery_selector", False, False, [], [], False),
        (5, "innerhtml=", None, False, True, [], [], False),
        (6, "innerhtml=", None, False, True, [], [], False),
        (8, "document.write()", None, False, True, ["eval_preserves_bindings"], [], False),
        (10, "outerhtml=", None, False, True, ["eval_preserves_bindings"], ["hash"], False),
        (11, "innerhtml=", None, False, True, ["eval_preserves_bindings"], [], True),
    ]


def test_unresolved_eval_before_an_import_sink_is_disclosed_like_an_own_flow() -> None:
    _flows, facts, events = _analyze(
        'import { u } from "./m.js";\neval(mystery);\ndocument.body.innerHTML = u;\n',
        "view.js",
    )

    assert facts is not None and len(facts["import_sinks"]) == 1
    taint_events = [event for event in events if event.get("component") == "taint_detector"]
    assert [(event["reason"], event.get("coverage_preserved")) for event in taint_events] == [
        ("eval_source_unresolved", True)
    ]


# ----------------------------------------------------------------- exporting file


def _export_rows(source: str) -> list[tuple[Any, ...]]:
    return [
        (
            record["name"],
            record["local"],
            record["kind"],
            record["source_line"],
            record["source_column"],
            record["approximate"],
            record["sanitizers"],
        )
        for record in _exports(source)
    ]


def test_export_forms() -> None:
    assert _export_rows(
        "const a = location.hash;\n"
        "let b = document.cookie;\n"
        'b = "safe";\n'
        'export { a as hashValue, a as "quoted-name", b };\n'
        "export var hoisted = document.referrer;\n"
        "export const { hash: h, pathname } = location, name = window.name;\n"
        "export function helper() { return location.hash; }\n"
        "export const viaCall = helper();\n"
        "export class Widget {}\n"
    ) == [
        ("h", "h", "location", 6, 37, False, []),
        ("hashValue", "a", "location", 1, 10, False, []),
        ("hoisted", "hoisted", "referrer", 5, 21, False, []),
        ("name", "name", "window_name", 6, 54, False, []),
        ("pathname", "pathname", "location", 6, 37, False, []),
        ("quoted-name", "a", "location", 1, 10, False, []),
        ("viaCall", "viaCall", "location", 7, 34, False, []),
    ]


def test_exported_value_is_the_one_left_when_the_module_body_has_run() -> None:
    assert _export_rows(
        "export let cleared = location.hash;\n"
        'cleared = "";\n'
        'export let late = "";\n'
        "late = location.search;\n"
        "export let encoded = location.hash;\n"
        "encoded = encodeURIComponent(encoded);\n"
    ) == [
        ("encoded", "encoded", "location", 5, 21, False, ["uri_component"]),
        ("late", "late", "location", 4, 7, False, []),
    ]


def test_exports_that_are_not_straight_line_are_approximate() -> None:
    rows = {
        row[0]: row[5]
        for row in _export_rows(
            'export let conditional = "";\n'
            "if (flag) { conditional = location.hash; }\n"
            'export let fromFunction = "";\n'
            "function load() { fromFunction = location.search; }\n"
            "load();\n"
            "export const direct = location.hash;\n"
            'export let looped = "";\n'
            "for (const item of items) { looped = location.hash; }\n"
        )
    }

    assert rows == {
        "conditional": True,
        "fromFunction": True,
        "direct": False,
        "looped": True,
    }


@pytest.mark.parametrize(
    "source",
    [
        # nothing an importer can observe: the module body always throws
        'export const s = location.hash;\nthrow new Error("boot failed");\n',
        # values assigned later, from a callback, are not the value at import time
        'export let last = "";\nwindow.addEventListener("hashchange", () => { last = location.hash; });\n',
        # only bindings that hold a source value themselves (objects are out of scope)
        "export const state = { q: location.hash };\n",
        "export const params = new URLSearchParams(location.search);\n",
        "export function read() { return location.hash; }\n",
        # the default export is not a named binding
        "export default location.hash;\n",
        "const a = location.hash;\nexport { a as default };\n",
        # clean values
        'export const title = "static";\nexport const count = 3;\n',
    ],
)
def test_exports_without_a_source_value(source: str) -> None:
    assert _exports(source) == []


def test_names_a_module_only_passes_on_are_indirect() -> None:
    _flows, facts, _events = _analyze(
        'export { a as b } from "./x.js";\n'
        'export * from "./y.js";\n'
        'export * as ns from "./w.js";\n'
        'import { q, r } from "./z.js";\n'
        "export { q };\n"
        "export const own = location.hash + r;\n",
        "barrel.js",
    )

    assert facts is not None
    assert facts["indirect_exports"] == ["b", "ns", "q"]
    assert facts["export_all"] is True
    assert [record["name"] for record in facts["exports"]] == ["own"]


def test_source_position_falls_back_to_the_export_when_the_read_has_no_line() -> None:
    ir, context = _context("export const s = location.hash;\n", "origin.js")
    detector = TaintFlowDetector()
    analyzable = detector._analyzable_ast(ir, context)
    assert analyzable is not None
    ast, analysis = analyzable
    detector._reset_scope_state(analysis)
    detector._build_scopes(ast)
    prepass = detector._module_prepass(ast)
    assert prepass is not None
    detector._reset_execution_state(ast)

    program = detector._module_program(
        prepass, {(0, "s"): {"label": "location", "line": 0, "step": ".hash"}}
    )

    assert [
        (record["source_line"], record["source_column"]) for record in program.exports
    ] == [(1, 13)]


# ----------------------------------------------------------------- the file's own analysis


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("export const s = location.hash;\ndocument.body.innerHTML = s;\n", [(2, True)]),
        ("export let s = location.hash;\ns = \"safe\";\ndocument.body.innerHTML = s;\n", []),
        ("document.body.innerHTML = s;\nexport var s = location.hash;\n", []),
        ("export default (document.body.innerHTML = location.hash);\n", [(1, True)]),
        (
            "export default class { static boot() { document.body.innerHTML = location.hash; } }\n",
            [(1, True)],
        ),
        ("export default function () { document.body.innerHTML = location.hash; }\n", [(1, True)]),
        (
            "export class View { static boot() { document.body.innerHTML = location.hash; } }\n"
            "View.boot();\n",
            [(1, True)],
        ),
        ('export { helper } from "./helper.js";\nexport * from "./all.js";\n', []),
    ],
)
def test_exported_declarations_run_like_unexported_ones(
    source: str,
    expected: list[tuple[int, bool]],
) -> None:
    flows = _analyze(source)[0]

    assert [(flow.line, flow.metadata["confirmed"]) for flow in flows] == expected


_FACT_SOURCES = [
    _ORIGIN,
    _VIEW,
    'import { a, b } from "./m.js";\nconst own = location.hash;\ndocument.body.innerHTML = own + a;\n'
    "function render() { document.body.outerHTML = b; }\nrender();\nexport const again = own;\n",
    'import { u } from "./m.js";\neval(mystery);\ndocument.body.innerHTML = u;\n'
    "document.write(location.search);\n",
    'import { u } from "./m.js";\nfor (const k of keys) { document.body.innerHTML = u + location.hash; }\n',
]


@pytest.mark.parametrize("source", _FACT_SOURCES)
def test_own_flows_do_not_depend_on_the_module_facts(
    source: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_facts, facts, _events = _analyze(source)
    assert facts is not None

    monkeypatch.setattr(TaintFlowDetector, "_module_prepass", lambda self, ast: None)
    without_facts, no_facts, _events = _analyze(source)

    assert no_facts is None
    assert without_facts == with_facts


@pytest.mark.parametrize("source", _FACT_SOURCES)
def test_facts_are_a_pure_function_of_the_file(source: str) -> None:
    first = _analyze(source)
    detector = TaintFlowDetector()
    ir, context = _context(source, "module.js")
    # the same detector instance, analyzing the file twice
    reused = [list(detector.match(ir, context)) for _attempt in range(2)]

    assert _analyze(source) == first
    assert reused[0] == reused[1] == first[0]
    assert context.metadata[MODULE_FACTS_METADATA_KEY] == first[1]


@pytest.mark.parametrize(
    "source",
    [
        "var a = location.hash;\ndocument.body.innerHTML = a;\n",
        "(function () { document.body.innerHTML = location.hash; })();\n",
        'import React from "react";\nimport * as ns from "./m.js";\nns.run();\n',
    ],
)
def test_files_without_module_bindings_have_no_facts(source: str) -> None:
    _flows, facts, events = _analyze(source)

    assert facts is None
    assert _cross_module_events(events) == []


def test_no_facts_for_a_degraded_parse_or_a_refused_binding() -> None:
    ir, context = _context(_ORIGIN, "origin.js")
    assert isinstance(ir.raw_ast, dict)
    ir.raw_ast["partial"] = True

    assert list(TaintFlowDetector().match(ir, context)) == []
    assert MODULE_FACTS_METADATA_KEY not in context.metadata

    ir, _context_for_ir = _context(_ORIGIN, "origin.js")
    changed = AnalysisContext(
        file_url="origin.js",
        file_hash="origin.js-hash",
        source_content=_ORIGIN.replace("hash", "path"),
    )

    assert list(TaintFlowDetector().match(ir, changed)) == []
    assert MODULE_FACTS_METADATA_KEY not in changed.metadata


# ----------------------------------------------------------------- bounds


def _cross_module_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event for event in events if event.get("reason") == "cross_module_facts_incomplete"]


_TWO_SINKS = (
    'import { u } from "./m.js";\n'
    "document.body.innerHTML = u;\n"
    "document.body.outerHTML = u;\n"
    "document.write(location.hash);\n"
)


def test_record_limit_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_MODULE_RECORDS", 1)

    flows, facts, events = _analyze(_TWO_SINKS, "view.js")

    assert [flow.line for flow in flows] == [4]
    assert facts is not None
    assert [sink["sink_line"] for sink in facts["import_sinks"]] == [2]
    (event,) = _cross_module_events(events)
    assert event["component"] == "taint_detector"
    assert event["limits"] == ["record_limit"]
    assert event["max_module_records"] == 1
    assert "coverage_preserved" not in event


def test_replay_budget_exhaustion_is_disclosed_and_keeps_own_flows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline_flows = _analyze(_TWO_SINKS, "view.js")[0]
    monkeypatch.setattr(taint_module, "_MODULE_REPLAY_BUDGET_DIVISOR", 40_000)

    flows, facts, events = _analyze(_TWO_SINKS, "view.js")

    assert flows == baseline_flows
    # a cut replay keeps what it reached, as approximate records
    assert facts is not None
    assert [(sink["sink_line"], sink["approximate"]) for sink in facts["import_sinks"]] == [
        (2, True)
    ]
    (event,) = _cross_module_events(events)
    assert event["limits"] == ["replay_budget_exhausted"]
    assert event["max_work"] == taint_module._MAX_WORK // 40_000


def test_module_body_that_exceeds_the_analysis_budget_is_not_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(taint_module, "_MAX_WORK", 12)

    _flows, facts, events = _analyze(_TWO_SINKS, "view.js")

    assert facts is None
    (event,) = _cross_module_events(events)
    assert event["limits"] == ["program_budget_exhausted"]


def test_binding_limit_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_MODULE_BINDINGS", 1)

    _flows, facts, events = _analyze(
        "export const a = location.hash;\nexport const b = location.search;\n",
        "origin.js",
    )

    assert facts is not None
    assert [record["name"] for record in facts["exports"]] == ["a"]
    (event,) = _cross_module_events(events)
    assert event["limits"] == ["module_binding_limit"]


def test_imports_the_module_body_never_reads_cost_no_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replays: list[str] = []
    original = taint_module._ModuleReplay.run

    def counting_run(self: Any, ast: dict[str, Any]) -> dict[Any, Any]:
        replays.append(type(self).__name__)
        return original(self, ast)

    monkeypatch.setattr(taint_module._ModuleReplay, "run", counting_run)

    # `render` is neither called nor declared for external use (WP-Z Z-3: an exported function
    # is an entry point whose import reads are followed), so nothing can run it.
    _analyze(
        'import { a, b, c, helper } from "./m.js";\n'
        "function render() { return helper(a) + b; }\n"
        "document.body.innerHTML = c;\n",
        "view.js",
    )
    assert replays == ["_ModuleReplay"]

    replays.clear()
    _analyze(_ORIGIN, "origin.js")
    assert replays == ["_ModuleColumnReplay"]

    replays.clear()
    _analyze("var a = location.hash;\ndocument.body.innerHTML = a;\n")
    assert replays == []


# ----------------------------------------------------------------- verdict rules


def _export_record(**changes: Any) -> dict[str, Any]:
    return {**_exports(_ORIGIN)[0], **changes}


def _sink_record(**changes: Any) -> dict[str, Any]:
    return {**_import_sinks(_VIEW)[0], **changes}


def _flow(exported: dict[str, Any], sink: dict[str, Any]) -> RuleResult | None:
    return TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js")


def test_verdict_is_probable_when_either_side_is_approximate() -> None:
    for exported, sink in (
        (_export_record(approximate=True), _sink_record()),
        (_export_record(), _sink_record(approximate=True)),
    ):
        result = _flow(exported, sink)
        assert result is not None
        assert result.metadata["confirmed"] is False
        assert result.metadata["evidence"] == "probable"
        assert result.description.startswith("PROBABLE dataflow:")


def test_verdict_merges_assumptions_and_sanitizers_of_both_files() -> None:
    result = _flow(
        _export_record(assumptions=["router_hook_shape"]),
        _sink_record(assumptions=["eval_preserves_bindings"]),
    )
    assert result is not None
    assert result.metadata["provenance_assumptions"] == [
        "router_hook_shape",
        "eval_preserves_bindings",
    ]
    assert result.metadata["confirmed"] is False
    assert "provenance-assumed" in result.tags
    assert result.confidence.value == "medium"

    # an HTML sanitizer in either file neutralizes an HTML sink, not a code sink
    assert _flow(_export_record(sanitizers=["html"]), _sink_record()) is None
    assert _flow(_export_record(), _sink_record(sanitizers=["html"])) is None
    assert _flow(_export_record(sanitizers=["html"]), _sink_record(sink="eval()")) is not None


def test_verdict_applies_location_member_and_navigation_rules() -> None:
    location_object = _export_record(loc_prop=None, step="location")

    assert _flow(location_object, _sink_record(member_path=["hash"])) is not None
    assert _flow(location_object, _sink_record(member_path=["other"])) is None
    assert _flow(location_object, _sink_record(member_path=["*"])) is None
    # a same-origin component is no open redirect, but still data for an HTML sink
    navigation = {"sink": "location.href=", "nav_filtered": True}
    assert _flow(location_object, _sink_record(member_path=["pathname"], **navigation)) is None
    assert _flow(location_object, _sink_record(member_path=["hash"], **navigation)) is not None
    assert _flow(_export_record(loc_prop="pathname"), _sink_record(**navigation)) is None
    assert _flow(_export_record(loc_prop="pathname"), _sink_record()) is not None
    # members of other kinds stay tainted
    assert _flow(_export_record(kind="cookie", loc_prop=None), _sink_record(member_path=["x"]))


def test_verdict_applies_string_coercion_by_kind() -> None:
    coerced = _sink_record(string_coerced=True)

    assert _flow(_export_record(), coerced) is not None
    assert _flow(_export_record(kind="window_name", loc_prop=None), coerced) is not None
    assert _flow(_export_record(kind="dom_input", loc_prop=None), coerced) is None
    assert _flow(_export_record(kind="ajax_response", loc_prop=None), coerced) is None


def test_verdict_uses_the_named_sink_profile() -> None:
    result = _flow(_export_record(), _sink_record(sink="$() selector", sink_profile="jquery_selector"))

    assert result is not None
    assert (result.severity.value, result.confidence.value) == ("medium", "low")
    assert result.metadata["confirmed"] is False
    assert result.metadata["sink_semantics"] == "jquery_selector_or_html"
    assert _flow(_export_record(), _sink_record(sink_profile="unknown-profile")) is None


def test_every_sink_profile_has_a_name() -> None:
    profiles = [
        value
        for value in vars(taint_module).values()
        if isinstance(value, taint_module._SinkProfile)
    ]

    assert profiles
    assert sorted(map(id, profiles)) == sorted(map(id, taint_module._SINK_PROFILE_NAMES.values()))
    assert all(name == name.lower() for name in taint_module._SINK_PROFILE_NAMES)
