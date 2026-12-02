"""WP-E2 RT-04: production webpack runtime chunk maps are reported in `analyze` mode.

ChunkAnalyzer evaluates the bundle's chunk-filename function through `parser.bundle_runtime` (the
facts the scan frontier fetches) and reports every chunk script it names as an ENDPOINT/INFO
`webpack_chunk` module reference: webpack 5 `X.u = ...` (arrow, function, if-return block, single
named chunk, `[fullhash]`), webpack <= 4 `jsonpScriptSrc` (`X.p + ...`) and the inline
`script.src = X.p + ...`. Only rules carrying a webpack runtime owner are reported: lookup functions,
plain objects / i18n tables of `.chunk.js` strings, css maps and commented-out code stay silent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser import bundle_runtime, chunk_analyzer
from bundleInspector.parser.chunk_analyzer import ChunkAnalyzer
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Severity

# Exact copy of the independent benchmark case `bench/corpus/n_webpack_runtime_chunks.js`.
BENCH_N = (
    '(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;'
    "var a=r[o]={id:o,loaded:!1,exports:{}};return e[o].call(a.exports,a,a.exports,t),a.loaded=!0,"
    'a.exports}t.m=e,t.u=e=>"static/js/"+({217:"admin-panel",399:"billing",512:"internal-tools"}'
    '[e]||e)+"."+{217:"8f3a2b1c",399:"4d5e6f70",512:"a9b8c7d6",733:"11223344"}[e]+".chunk.js",'
    't.miniCssF=e=>"static/css/"+e+"."+{217:"cc11dd22"}[e]+".chunk.css",t.p="/";})();'
)
BENCH_N_URLS = [
    "/static/js/admin-panel.8f3a2b1c.chunk.js",
    "/static/js/billing.4d5e6f70.chunk.js",
    "/static/js/internal-tools.a9b8c7d6.chunk.js",
    "/static/js/733.11223344.chunk.js",
]

# webpack 4 bootstrap as emitted unminified (`jsonpScriptSrc`), public path set by the runtime.
WEBPACK4_BOOTSTRAP = """(function(modules) {
  var installedChunks = { "runtime": 0 };
  // script path function
  function jsonpScriptSrc(chunkId) {
    return __webpack_require__.p + "static/js/" + ({"0":"admin","2":"reports"}[chunkId]||chunkId) + "." + {"0":"31d6cfe0","1":"aa11bb22","2":"cc33dd44"}[chunkId] + ".chunk.js"
  }
  function __webpack_require__(moduleId) {
    return modules[moduleId].call();
  }
  __webpack_require__.e = function requireEnsure(chunkId) {
    var script = document.createElement('script');
    script.src = jsonpScriptSrc(chunkId);
    var href = "static/css/" + ({"0":"admin"}[chunkId]||chunkId) + ".css";
    var fullhref = __webpack_require__.p + href;
    return Promise.resolve();
  };
  __webpack_require__.p = "/app/";
  return __webpack_require__(0);
})([]);
"""


def _rows(
    source: str,
    *,
    analyzed: str | None = None,
    ir: Any = None,
) -> tuple[list[RuleResult], AnalysisContext]:
    """ChunkAnalyzer results for `analyzed` (default: `source`) with the IR parsed from `source`."""
    text = source if analyzed is None else analyzed
    if ir is None:
        parsed = parse_js(source)
        assert parsed.success and parsed.ast is not None, parsed.errors
        ir = build_ir(parsed.ast, "bundle.js", "h")
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=text)
    return list(ChunkAnalyzer().match(ir, context)), context


def _chunks(source: str, **kwargs: Any) -> list[RuleResult]:
    rows, _context = _rows(source, **kwargs)
    return [row for row in rows if row.value_type == "webpack_chunk"]


def _values(source: str, **kwargs: Any) -> list[str]:
    return [row.extracted_value for row in _chunks(source, **kwargs)]


def _incomplete(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        event for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "chunk_analyzer"
    ]


# ------------------------------------------------------------------------------- positives


def test_bench_runtime_chunk_map_reports_all_four_chunk_urls_with_names() -> None:
    rows, context = _rows(BENCH_N)
    chunks = [row for row in rows if row.value_type == "webpack_chunk"]

    assert [row.extracted_value for row in chunks] == BENCH_N_URLS
    by_id = {row.metadata["chunk_id"]: row for row in chunks}
    assert {key: row.metadata["chunk_name"] for key, row in by_id.items()} == {
        "217": "admin-panel", "399": "billing", "512": "internal-tools", "733": "",
    }
    admin = by_id["217"]
    assert admin.title == "Webpack Chunk: admin-panel -> /static/js/admin-panel.8f3a2b1c.chunk.js"
    assert "admin-panel" in admin.description
    assert admin.category == Category.ENDPOINT
    assert admin.severity == Severity.INFO
    assert admin.confidence == Confidence.HIGH
    assert admin.line == 1
    assert admin.metadata == {
        "evidence_basis": "webpack_runtime",
        "evaluation": "syntax",
        "execution": "unverified",
        "chunk_id": "217",
        "chunk_name": "admin-panel",
        "chunk_filename": "static/js/admin-panel.8f3a2b1c.chunk.js",
        "chunk_id_source": "chunk_table",
        "runtime_form": "webpack5_chunk_filename",
        "public_path_kind": "literal",
        "public_path": "/",
    }
    assert set(admin.tags) == {"chunk", "webpack", "lazy", "webpack_chunk"}
    assert by_id["733"].title == "Webpack Chunk: /static/js/733.11223344.chunk.js"
    # The css map (`miniCssF`) is not a script map; nothing else is new and nothing is incomplete.
    assert not [row for row in chunks if ".css" in row.extracted_value]
    assert _incomplete(context) == []


def test_bench_runtime_chunk_findings_survive_the_full_engine_as_module_references() -> None:
    parsed = parse_js(BENCH_N)
    ir = build_ir(parsed.ast, "bundle.js", "h")
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=BENCH_N)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()

    findings = [f for f in engine.analyze(ir, context) if f.value_type == "webpack_chunk"]

    assert sorted(f.extracted_value for f in findings) == sorted(BENCH_N_URLS)
    for finding in findings:
        assert finding.rule_id == "chunk-analyzer"
        assert finding.severity == Severity.INFO
        assert finding.meaning.kind == "module_reference"
        assert finding.meaning.security_impact == "not_assessed"


def test_webpack5_function_expression_form() -> None:
    source = (
        't.u=function(e){return"static/js/"+({1:"admin"}[e]||e)+"."+{1:"aa11",2:"bb22"}[e]'
        '+".chunk.js"},t.p="/";'
    )
    rows = _chunks(source)

    assert [(r.extracted_value, r.metadata["chunk_name"]) for r in rows] == [
        ("/static/js/admin.aa11.chunk.js", "admin"),
        ("/static/js/2.bb22.chunk.js", ""),
    ]
    assert {r.ast_node_type for r in rows} == {"AssignmentExpression"}


def test_webpack5_if_return_block_with_conditional_and_template_parts() -> None:
    source = (
        'r.u=function(e){if(179===e)return"main.js";if({1:1,2:1,9:0}[e])return"shared.js";'
        'return"s/"+(e===3?"named":e)+`.${{3:"h3",4:"h4"}[e]}.js`},r.p="/assets/";'
    )

    assert _values(source) == [
        "/assets/shared.js",
        "/assets/s/named.h3.js",
        "/assets/s/4.h4.js",
        "/assets/main.js",
    ]
    named = {r.metadata["chunk_id"]: r.metadata["chunk_name"] for r in _chunks(source)}
    # `(e === 3 ? "named" : e)` is webpack's single-named-chunk `[name]` codegen.
    assert named == {"1": "", "3": "named", "4": "", "179": ""}


def test_webpack5_single_named_chunk_conditional_name() -> None:
    source = 't.u=e=>"js/"+(217===e?"admin":e)+"."+{217:"aa",3:"bb"}[e]+".js",t.p="/";'
    rows = _chunks(source)

    assert [(r.extracted_value, r.metadata["chunk_name"]) for r in rows] == [
        ("/js/3.bb.js", ""),
        ("/js/admin.aa.js", "admin"),
    ]


def test_table_without_id_fallback_reports_urls_but_claims_no_name() -> None:
    # `{1:"admin",2:"billing"}[e]` without `|| e` may equally be a hash table: the URL carries the
    # name, but `chunk_name` is only set from webpack's unambiguous `[name]` codegen.
    source = 't.u=e=>"js/"+{1:"admin",2:"billing"}[e]+"."+{1:"aa",2:"bb"}[e]+".js",t.p="/";'
    rows = _chunks(source)

    assert [r.extracted_value for r in rows] == ["/js/admin.aa.js", "/js/billing.bb.js"]
    assert {r.metadata["chunk_name"] for r in rows} == {""}


def test_webpack4_jsonp_script_src_bootstrap_reported_at_the_function_line() -> None:
    rows = _chunks(WEBPACK4_BOOTSTRAP)

    assert [(r.extracted_value, r.metadata["chunk_name"]) for r in rows] == [
        ("/app/static/js/admin.31d6cfe0.chunk.js", "admin"),
        ("/app/static/js/1.aa11bb22.chunk.js", ""),
        ("/app/static/js/reports.cc33dd44.chunk.js", "reports"),
    ]
    for row in rows:
        assert row.line == 4  # `function jsonpScriptSrc(chunkId) {` (the `.p +` marker is on line 5)
        assert row.ast_node_type == "FunctionDeclaration"
        assert row.metadata["runtime_form"] == "webpack4_script_src"
        assert row.metadata["public_path"] == "/app/"
        assert row.confidence == Confidence.HIGH


def test_webpack4_minified_jsonp_script_src_with_cdn_public_path() -> None:
    source = (
        'function f(e){return i.p+"static/js/"+({1:"admin"}[e]||e)+"."'
        '+{1:"abc",2:"def"}[e]+".chunk.js"}i.p="https://cdn.example.net/app/";'
    )

    assert _values(source) == [
        "https://cdn.example.net/app/static/js/admin.abc.chunk.js",
        "https://cdn.example.net/app/static/js/2.def.chunk.js",
    ]


def test_webpack3_inline_script_src_assignment() -> None:
    source = (
        'i.e=function(e){var a=document.createElement("script");\n'
        'a.src=i.p+""+e+"."+{0:"aaa",1:"bbb"}[e]+".js";document.head.appendChild(a)};i.p="/dist/";'
    )
    rows = _chunks(source)

    assert [r.extracted_value for r in rows] == ["/dist/0.aaa.js", "/dist/1.bbb.js"]
    assert {(r.line, r.ast_node_type, r.metadata["runtime_form"]) for r in rows} == {
        (2, "AssignmentExpression", "webpack4_script_src"),
    }


def test_id_only_rule_takes_ids_from_ensure_calls() -> None:
    source = (
        'n.u=e=>"static/js/"+e+".chunk.js",n.p="/";'
        "Promise.all([n.e(12),n.e(34)]).then(n.bind(n,12));n.e(56).then(n.bind(n,56));"
    )
    rows = _chunks(source)

    assert [r.extracted_value for r in rows] == [
        "/static/js/12.chunk.js", "/static/js/34.chunk.js", "/static/js/56.chunk.js",
    ]
    assert {r.metadata["chunk_id_source"] for r in rows} == {"ensure_call"}
    assert {r.confidence for r in rows} == {Confidence.MEDIUM}


def test_fullhash_rule_resolved_from_the_runtime_hash_and_reported_at_its_marker_line() -> None:
    # The `X.h()` value lives outside the `X.u` site, so the rule is placed by its own marker:
    # the `r.u =` line, not the earlier `r.p +` marker of the same runtime object.
    source = (
        'r.h=()=>"deadbeef";\nvar asset=r.p+"logo.svg";\nr.u=e=>e+"."+r.h()+".js";\n'
        "r.e(3).then(r.bind(r,3));"
    )
    rows = _chunks(source)

    assert [(r.extracted_value, r.line) for r in rows] == [("3.deadbeef.js", 3)]
    assert rows[0].metadata["public_path_kind"] == "unresolved"
    assert rows[0].metadata["chunk_id_source"] == "ensure_call"
    assert rows[0].ast_node_type == "Expression"


def test_runtime_returned_into_a_non_function_member_keeps_its_own_line() -> None:
    # `app.u = (...)()` is not a chunk-function site; the runtime inside it is located itself.
    source = (
        "window.app.u = (function () {\n"
        "  var t = {};\n"
        '  t.u = e => "js/" + {1: "aa"}[e] + ".js";\n'
        "  return t;\n"
        "})();\n"
    )
    rows = _chunks(source)

    assert [(r.extracted_value, r.line, r.ast_node_type) for r in rows] == [
        ("js/aa.js", 3, "AssignmentExpression"),
    ]


def test_duplicate_conditional_name_keys_take_the_first_branch() -> None:
    source = 't.u=e=>"js/"+(1===e?"first":1===e?"second":e)+".js";t.p="/";'
    rows = _chunks(source)

    assert [(r.extracted_value, r.metadata["chunk_name"]) for r in rows] == [("/js/first.js", "first")]


def test_constant_chunk_function_reports_its_single_script() -> None:
    rows = _chunks('r.u=e=>"static/js/async.9f.js",r.p="/";')

    assert [(r.extracted_value, r.metadata["chunk_id"], r.metadata["chunk_id_source"]) for r in rows] == [
        ("/static/js/async.9f.js", "", "constant"),
    ]
    assert "every chunk" in rows[0].description


def test_empty_string_table_key_is_a_table_id_not_a_constant() -> None:
    rows = _chunks('t.u=e=>"js/"+{"":"root",7:"seven"}[e]+".js";t.p="/";')

    assert [(r.extracted_value, r.metadata["chunk_id"], r.metadata["chunk_id_source"]) for r in rows] == [
        ("/js/seven.js", "7", "chunk_table"),
        ("/js/root.js", "", "chunk_table"),
    ]
    assert rows[1].confidence == Confidence.HIGH
    assert "every chunk" not in rows[1].description


def test_two_runtimes_in_one_file_are_each_reported_at_their_own_line() -> None:
    source = (
        't.u=e=>"a/"+{1:"x1"}[e]+".js",t.p="/a/";\n'
        "var gap=1;\n"
        't.u=e=>"b/"+{2:"y2"}[e]+".js";\n'
    )
    rows = _chunks(source)

    # Both rules belong to the runtime object `t`, whose single literal public path is "/a/".
    assert [(r.extracted_value, r.line) for r in rows] == [("/a/a/x1.js", 1), ("/a/b/y2.js", 3)]


def test_same_script_named_twice_is_reported_once() -> None:
    source = 't.u=e=>"js/"+{1:"aa"}[e]+".js";function f(e){return t.p+"js/"+{1:"aa"}[e]+".js"}t.p="/";'

    assert _values(source) == ["/js/aa.js"]


@pytest.mark.parametrize(
    ("public_path", "expected_value", "expected_metadata"),
    [
        ('t.p="/";', "/js/a.11.js", {"public_path_kind": "literal", "public_path": "/"}),
        ('t.p="";', "js/a.11.js", {"public_path_kind": "literal", "public_path": ""}),
        ('t.p="./";', "./js/a.11.js", {"public_path_kind": "literal", "public_path": "./"}),
        (
            't.p="https://cdn.example.net/app/";',
            "https://cdn.example.net/app/js/a.11.js",
            {"public_path_kind": "literal", "public_path": "https://cdn.example.net/app/"},
        ),
        (
            't.p="//cdn.example.net/y/";',
            "//cdn.example.net/y/js/a.11.js",
            {"public_path_kind": "literal", "public_path": "//cdn.example.net/y/"},
        ),
        (
            't.p=window.__cdn__||"/fallback/";',
            "/fallback/js/a.11.js",
            {"public_path_kind": "literal", "public_path": "/fallback/"},
        ),
        ('t.p="auto";', "js/a.11.js", {"public_path_kind": "automatic"}),
        (
            '(()=>{var e;var d=t.g.document;d.currentScript&&(e=d.currentScript.src);t.p=e+"../../"})();',
            "js/a.11.js",
            {"public_path_kind": "automatic", "public_path_suffix": "../../"},
        ),
        ("", "js/a.11.js", {"public_path_kind": "unresolved"}),
        ("t.p=someRuntimeValue;", "js/a.11.js", {"public_path_kind": "unresolved"}),
        ('var z={};z.p="/other/";', "js/a.11.js", {"public_path_kind": "unresolved"}),
        (
            't.p="/a/";t.p="/b/";',
            "js/a.11.js",
            {"public_path_kind": "ambiguous", "public_path_candidates": ["/a/", "/b/"]},
        ),
    ],
)
def test_public_path_variants(
    public_path: str, expected_value: str, expected_metadata: dict[str, Any]
) -> None:
    source = 't.u=e=>"js/"+({1:"a"}[e]||e)+"."+{1:"11"}[e]+".js";' + public_path
    rows = _chunks(source)

    assert [r.extracted_value for r in rows] == [expected_value]
    metadata = rows[0].metadata
    public_keys = {key: value for key, value in metadata.items() if key.startswith("public_path")}
    assert public_keys == expected_metadata
    assert metadata["chunk_filename"] == "js/a.11.js"
    assert metadata["chunk_name"] == "a"


def test_absolute_chunk_filename_is_reported_without_the_public_path() -> None:
    source = 't.u=e=>"https://static.example.net/c/"+{1:"a1"}[e]+".js";t.p="/x/";'
    rows = _chunks(source)

    assert [r.extracted_value for r in rows] == ["https://static.example.net/c/a1.js"]
    assert rows[0].metadata["public_path_kind"] == "absolute_filename"


@pytest.mark.parametrize("space", ["unicode_code_point", "utf16_code_unit"])
def test_rule_site_located_after_astral_characters_in_either_coordinate_space(space: str) -> None:
    # 80 astral characters shift every utf16 offset by more than the distance from the
    # `function` keyword to its `.p +` marker, so an unconverted offset would miss the site.
    source = 'var label = "' + "\U0001F600" * 80 + '";\n' + WEBPACK4_BOOTSTRAP
    if space == "utf16_code_unit":
        ir = _utf16_ir(source)
    else:
        parsed = parse_js(source)
        ir = build_ir(parsed.ast, "bundle.js", "h")
    rows = _chunks(source, ir=ir)

    assert len(rows) == 3
    assert {r.line for r in rows} == {5}  # function line, not the marker line 6 (fallback)


def _utf16_ir(source: str) -> Any:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    astral = [index for index, char in enumerate(source) if ord(char) > 0xFFFF]

    def remap(node: Any) -> None:
        if isinstance(node, dict):
            span = node.get("range")
            if isinstance(span, list) and len(span) == 2:
                node["range"] = [
                    bound + sum(1 for index in astral if index < bound) for bound in span
                ]
            for key, value in node.items():
                if key != "range" and not key.startswith("_bundleinspector"):
                    remap(value)
        elif isinstance(node, list):
            for item in node:
                remap(item)

    remap(parsed.ast)
    attach_ast_source_coordinate_metadata(parsed.ast, source, "utf16_code_unit")
    return build_ir(parsed.ast, "bundle.js", "h")


def test_ast_not_sealed_to_the_analyzed_text_uses_the_masked_text() -> None:
    # The IR describes other code; the analyzed text is what must be reported.
    rows = _chunks('var other = 1;', analyzed=BENCH_N)

    assert [r.extracted_value for r in rows] == BENCH_N_URLS
    assert {r.metadata["evaluation"] for r in rows} == {"text"}
    assert {r.confidence for r in rows} == {Confidence.MEDIUM}
    assert {r.line for r in rows} == {1}


def test_regex_fallback_pseudo_ast_is_never_evaluated_as_syntax() -> None:
    # Even when sealed with a Program range (the parser seals every result), the lexical
    # fallback's pseudo AST has no expression structure: the masked text is evaluated instead.
    ast = {
        "type": "Program", "body": [], "range": [0, len(BENCH_N)],
        "partial": True, "regex_fallback": True,
    }
    attach_ast_source_coordinate_metadata(ast, BENCH_N, "unicode_code_point")
    ir = build_ir(ast, "bundle.js", "h")

    rows = _chunks(BENCH_N, ir=ir)

    assert [r.extracted_value for r in rows] == BENCH_N_URLS
    assert {r.metadata["evaluation"] for r in rows} == {"text"}


def test_text_path_reports_at_the_marker_line_of_a_multiline_source() -> None:
    analyzed = 'var a = 1;\n\nt.u = e => "js/" + {1: "aa"}[e] + ".js";\nt.p = "/";\n'
    rows = _chunks("var other = 1;", analyzed=analyzed)

    assert [(r.extracted_value, r.line) for r in rows] == [("/js/aa.js", 3)]


# ------------------------------------------------------------------------------- negatives


@pytest.mark.parametrize(
    "source",
    [
        # i18n / file tables: plain objects with `.chunk.js` strings, next to a public path.
        'var messages={en:"locale/en.chunk.js",de:"locale/de.chunk.js"};t.p="/";',
        'var chunks={217:"admin-panel.8f3a2b1c.chunk.js",399:"billing.4d5e6f70.chunk.js"};n.p="/";',
        'export const i18n={chunks:{"en-US":"i18n/en-US.chunk.js"},fallback:"en-US"};',
        # an object (not a function) assigned to `.u`
        't.u={217:"admin.chunk.js"};t.p="/";',
        # a table read outside any function
        'var url=a.p+{1:"x.chunk.js"}[k];',
        # non-script results
        't.u=e=>e+1;t.p="/";',
        't.u=e=>"static/css/"+{1:"aa"}[e]+".css";t.p="/";',
        't.miniCssF=e=>"static/css/"+e+"."+{217:"cc11dd22"}[e]+".chunk.css";t.p="/";',
        # webpack asset URLs: constant, no chunk id involved
        'e.exports=n.p+"static/media/logo.5d5d9eef.svg";',
        'var w=e=>n.p+"static/js/worker.4f2a.js";',
        # comparisons are not assignments
        'if(t.u==e)x();if(t.u===e)y();',
    ],
)
def test_benign_look_alikes_are_silent(source: str) -> None:
    assert _chunks(source) == []


def test_lookup_function_without_webpack_marker_is_not_reported() -> None:
    # bundle_runtime does accept it as a candidate for collection; reporting needs a webpack owner.
    source = 'function f(e){return {en:"locale/en.chunk.js",de:"locale/de.chunk.js"}[e]}var g=1;'
    facts = bundle_runtime.analyze_bundle_runtime(parse_js(source).ast)

    assert facts.chunk_rules and facts.chunk_rules[0].owner is None
    assert _chunks(source) == []
    assert _chunks("x.p+1;" + source) == []  # an unrelated marker does not change that


@pytest.mark.parametrize(
    "source",
    [
        '// t.u=e=>"static/js/"+({1:"admin"}[e]||e)+"."+{1:"aa"}[e]+".chunk.js",t.p="/";\nvar a=1;',
        '/* t.u=e=>"static/js/"+({1:"admin"}[e]||e)+"."+{1:"aa"}[e]+".chunk.js",t.p="/"; */var a=1;',
        "var code='t.u=e=>\"js/\"+{1:\"aa\"}[e]+\".js\";t.p=\"/\";';",
    ],
)
def test_commented_out_or_quoted_runtime_is_silent(source: str) -> None:
    assert _chunks(source) == []


@pytest.mark.parametrize(
    "source",
    [
        '// t.u=e=>"js/"+{1:"aa"}[e]+".js";t.p="/";\nvar a=1;',
        '/* function f(e){return t.p+"js/"+{1:"aa"}[e]+".js"} */var a=1;',
        # a live, unrelated marker must not let the lexical reader see the commented runtime
        '// t.u=e=>"js/"+{1:"aa"}[e]+".js";t.p="/";\nvar logo=x.p+"logo.svg";',
        '/* t.u=e=>"js/"+{1:"aa"}[e]+".js"; */ y.u = function (a) { return a; };',
    ],
)
def test_commented_out_runtime_is_silent_on_the_text_path(source: str) -> None:
    assert _chunks("var other = 1;", analyzed=source) == []


def test_corpus_chunk_cases_gain_no_runtime_chunk_finding() -> None:
    corpus = Path(__file__).resolve().parents[1] / "corpus" / "manual"
    cases = sorted(corpus.glob("chunk_*.js"))
    assert cases
    for case in cases:
        source = case.read_text(encoding="utf-8")
        assert _chunks(source) == [], case.name


# ------------------------------------------------------------------------------- bounds / perf


def test_bundle_without_runtime_marker_never_evaluates_the_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("bundle runtime evaluated without a marker")

    monkeypatch.setattr(chunk_analyzer, "analyze_bundle_runtime", forbidden)
    monkeypatch.setattr(chunk_analyzer, "analyze_source_text", forbidden)
    source = (
        'var s=document.createElement("script");s.src="/x.js";var t={1:"a.chunk.js"}[k];'
        'function f(e){return {en:"en.chunk.js"}[e]}import("./lazy.js");a.pp+1;b.u2=3;c.p++;'
        '// t.u=e=>"js/"+{1:"aa"}[e]+".js";\n'
    )

    rows, _context = _rows(source)

    assert rows  # the existing passes still ran
    assert [row for row in rows if row.value_type == "webpack_chunk"] == []


def test_chunk_table_bound_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bundle_runtime, "MAX_CHUNK_IDS", 3)
    source = 't.u=e=>"js/"+{1:"a",2:"b",3:"c",4:"d",5:"e"}[e]+".js";t.p="/";'

    rows, context = _rows(source)

    chunks = [row for row in rows if row.value_type == "webpack_chunk"]
    assert [row.extracted_value for row in chunks] == ["/js/a.js", "/js/b.js", "/js/c.js"]
    assert _incomplete(context) == [{
        "component": "chunk_analyzer",
        "reason": "webpack_chunk_map_truncated",
        "partial_results": True,
        "truncated": ["chunk_ids"],
        "limit": chunk_analyzer._MAX_WEBPACK_CHUNK_FINDINGS,
    }]


def test_finding_cap_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(chunk_analyzer, "_MAX_WEBPACK_CHUNK_FINDINGS", 2)
    source = 't.u=e=>"js/"+{1:"a",2:"b",3:"c"}[e]+".js";t.p="/";'

    rows, context = _rows(source)

    assert [row.extracted_value for row in rows if row.value_type == "webpack_chunk"] == [
        "/js/a.js", "/js/b.js",
    ]
    assert [event["truncated"] for event in _incomplete(context)] == [["findings"]]


_WORST_CASE_LOOK_ALIKES = {
    "dot-before-long-space-run": lambda: "." + " " * 200_000 + "x",
    "public-path-before-long-paren-run": lambda: ".p" + ")" * 200_000 + ";",
    "chunk-member-before-space-then-equality": lambda: ".u" + " " * 200_000 + "==",
    "dot-space-storm": lambda: ". " * 100_000,
    "equality-then-paren-run-then-increment": lambda: ".u==.p" + " )" * 100_000 + "++",
}


@pytest.mark.parametrize("shape", sorted(_WORST_CASE_LOOK_ALIKES))
def test_runtime_marker_scan_rejects_worst_case_look_alikes(shape: str) -> None:
    # Each would take quadratic time under nested ambiguous repetition; the scan is one pass.
    text = _WORST_CASE_LOOK_ALIKES[shape]()

    assert chunk_analyzer._RUNTIME_MARKER_RE.search(text) is None


def test_runtime_marker_scan_accepts_spaced_and_parenthesized_markers() -> None:
    found = [
        (match.group(1), match.group(2))
        for match in chunk_analyzer._RUNTIME_MARKER_RE.finditer("t . u = e;(o.p) + x;o.p\n+x;t.u=>")
    ]

    assert found == [("u", None), (None, "p"), (None, "p")]


def test_nested_marker_sites_in_bulk_stay_correct() -> None:
    # Thousands of `X.u = fn` sites (each nesting another one) that are not chunk functions must
    # neither be reported nor hide the real rule.
    flood = "".join(f"q.u=e=>(r{i}.u=f=>f+1,e);" for i in range(2_000))
    source = flood + 't.u=e=>"js/"+{1:"aa"}[e]+".js";t.p="/";'

    assert _values(source) == ["/js/aa.js"]
