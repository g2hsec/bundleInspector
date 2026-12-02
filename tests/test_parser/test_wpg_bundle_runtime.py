"""WP-G: static evaluation of bundler runtimes (webpack chunk maps, workers, Vite, Next)."""

from __future__ import annotations

import pickle
import time
from typing import Any

import pytest

from bundleInspector.parser import bundle_runtime as runtime
from bundleInspector.parser.bundle_runtime import (
    BASE_DEPLOYMENT,
    BASE_DOCUMENT,
    BASE_NEXT_ASSETS,
    BASE_SCRIPT,
    KIND_IMPORT_SCRIPTS,
    KIND_MODULE_URL,
    KIND_NEXT_PAGE_CHUNK,
    KIND_SERVICE_WORKER,
    KIND_SHARED_WORKER,
    KIND_VITE_DEPENDENCY,
    KIND_WEBPACK_CHUNK,
    KIND_WORKER,
    BundleRuntimeFacts,
    analyze_bundle_runtime,
    analyze_source_text,
    expand_route_pattern,
    extract_route_paths,
    is_parameterized_route,
    resolve_runtime_urls,
)
from bundleInspector.parser.js_parser import parse_js

RUNTIME_URL = "https://app.example.com/static/js/runtime.4a1b.js"
PAGE_URL = "https://app.example.com/"

WEBPACK5_RUNTIME = (
    '(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;'
    "var a=r[o]={exports:{}};return e[o](a,a.exports,t),a.exports}t.m=e,"
    't.u=e=>"static/js/"+({217:"admin",399:"billing"}[e]||e)+"."'
    '+{217:"1111aaaa",399:"2222bbbb",592:"3333cccc"}[e]+".chunk.js",'
    't.miniCssF=e=>"static/css/"+e+"."+{217:"aaaa"}[e]+".css",t.p="/";self.__wr=t})();'
)


def _facts(source: str) -> BundleRuntimeFacts:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    return analyze_bundle_runtime(parsed.ast)


def _urls(
    source: str,
    *,
    script_url: str = RUNTIME_URL,
    documents: tuple[str, ...] = (PAGE_URL,),
    extra: tuple[str, ...] = (),
) -> dict[str, str]:
    facts = _facts(source)
    resolved = resolve_runtime_urls(
        facts,
        script_url=script_url,
        document_urls=documents,
        extra_chunk_ids=extra or facts.ensure_chunk_ids,
    )
    return {item.url: item.kind for item in resolved}


def _references(source: str) -> set[tuple[str, str, str]]:
    return {(ref.specifier, ref.kind, ref.base) for ref in _facts(source).references}


# ------------------------------------------------------------------------- webpack chunk maps


def test_webpack5_arrow_chunk_map_yields_every_named_and_numbered_chunk() -> None:
    facts = _facts(WEBPACK5_RUNTIME)

    assert len(facts.chunk_rules) == 1  # the `.css` miniCssF map is not a script map
    rule = facts.chunk_rules[0]
    assert rule.owner == "t"
    assert rule.chunk_ids == ("217", "399", "592")
    assert not rule.accepts_unknown_ids and not rule.includes_public_path
    assert rule.filenames() == [
        ("217", "static/js/admin.1111aaaa.chunk.js"),
        ("399", "static/js/billing.2222bbbb.chunk.js"),
        ("592", "static/js/592.3333cccc.chunk.js"),
    ]
    assert rule.filename("592") == "static/js/592.3333cccc.chunk.js"
    assert rule.filename("1") is None
    assert facts.public_paths == (runtime.PublicPath(owner="t", kind="literal", value="/"),)
    assert _urls(WEBPACK5_RUNTIME) == {
        "https://app.example.com/static/js/admin.1111aaaa.chunk.js": KIND_WEBPACK_CHUNK,
        "https://app.example.com/static/js/billing.2222bbbb.chunk.js": KIND_WEBPACK_CHUNK,
        "https://app.example.com/static/js/592.3333cccc.chunk.js": KIND_WEBPACK_CHUNK,
    }


def test_root_relative_public_path_resolves_against_the_page_not_a_cdn_script() -> None:
    urls = _urls(
        WEBPACK5_RUNTIME,
        script_url="https://cdn.example.net/assets/static/js/runtime.4a1b.js",
        documents=("https://app.example.com/dashboard",),
    )

    assert set(urls) == {
        "https://app.example.com/static/js/admin.1111aaaa.chunk.js",
        "https://app.example.com/static/js/billing.2222bbbb.chunk.js",
        "https://app.example.com/static/js/592.3333cccc.chunk.js",
    }


def test_webpack5_function_block_with_static_returns_template_and_conditional() -> None:
    source = (
        'r.u=function(e){if(179===e)return"main.js";if({1:1,2:1,9:0}[e])return"shared.js";'
        'return"s/"+(e===3?"named":e)+`.${{3:"h3",4:"h4"}[e]}.js`},r.p="/assets/";'
    )
    rule = _facts(source).chunk_rules[0]

    assert rule.chunk_ids == ("1", "2", "3", "4", "179")
    assert rule.filenames() == [
        ("1", "shared.js"),
        ("3", "s/named.h3.js"),
        ("4", "s/4.h4.js"),
        ("179", "main.js"),
    ]
    # `{9:0}[e]` is falsy: id 9 is not in the static set and has no hash -> no file.
    assert rule.filename("9") is None
    assert set(_urls(source)) == {
        "https://app.example.com/assets/shared.js",
        "https://app.example.com/assets/s/named.h3.js",
        "https://app.example.com/assets/s/4.h4.js",
        "https://app.example.com/assets/main.js",
    }


def test_webpack4_jsonp_script_src_with_minified_names_and_cdn_public_path() -> None:
    source = (
        'function f(e){return i.p+"static/js/"+({1:"admin"}[e]||e)+"."'
        '+{1:"abc",2:"def"}[e]+".chunk.js"}i.p="https://cdn.example.net/app/";'
    )
    facts = _facts(source)
    rule = facts.chunk_rules[0]

    assert rule.includes_public_path and rule.owner == "i"
    assert _urls(source) == {
        "https://cdn.example.net/app/static/js/admin.abc.chunk.js": KIND_WEBPACK_CHUNK,
        "https://cdn.example.net/app/static/js/2.def.chunk.js": KIND_WEBPACK_CHUNK,
    }


def test_webpack3_inline_script_src_assignment() -> None:
    source = (
        'i.e=function(e){var a=document.createElement("script");'
        'a.src=i.p+""+e+"."+{0:"aaa",1:"bbb"}[e]+".js";document.head.appendChild(a)};i.p="/dist/";'
    )

    assert set(_urls(source)) == {
        "https://app.example.com/dist/0.aaa.js",
        "https://app.example.com/dist/1.bbb.js",
    }


@pytest.mark.parametrize(
    ("public_path", "script_url", "documents", "expected"),
    [
        # empty public path: relative to the page
        (
            'r.p="";',
            "https://app.example.com/app/static/js/runtime.js",
            ("https://app.example.com/app/index.html",),
            "https://app.example.com/app/static/js/5.aa.js",
        ),
        # relative public path: relative to the page
        (
            'r.p="./";',
            "https://app.example.com/app/static/js/runtime.js",
            ("https://app.example.com/app/",),
            "https://app.example.com/app/static/js/5.aa.js",
        ),
        # literal "auto": directory of the runtime script
        (
            'r.p="auto";',
            "https://cdn.example.net/x/runtime.js",
            ("https://app.example.com/",),
            "https://cdn.example.net/x/static/js/5.aa.js",
        ),
        # protocol-relative CDN
        (
            'r.p="//cdn.example.net/y/";',
            "https://app.example.com/static/js/runtime.js",
            ("https://app.example.com/",),
            "https://cdn.example.net/y/static/js/5.aa.js",
        ),
        # runtime override with a documented literal fallback
        (
            'r.p=window.__cdn__||"/fallback/";',
            "https://app.example.com/static/js/runtime.js",
            ("https://app.example.com/",),
            "https://app.example.com/fallback/static/js/5.aa.js",
        ),
    ],
)
def test_public_path_variants(
    public_path: str,
    script_url: str,
    documents: tuple[str, ...],
    expected: str,
) -> None:
    source = 'r.u=e=>"static/js/"+e+"."+{5:"aa"}[e]+".js";' + public_path

    assert set(_urls(source, script_url=script_url, documents=documents)) == {expected}


def test_automatic_public_path_uses_script_directory_plus_suffix() -> None:
    source = (
        "(()=>{var e;var t=r.g.document;t.currentScript&&(e=t.currentScript.src);"
        'r.p=e+"../../"})();r.u=e=>"static/js/"+e+"."+{5:"aa"}[e]+".js";'
    )
    facts = _facts(source)

    assert facts.public_paths == (
        runtime.PublicPath(owner="r", kind="automatic", value="../../"),
    )
    assert set(
        _urls(
            source,
            script_url="https://cdn.example.net/build/static/js/runtime.js",
            documents=("https://app.example.com/",),
        )
    ) == {"https://cdn.example.net/build/static/js/5.aa.js"}


def test_dynamic_public_path_without_current_script_is_not_treated_as_automatic() -> None:
    source = 'r.p=someRuntimeValue;r.u=e=>"static/js/"+e+"."+{5:"aa"}[e]+".js";'
    facts = _facts(source)

    assert facts.public_paths == ()
    # Falls back to the deployment base shared with the runtime script.
    assert set(_urls(source, script_url="https://app.example.com/base/static/js/runtime.js")) == {
        "https://app.example.com/base/static/js/5.aa.js"
    }


@pytest.mark.parametrize(
    ("script_url", "expected"),
    [
        ("https://app.example.com/static/js/runtime.js", "https://app.example.com/static/js/5.aa.js"),
        (
            "https://app.example.com/base/static/js/runtime.js",
            "https://app.example.com/base/static/js/5.aa.js",
        ),
        # sibling directories under one base
        (
            "https://app.example.com/base/static/runtime/r.js",
            "https://app.example.com/base/static/js/5.aa.js",
        ),
        # no shared directory at all: next to the runtime script
        ("https://app.example.com/boot/r.js", "https://app.example.com/boot/static/js/5.aa.js"),
    ],
)
def test_missing_public_path_is_inferred_from_the_runtime_script_location(
    script_url: str,
    expected: str,
) -> None:
    source = 'r.u=e=>"static/js/"+e+"."+{5:"aa"}[e]+".js";'

    assert set(_urls(source, script_url=script_url)) == {expected}


def test_stated_bases_are_exact_and_guessed_bases_are_marked_inferred() -> None:
    rule_source = 'r.u=e=>"static/js/"+e+"."+{5:"aa",6:"bb"}[e]+".js";'

    def resolved(public_path: str, script_url: str) -> list[tuple[str, bool, str]]:
        facts = _facts(rule_source + public_path)
        return [
            (item.url, item.inferred, item.group)
            for item in resolve_runtime_urls(
                facts,
                script_url=script_url,
                document_urls=("https://app.example.com/app/deep/page",),
            )
        ]

    # Stated by the bundle: root-relative, absolute and automatic public paths.
    for public_path in ('r.p="/";', 'r.p="https://cdn.example.net/x/";'):
        assert {item[1:] for item in resolved(public_path, RUNTIME_URL)} == {(False, "")}
    # Not stated: no public path at all -> one inference shared by the whole rule.
    assert resolved("", "https://app.example.com/base/static/js/runtime.js") == [
        ("https://app.example.com/base/static/js/5.aa.js", True, "webpack_chunk:0"),
        ("https://app.example.com/base/static/js/6.bb.js", True, "webpack_chunk:0"),
    ]
    # A page-relative public path prefers the runtime script's own anchoring ...
    assert resolved('r.p="";', "https://app.example.com/base/static/js/runtime.js") == [
        ("https://app.example.com/base/static/js/5.aa.js", True, "webpack_chunk:0"),
        ("https://app.example.com/base/static/js/6.bb.js", True, "webpack_chunk:0"),
    ]
    # ... and falls back to the page when the two paths do not line up.
    assert resolved('r.p="";', "https://app.example.com/boot/r.js") == [
        ("https://app.example.com/app/deep/static/js/5.aa.js", True, "webpack_chunk:0"),
        ("https://app.example.com/app/deep/static/js/6.bb.js", True, "webpack_chunk:0"),
    ]
    vite = _facts('const __vite__fileDeps=["assets/a-1.js","./b-2.js"],x=1;')
    assert [
        (item.url, item.inferred, item.group)
        for item in resolve_runtime_urls(vite, script_url="https://app.example.com/assets/i.js")
    ] == [
        ("https://app.example.com/assets/a-1.js", True, KIND_VITE_DEPENDENCY),
        ("https://app.example.com/assets/b-2.js", False, ""),
    ]


def test_open_template_takes_ids_from_ensure_calls_only() -> None:
    source = (
        'n.u=e=>"static/js/"+e+".chunk.js",n.p="/";'
        "Promise.all([n.e(7),n.e(\"named\")]).then(n.bind(n,1));"
        "n.e(42).then(n.t.bind(n,2,23));"
        # not ensure calls: no promise continuation / wrong arity / computed member
        'n.e(99);x.e(1,2).then(y);z["e"](5).then(y);'
    )
    facts = _facts(source)
    rule = facts.chunk_rules[0]

    assert rule.accepts_unknown_ids and rule.chunk_ids == ()
    assert facts.ensure_chunk_ids == ("7", "42", "named")
    assert rule.filenames() == []
    assert set(_urls(source)) == {
        "https://app.example.com/static/js/7.chunk.js",
        "https://app.example.com/static/js/42.chunk.js",
        "https://app.example.com/static/js/named.chunk.js",
    }


def test_closed_rule_never_accepts_foreign_chunk_ids() -> None:
    urls = _urls(WEBPACK5_RUNTIME, extra=("1", "2", "999"))

    assert len(urls) == 3
    assert not any("/999." in url or "/1." in url for url in urls)


def test_constant_chunk_function_names_a_single_script() -> None:
    source = 'r.u=e=>"static/js/async.9f.js",r.p="/";'

    assert _facts(source).chunk_rules[0].filenames() == [("", "static/js/async.9f.js")]
    assert set(_urls(source)) == {"https://app.example.com/static/js/async.9f.js"}


def test_fullhash_call_is_resolved_from_the_hash_function() -> None:
    source = 'r.u=e=>e+"."+r.h()+".js";r.h=()=>"deadbeef";r.e(3).then(r.bind(r,3));'

    assert set(_urls(source, script_url="https://app.example.com/runtime.js")) == {
        "https://app.example.com/3.deadbeef.js"
    }
    # Without a resolvable hash the function cannot be evaluated and yields nothing.
    assert _facts('r.u=e=>e+"."+r.h()+".js";r.e(3).then(r.bind(r,3));').chunk_rules == ()


def test_babel_concat_and_nullish_forms() -> None:
    source = 'r.u=function(e){return"".concat({7:"vendors"}[e]??e,".").concat({7:"aa",8:"bb"}[e],".js")};'
    rule = _facts(source).chunk_rules[0]

    assert rule.filenames() == [("7", "vendors.aa.js"), ("8", "8.bb.js")]


def test_generic_script_map_function_is_recognized_by_shape() -> None:
    source = 'function workerFor(e){return{json:"json.worker.js",css:"css.worker.js"}[e]}'
    rule = _facts(source).chunk_rules[0]

    assert rule.owner is None and not rule.accepts_unknown_ids
    assert rule.filenames() == [("css", "css.worker.js"), ("json", "json.worker.js")]
    # No public path is known for it: the scripts sit next to the bundle.
    assert set(_urls(source, script_url="https://app.example.com/vs/loader.js")) == {
        "https://app.example.com/vs/css.worker.js",
        "https://app.example.com/vs/json.worker.js",
    }


@pytest.mark.parametrize(
    "source",
    [
        # plain concatenation helper that is not webpack's `.u`
        'var a=function(e){return e+".js"};a("x");n.e(1).then(q);',
        # object owner is the parameter itself, not a runtime object
        'function g(e){return e.p+"/x.js"}',
        # lookups that never produce a script file
        'var q=e=>({a:1,b:2})[e];var l=function(e){return"/i18n/"+{en:"en-US",ko:"ko-KR"}[e]+".json"};',
        # css chunk map
        't.miniCssF=e=>"static/css/"+e+"."+{217:"aaaa"}[e]+".css";',
        # more than one parameter / async / generator / default parameter
        't.u=(e,x)=>e+"."+{1:"a"}[e]+".js";t.u=async e=>e+"."+{1:"a"}[e]+".js";',
        't.u=function*(e){return e+"."+{1:"a"}[e]+".js"};t.u=(e=1)=>e+"."+{1:"a"}[e]+".js";',
        # extra statements / side effects in the body
        't.u=function(e){log(e);return e+"."+{1:"a"}[e]+".js"};',
        # foreign identifier inside the expression
        't.u=e=>prefix+e+"."+{1:"a"}[e]+".js";',
        # computed/spread keys are not a literal map
        't.u=e=>e+"."+{[k]:"a",...rest}[e]+".js";',
    ],
)
def test_lookalike_functions_are_not_chunk_rules(source: str) -> None:
    assert _facts(source).chunk_rules == ()


def test_unrelated_p_assignment_is_not_a_public_path() -> None:
    source = WEBPACK5_RUNTIME + 'var z={};z.p="/other/";t.p="hello world";'
    facts = _facts(source)

    # Only the rule owner's path-shaped literal is kept.
    assert facts.public_paths == (runtime.PublicPath(owner="t", kind="literal", value="/"),)


def test_chunk_globals_and_ensure_ids_of_a_chunk_file() -> None:
    source = (
        "(self.webpackChunkacme=self.webpackChunkacme||[]).push([[179],{100:function(e,t,n){"
        'var r=[{path:"/admin",lazy:function(){return n.e(217).then(n.bind(n,217))}},'
        '{path:"/billing",lazy:function(){return n.e(399).then(n.bind(n,399))}}];}}]);'
        "window.webpackJsonpLegacy=window.webpackJsonpLegacy||[];"
    )
    facts = _facts(source)

    assert facts.chunk_globals == ("webpackChunkacme", "webpackJsonpLegacy")
    assert facts.ensure_chunk_ids == ("217", "399")
    assert facts.chunk_rules == ()


def test_chunk_id_bound_is_reported_not_silently_dropped() -> None:
    properties = [
        {
            "type": "Property",
            "key": _literal(index),
            "computed": False,
            "value": _literal(f"h{index}"),
            "kind": "init",
            "method": False,
            "shorthand": False,
        }
        for index in range(runtime.MAX_CHUNK_IDS + 5)
    ]
    lookup = {
        "type": "MemberExpression",
        "computed": True,
        "object": {"type": "ObjectExpression", "properties": properties},
        "property": _identifier("e"),
    }
    body = {
        "type": "BinaryExpression",
        "operator": "+",
        "left": lookup,
        "right": _literal(".js"),
    }
    facts = analyze_bundle_runtime(_chunk_function_program(body))

    assert facts.truncated == ("chunk_ids",)
    assert len(facts.chunk_rules[0].chunk_ids) == runtime.MAX_CHUNK_IDS
    assert len(facts.chunk_rules[0].filenames()) == runtime.MAX_CHUNK_IDS


def _literal(value: Any) -> dict[str, Any]:
    return {"type": "Literal", "value": value, "raw": repr(value)}


def _identifier(name: str) -> dict[str, Any]:
    return {"type": "Identifier", "name": name}


def _chunk_function_program(body: dict[str, Any]) -> dict[str, Any]:
    """``r.u = e => <body>`` as a hand-built AST (independent of parser nesting limits)."""
    return {
        "type": "Program",
        "body": [
            {
                "type": "ExpressionStatement",
                "expression": {
                    "type": "AssignmentExpression",
                    "operator": "=",
                    "left": {
                        "type": "MemberExpression",
                        "computed": False,
                        "object": _identifier("r"),
                        "property": _identifier("u"),
                    },
                    "right": {
                        "type": "ArrowFunctionExpression",
                        "params": [_identifier("e")],
                        "body": body,
                        "expression": True,
                    },
                },
            }
        ],
    }


def test_long_concatenation_and_conditional_chains_do_not_recurse() -> None:
    # Deeper than Python's recursion limit in both linear shapes a minifier produces:
    # a right-deep `a ? x : b ? y : ...` chain whose default is a left-deep `+` chain.
    default: dict[str, Any] = _identifier("e")
    for _ in range(3000):
        default = {
            "type": "BinaryExpression",
            "operator": "+",
            "left": default,
            "right": _literal(""),
        }
    default = {"type": "BinaryExpression", "operator": "+", "left": default, "right": _literal(".js")}
    body = default
    for index in range(2999, -1, -1):
        body = {
            "type": "ConditionalExpression",
            "test": {
                "type": "BinaryExpression",
                "operator": "===",
                "left": _literal(index),
                "right": _identifier("e"),
            },
            "consequent": _literal(f"c{index}.js"),
            "alternate": body,
        }
    facts = analyze_bundle_runtime(_chunk_function_program(body))
    rule = facts.chunk_rules[0]

    assert rule.filename("7") == "c7.js"
    assert rule.filename("2999") == "c2999.js"
    assert rule.filename("unlisted") == "unlisted.js"
    assert len(rule.chunk_ids) == 3000 and rule.accepts_unknown_ids
    # The facts are plain data: they survive a process boundary unchanged.
    assert pickle.loads(pickle.dumps(facts)) == facts


def test_parsed_conditional_chain_matches_the_hand_built_shape() -> None:
    conditional = "".join(f'{index}===e?"c{index}.js":' for index in range(100))
    rule = _facts(f'r.u=e=>{conditional}e+"."+{{1:"x"}}[e]+".js";').chunk_rules[0]

    assert rule.filename("42") == "c42.js"
    assert len(rule.chunk_ids) == 100 and not rule.accepts_unknown_ids


def test_oversized_expressions_are_rejected_instead_of_exhausting_the_stack() -> None:
    operands: dict[str, Any] = _identifier("e")
    for _ in range(runtime.MAX_EXPRESSION_OPERANDS + 10):
        operands = {
            "type": "BinaryExpression",
            "operator": "+",
            "left": operands,
            "right": _identifier("e"),
        }
    too_wide = {"type": "BinaryExpression", "operator": "+", "left": operands, "right": _literal(".js")}
    too_deep: dict[str, Any] = {
        "type": "MemberExpression",
        "computed": True,
        "object": {"type": "ObjectExpression", "properties": []},
        "property": _identifier("e"),
    }
    for _ in range(5000):
        too_deep = {
            "type": "LogicalExpression",
            "operator": "||",
            "left": too_deep,
            "right": _literal("x.js"),
        }

    assert analyze_bundle_runtime(_chunk_function_program(too_wide)).chunk_rules == ()
    assert analyze_bundle_runtime(_chunk_function_program(too_deep)).chunk_rules == ()


# -------------------------------------------------------------- workers / service worker / etc


def test_worker_shared_worker_service_worker_and_import_scripts_references() -> None:
    source = (
        'const a=new Worker("/static/js/worker.7a7a.js");'
        'const b=new SharedWorker(new URL("./shared.js",import.meta.url),{type:"module"});'
        'navigator.serviceWorker.register("/sw.js",{scope:"/"});'
        'window.navigator.serviceWorker.register(`/sw-template.js`);'
        'importScripts("a.js","https://cdn.example.com/b.js");self.importScripts("c.js");'
        'new window.Worker("rel/w.js");new Worker(new URL("/abs/doc.js",document.baseURI));'
        'new Worker(new URL("https://app.example.com/full.js"));'
        'new Worker("pre"+"fix.js");'
    )

    assert _references(source) == {
        ("/static/js/worker.7a7a.js", KIND_WORKER, BASE_DOCUMENT),
        ("./shared.js", KIND_SHARED_WORKER, BASE_SCRIPT),
        ("/sw.js", KIND_SERVICE_WORKER, BASE_DOCUMENT),
        ("/sw-template.js", KIND_SERVICE_WORKER, BASE_DOCUMENT),
        ("a.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        ("https://cdn.example.com/b.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        ("c.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        ("rel/w.js", KIND_WORKER, BASE_DOCUMENT),
        ("/abs/doc.js", KIND_WORKER, BASE_DOCUMENT),
        ("https://app.example.com/full.js", KIND_WORKER, BASE_SCRIPT),
        ("prefix.js", KIND_WORKER, BASE_DOCUMENT),
    }


def test_document_and_script_relative_references_resolve_against_the_right_base() -> None:
    source = (
        'new Worker("rel/w.js");new SharedWorker(new URL("./shared.js",import.meta.url));'
        'navigator.serviceWorker.register("sw.js");importScripts("dep.js");'
    )
    urls = _urls(
        source,
        script_url="https://cdn.example.net/static/js/main.js",
        documents=("https://app.example.com/app/page",),
    )

    assert urls == {
        "https://app.example.com/app/rel/w.js": KIND_WORKER,
        "https://cdn.example.net/static/js/shared.js": KIND_SHARED_WORKER,
        "https://app.example.com/app/sw.js": KIND_SERVICE_WORKER,
        "https://cdn.example.net/static/js/dep.js": KIND_IMPORT_SCRIPTS,
    }
    # Without a known page the script URL stands in for it.
    assert "https://cdn.example.net/static/js/rel/w.js" in _urls(
        source,
        script_url="https://cdn.example.net/static/js/main.js",
        documents=(),
    )


@pytest.mark.parametrize(
    "source",
    [
        # runtime-computed targets cannot be resolved statically
        "new Worker(URL.createObjectURL(blob));new Worker(workerUrl);importScripts(name);",
        "navigator.serviceWorker.register(swUrl);new Worker(`/w-${id}.js`);",
        # non-fetchable schemes and whitespace
        'new Worker("blob:https://app.example.com/1");new Worker("data:text/javascript,1");',
        'new Worker("javascript:void 0");new Worker("has space.js");new Worker("");',
        # unrelated `register` / `Worker`-like members
        'plugins.register("thing.js");store.serviceWorkers.register("/x.js");app.Worker("/y.js");',
        # second URL argument is an arbitrary value
        'new Worker(new URL("./w.js",configuredBase));new Worker(new URL("./relative-only.js"));',
    ],
)
def test_non_static_or_non_script_references_are_ignored(source: str) -> None:
    assert _facts(source).references == ()


@pytest.mark.parametrize(
    "source",
    [
        'function Worker(u){this.u=u}var w=new Worker("/not-a-script.js");',
        'class SharedWorker{}new SharedWorker("/not-a-script.js");',
        'import Worker from "./worker-shim";new Worker("/not-a-script.js");',
        'var importScripts=function(){};importScripts("/not-a-script.js");',
        'function load(importScripts){importScripts("/not-a-script.js")}',
        'const URL=require("./u");new Worker(new URL("./not-a-script.js",import.meta.url));',
    ],
)
def test_locally_shadowed_globals_do_not_produce_references(source: str) -> None:
    assert _facts(source).references == ()


def test_explicit_global_member_survives_a_local_shadow() -> None:
    source = 'function Worker(){}new self.Worker("/real-worker.js");'

    assert _references(source) == {("/real-worker.js", KIND_WORKER, BASE_DOCUMENT)}


def test_standalone_module_url_requires_import_meta_and_a_script_extension() -> None:
    source = (
        'const a=new URL("./engine.js",import.meta.url);'
        'const b=new URL("./engine.wasm",import.meta.url);'
        'const c=new URL("./logo.png",import.meta.url);'
        'const d=new URL("./other.js",location.href);'
    )

    assert _references(source) == {("./engine.js", KIND_MODULE_URL, BASE_SCRIPT)}


def test_worker_url_argument_is_reported_once_as_a_worker() -> None:
    source = 'new Worker(new URL("./w.js",import.meta.url));'

    assert _references(source) == {("./w.js", KIND_WORKER, BASE_SCRIPT)}


# ----------------------------------------------------------------------------------- Vite/Next


def test_vite_map_deps_table_keeps_scripts_only() -> None:
    source = (
        "const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f="
        '["assets/Foo-abc.js","assets/Foo-def.css","assets/dep-123.js"])))=>i.map(i=>d[i]);'
        'const x=()=>p(()=>import("./Foo-abc.js"),__vite__mapDeps([0,1,2]));'
    )

    assert _references(source) == {
        ("assets/Foo-abc.js", KIND_VITE_DEPENDENCY, BASE_DEPLOYMENT),
        ("assets/dep-123.js", KIND_VITE_DEPENDENCY, BASE_DEPLOYMENT),
    }
    assert set(_urls(source, script_url="https://app.example.com/sub/assets/index-xyz.js")) == {
        "https://app.example.com/sub/assets/Foo-abc.js",
        "https://app.example.com/sub/assets/dep-123.js",
    }
    # A script outside the emitted directory cannot anchor the base: Vite's default base is `/`.
    assert set(_urls(source, script_url="https://app.example.com/boot/index-xyz.js")) == {
        "https://app.example.com/assets/Foo-abc.js",
        "https://app.example.com/assets/dep-123.js",
    }


def test_vite_file_deps_and_legacy_preload_arrays() -> None:
    file_deps = (
        'const __vite__fileDeps=["./Rel-1.js","assets/Abs-2.js","assets/x.css"],'
        "__vite__mapDeps=i=>i.map(i=>__vite__fileDeps[i]);"
    )
    legacy = 'n(()=>import("./Foo.123.js"),["assets/Foo.123.js","assets/Foo.456.css"]);'

    assert _references(file_deps) == {
        ("./Rel-1.js", KIND_VITE_DEPENDENCY, BASE_SCRIPT),
        ("assets/Abs-2.js", KIND_VITE_DEPENDENCY, BASE_DEPLOYMENT),
    }
    assert _references(legacy) == {("assets/Foo.123.js", KIND_VITE_DEPENDENCY, BASE_DEPLOYMENT)}
    # A call with a string array but no dynamic-import thunk is not a preload table.
    assert _facts('track("event",["assets/not-a-dep.js"]);n(()=>1,["assets/x.js"]);').references == ()


def test_next_build_manifest_function_form_resolves_against_next_assets() -> None:
    source = (
        "self.__BUILD_MANIFEST=function(s,c){return{__rewrites:{beforeFiles:[],afterFiles:[]},"
        '"/":[s,"static/chunks/pages/index-1a2b.js","static/css/app.css"],'
        '"/admin/users":[s,c,"static/chunks/pages/admin/users-4d5e6f.js"],'
        'sortedPages:["/","/_app","/admin/users"]}}'
        '("static/chunks/123-aaa.js","static/chunks/456-bbb.js"),'
        "self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();"
    )

    assert _references(source) == {
        ("static/chunks/123-aaa.js", KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS),
        ("static/chunks/456-bbb.js", KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS),
        ("static/chunks/pages/index-1a2b.js", KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS),
        ("static/chunks/pages/admin/users-4d5e6f.js", KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS),
    }
    urls = _urls(
        source,
        script_url="https://cdn.example.net/prefix/_next/static/BUILD_ID/_buildManifest.js",
    )
    assert set(urls) == {
        "https://cdn.example.net/prefix/_next/static/chunks/123-aaa.js",
        "https://cdn.example.net/prefix/_next/static/chunks/456-bbb.js",
        "https://cdn.example.net/prefix/_next/static/chunks/pages/index-1a2b.js",
        "https://cdn.example.net/prefix/_next/static/chunks/pages/admin/users-4d5e6f.js",
    }
    assert set(urls.values()) == {KIND_NEXT_PAGE_CHUNK}


def test_next_build_manifest_plain_object_form() -> None:
    source = 'self.__BUILD_MANIFEST={"/":["static/chunks/pages/index.js"],sortedPages:["/"]};'

    assert _references(source) == {
        ("static/chunks/pages/index.js", KIND_NEXT_PAGE_CHUNK, BASE_NEXT_ASSETS)
    }
    # A different global with the same shape is not a build manifest.
    assert _facts('self.__OTHER_MANIFEST={"/":["static/chunks/pages/index.js"]};').references == ()


# ---------------------------------------------------------------------------------- resolution


def test_resolution_is_deduplicated_bounded_and_http_only() -> None:
    facts = BundleRuntimeFacts(
        references=(
            runtime.RuntimeReference("/w.js#frag", KIND_WORKER, BASE_DOCUMENT),
            runtime.RuntimeReference("/w.js", KIND_SERVICE_WORKER, BASE_DOCUMENT),
            runtime.RuntimeReference("//cdn.example.net/x.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        )
    )
    documents = tuple(f"https://app.example.com/p{index}/" for index in range(12))
    resolved = resolve_runtime_urls(
        facts,
        script_url="https://app.example.com/a/b.js",
        document_urls=documents,
    )

    assert [(item.url, item.kind) for item in resolved] == [
        ("https://app.example.com/w.js", KIND_WORKER),
        ("https://cdn.example.net/x.js", KIND_IMPORT_SCRIPTS),
    ]
    # A non-web script URL cannot anchor anything.
    assert resolve_runtime_urls(facts, script_url="file:///c:/app/b.js") == []
    relative = BundleRuntimeFacts(
        references=(runtime.RuntimeReference("w.js", KIND_WORKER, BASE_DOCUMENT),)
    )
    assert len(
        resolve_runtime_urls(
            relative,
            script_url="https://app.example.com/a/b.js",
            document_urls=documents,
        )
    ) == runtime.MAX_RESOLUTION_BASES


def test_non_ast_inputs_yield_empty_facts() -> None:
    for value in (None, "source text", [], 3, {"type": "Program", "body": []}):
        assert analyze_bundle_runtime(value).is_empty
    regex_fallback_ast = {"type": "Program", "body": [], "partial": True, "regex_fallback": True}
    assert analyze_bundle_runtime(regex_fallback_ast) == runtime.EMPTY_FACTS


# ------------------------------------------------------------------------ source-text fallback


def test_source_text_fallback_recovers_literal_shapes() -> None:
    facts = analyze_source_text(
        WEBPACK5_RUNTIME
        + 'new Worker("/static/js/worker.7a7a.js");'
        + 'new SharedWorker(new URL("./shared.js", import.meta.url));'
        + 'navigator.serviceWorker.register("/sw.js");importScripts("a.js", "b.js");'
        + "const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f="
        + '["assets/Foo-abc.js","assets/Foo-def.css"])))=>i.map(i=>d[i]);'
    )

    assert {(ref.specifier, ref.kind, ref.base) for ref in facts.references} == {
        ("/static/js/worker.7a7a.js", KIND_WORKER, BASE_DOCUMENT),
        ("./shared.js", KIND_SHARED_WORKER, BASE_SCRIPT),
        ("/sw.js", KIND_SERVICE_WORKER, BASE_DOCUMENT),
        ("a.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        ("b.js", KIND_IMPORT_SCRIPTS, BASE_SCRIPT),
        ("assets/Foo-abc.js", KIND_VITE_DEPENDENCY, BASE_DEPLOYMENT),
    }
    assert [rule.filenames() for rule in facts.chunk_rules] == [
        [
            ("217", "static/js/admin.1111aaaa.chunk.js"),
            ("399", "static/js/billing.2222bbbb.chunk.js"),
            ("592", "static/js/592.3333cccc.chunk.js"),
        ]
    ]
    assert facts.public_paths == (runtime.PublicPath(owner="t", kind="literal", value="/"),)
    resolved = resolve_runtime_urls(facts, script_url=RUNTIME_URL, document_urls=(PAGE_URL,))
    assert "https://app.example.com/static/js/admin.1111aaaa.chunk.js" in {
        item.url for item in resolved
    }


def test_source_text_fallback_handles_function_and_webpack4_forms() -> None:
    webpack5 = 'r.u = function (e) { return "js/" + e + "." + {"1":"a","2":"b"}[e] + ".js" }; r.p = "/";'
    webpack4 = (
        'function f(e){return i.p+"static/js/"+({1:"admin"}[e]||e)+"."+{1:"abc",2:"def"}[e]+".chunk.js"}'
        'i.p="https://cdn.example.net/app/";'
    )

    assert analyze_source_text(webpack5).chunk_rules[0].filenames() == [
        ("1", "js/1.a.js"),
        ("2", "js/2.b.js"),
    ]
    rule = analyze_source_text(webpack4).chunk_rules[0]
    assert rule.includes_public_path and rule.owner == "i"
    assert rule.filenames() == [
        ("1", "static/js/admin.abc.chunk.js"),
        ("2", "static/js/2.def.chunk.js"),
    ]


def test_source_text_fallback_ignores_lookalikes_and_non_strings() -> None:
    for source in ("", None, 5, 'var a=function(e){return e+".js"};t.miniCssF=e=>e+".css";'):
        assert analyze_source_text(source).is_empty
    next_like = 'self.__BUILD_MANIFEST={"/":["static/chunks/pages/index.js","static/css/a.css"]};'
    assert {ref.specifier for ref in analyze_source_text(next_like).references} == {
        "static/chunks/pages/index.js"
    }


# -------------------------------------------------------------------------------------- routes


def test_route_extraction_from_router_records() -> None:
    source = (
        'var r=[{path:"/",c:0},{path:"/admin",lazy:function(){return n.e(217)}},'
        '{component:Billing,path:"/billing/invoices"},'
        '{path:"/reports/:id",element:x},{path:"users/:userId/edit",loadChildren:()=>import("./u")},'
        '{"path":"dashboard","component":D},{path:"**",redirectTo:"/"},'
        '{path:"/nested",meta:{title:"N",deep:{a:[1,2]}},children:[{path:"child",component:C}]}];'
    )
    scan = extract_route_paths(source)

    assert scan.paths == (
        "/admin",
        "/billing/invoices",
        "/reports/:id",
        "/users/:userId/edit",
        "/dashboard",
        "/nested",
        "/child",
    )
    assert not scan.truncated


def test_route_extraction_from_next_build_manifest() -> None:
    source = (
        'self.__BUILD_MANIFEST={__rewrites:{},"/":["a.js"],"/admin/users":["b.js"],'
        '"/account/[id]/billing":["c.js"],"/_app":["d.js"],"/api/hidden":["e.js"],'
        'sortedPages:["/","/_app","/_error","/admin/users","/pricing"]};'
    )

    assert extract_route_paths(source).paths == (
        "/",
        "/admin/users",
        "/account/[id]/billing",
        "/pricing",
    )


@pytest.mark.parametrize(
    "source",
    [
        # a generic descriptor without any router-only key
        '[{path:"/api/users",method:"GET",name:"users"},{path:"/tmp/file.txt",size:3}]',
        # svg path data and absolute URLs
        '{path:"M10 20L30 40",element:e};{path:"https://example.com/x",component:c}',
        # `path` as a member or a longer identifier
        'config.path="/x";var a={xpath:"/y",component:c};',
        # the router key belongs to a sibling record
        '[{path:"/only-descriptor",name:"a"},{title:"t",component:c}]',
        # interpolated template
        "({path:`/t/${id}`,component:c})",
    ],
)
def test_non_route_path_properties_are_not_routes(source: str) -> None:
    assert extract_route_paths(source).paths == ()


def test_route_limit_is_reported() -> None:
    source = "[" + ",".join(f'{{path:"/r{index}",component:c}}' for index in range(30)) + "]"
    scan = extract_route_paths(source, limit=10)

    assert len(scan.paths) == 10 and scan.truncated
    assert extract_route_paths(source, limit=0) == runtime.RouteScan()
    assert extract_route_paths(None) == runtime.RouteScan()


@pytest.mark.parametrize(
    ("pattern", "parameterized"),
    [
        ("/admin/users", False),
        ("/", False),
        ("/reports/:id", True),
        ("/users/[id]", True),
        ("/files/*", True),
        ("/docs/:slug?", True),
        ("/blog/[...slug]", True),
        ("/shop/:lang(en)", True),
    ],
)
def test_route_parameter_detection_and_expansion(pattern: str, parameterized: bool) -> None:
    assert is_parameterized_route(pattern) is parameterized
    if parameterized:
        assert expand_route_pattern(pattern) is None
        expanded = expand_route_pattern(pattern, "1")
        assert expanded is not None and not is_parameterized_route(expanded)
    else:
        assert expand_route_pattern(pattern) == pattern
        assert expand_route_pattern(pattern, "1") == pattern


def test_route_expansion_details_and_rejections() -> None:
    assert expand_route_pattern("/reports/:id/edit", "sample") == "/reports/sample/edit"
    assert expand_route_pattern("/account/[id]/billing", "1") == "/account/1/billing"
    assert expand_route_pattern("relative/path") == "/relative/path"
    assert expand_route_pattern("/search?q=1#top") == "/search"
    # An unusable placeholder never produces a path.
    for placeholder in ("", ":id", "a/b", "has space", "*"):
        assert expand_route_pattern("/reports/:id", placeholder) is None
    for pattern in ("", "https://example.com/x", "//host/x", "/a/../b", "/a b"):
        assert expand_route_pattern(pattern, "1") is None


# ------------------------------------------------------------------------- complexity guards


_ADVERSARIAL_SOURCES = {
    "unterminated-path-values": lambda: 'path:"' * 60_000,
    "unclosed-route-records": lambda: '{path:"/a",' * 40_000,
    "unclosed-import-scripts": lambda: "importScripts(" * 60_000,
    "unterminated-worker-strings": lambda: 'new Worker("' * 40_000,
    "repeated-chunk-arrow-heads": lambda: "t.u=e=>" * 50_000,
    "repeated-webpack4-heads": lambda: "function f(e){return i.p+" * 20_000,
    "repeated-next-keys": lambda: '"/x":[' * 60_000 + "__BUILD_MANIFEST",
    "unterminated-vite-table": lambda: 'm.f||(m.f=["' + "a" * 300_000,
    "deeply-nested-braces": lambda: "{" * 150_000 + 'path:"/deep",component:c' + "}" * 150_000,
}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL_SOURCES))
def test_lexical_scans_stay_linear_on_adversarial_input(name: str) -> None:
    source = _ADVERSARIAL_SOURCES[name]()
    started = time.perf_counter()
    analyze_source_text(source)
    extract_route_paths(source)
    elapsed = time.perf_counter() - started

    # Each of these inputs takes a few milliseconds; a quadratic scan would take minutes.
    assert elapsed < 10.0


# ------------------------------------------------------------- bounds of the lexical fallback


def _chunk_map_source(count: int) -> str:
    names = ",".join(f'{index}:"c{index}"' for index in range(count))
    hashes = ",".join(f'{index}:"{index:08x}"' for index in range(count))
    return (
        '(()=>{var t={};t.u=e=>"static/js/"+({' + names + '}[e]||e)+"."+{' + hashes
        + '}[e]+".chunk.js",t.p="/";})();'
    )


def test_text_fallback_keeps_a_bounded_chunk_table_and_reports_the_bound() -> None:
    at_bound = analyze_source_text(_chunk_map_source(runtime.MAX_CHUNK_IDS))
    over_bound = analyze_source_text(_chunk_map_source(runtime.MAX_CHUNK_IDS + 7))

    assert at_bound.truncated == ()
    assert len(at_bound.chunk_rules[0].chunk_ids) == runtime.MAX_CHUNK_IDS
    # One id too many must not cost the whole table: the bound is kept and reported, exactly
    # as on the AST path.
    assert over_bound.truncated == ("chunk_ids",)
    assert len(over_bound.chunk_rules) == 1
    assert len(over_bound.chunk_rules[0].chunk_ids) == runtime.MAX_CHUNK_IDS
    assert over_bound.chunk_rules[0].filename("0") == "static/js/c0.00000000.chunk.js"
    assert over_bound.public_paths == at_bound.public_paths


def test_text_fallback_reports_a_chunk_table_longer_than_its_scan_window(monkeypatch) -> None:
    source = _chunk_map_source(2_000)
    assert analyze_source_text(source).truncated == ()

    monkeypatch.setattr(runtime, "_FALLBACK_EXPRESSION_WINDOW", 20_000)
    cut_short = analyze_source_text(source)

    assert cut_short.chunk_rules == ()
    assert cut_short.truncated == ("chunk_rules",)
    # An expression that simply is no chunk function is not a bound, however long the file.
    assert analyze_source_text('t.u=e=>e+1;t.p="/";' + "x" * 50_000).truncated == ()
    assert analyze_source_text('t.u=e=>({1:"a",2:}[e]);' + "x" * 50_000).truncated == ()


def test_text_fallback_reports_more_chunk_functions_than_it_examines() -> None:
    def functions(count: int) -> str:
        return "".join(
            f't{index}.u=e=>"js/"+{{1:"a{index}"}}[e]+".js";' for index in range(count)
        )

    within = analyze_source_text(functions(runtime.MAX_CHUNK_RULES))
    beyond_rules = analyze_source_text(functions(runtime.MAX_CHUNK_RULES + 1))
    beyond_attempts = analyze_source_text("x.u=e=>0;" * (runtime._FALLBACK_MAX_RULE_ATTEMPTS + 1))

    assert len(within.chunk_rules) == runtime.MAX_CHUNK_RULES and within.truncated == ()
    assert len(beyond_rules.chunk_rules) == runtime.MAX_CHUNK_RULES
    assert beyond_rules.truncated == ("chunk_rules",)
    assert beyond_attempts.truncated == ("chunk_rules",)


def test_route_scan_work_is_bounded_on_input_built_to_defeat_it(monkeypatch) -> None:
    inspected: list[int] = []
    original = runtime._enclosing_object_span

    def counting(source: str, start: int, end: int):
        inspected.append(start)
        return original(source, start, end)

    monkeypatch.setattr(runtime, "_enclosing_object_span", counting)
    # Every candidate sits in an object literal that never closes, so each one costs a full
    # window; without a work budget 2000 candidates would be walked that way.
    hostile = "".join(f'{{path:"/r{index}",' for index in range(20_000))

    scan = extract_route_paths(hostile)

    assert scan.truncated is True
    assert len(inspected) <= runtime._ROUTE_SCAN_CHARACTER_BUDGET // (
        2 * runtime._ROUTE_OBJECT_LOOKAHEAD
    ) + 1
    # Ordinary route tables are far below the budget and are read completely.
    inspected.clear()
    table = "[" + ",".join(f'{{path:"/r{index}",component:C}}' for index in range(150)) + "]"
    ordinary = extract_route_paths(table)
    assert len(ordinary.paths) == 150 and ordinary.truncated is False
    assert len(inspected) == 150
