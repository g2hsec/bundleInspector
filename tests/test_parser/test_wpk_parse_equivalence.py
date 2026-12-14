"""WP-K: byte-identical parse/IR equivalence of the performance-only parser changes.

PERF-01 optimized ``parser/tree_sitter_backend.py``, ``parser/js_parser.py`` and
``parser/ir_builder.py`` under a strict contract: every observable output must stay exactly
identical. This module is the in-repository fast subset of the WP-K equivalence harness:

* ``canonical_digest`` hashes a type-tagged, insertion-ordered and alias-aware encoding of any
  parse/IR output (dict key order, list/tuple distinction, int/float/bool distinction, shared
  mutable containers and exceptions are all part of the digest).
* ``run_variant`` executes one public or internal parser entry point exactly the way the
  harness does (parse_js option/hint variants, the direct Tree-sitter backend, the legacy
  esprima/regex chains, import-assertion lowering) and builds the IR for every produced AST.
* ``SNIPPETS`` is a self-contained source corpus that exercises every ESTree projection
  handler, both legacy fallbacks, recovery/missing nodes, depth caps, all JavaScript line
  terminators and non-ASCII coordinate mapping.

The golden digests in ``tests/fixtures/wpk_parse_equivalence/golden.json`` were produced by the
pre-optimization implementation. WP-K2 re-recorded exactly the 114 digests whose outputs its
source-coordinate corrections change: ``empty`` (5; the zero-length Program starts on line 1,
not 0), ``error_*_chunks`` (6; the blank-line chunk recovery's Program carries range/loc, so its
IR literals gain source provenance) and the lexical fallback (103; ``legacy:regex`` of every
snippet and ``legacy:esprima`` where that chain ends in the fallback: exact literal end
positions, pseudo-statement and Program range/loc); every other digest is unchanged. FIX-RX2
(item 6) re-recorded exactly the 9 Tree-sitter variants of ``modern_meta`` (the ``meta`` and
``property`` identifiers of ``new.target`` / ``import.meta`` span their own tokens, as in esprima,
instead of the whole meta property) and added the ``modern_export_default_specifiers``,
``modern_reexport_default_and_string_names`` and ``modern_namespace_export_default`` snippets (36
new digests; ``default`` / string module export names parse completely). F02-1 (F02 §6.2)
re-recorded exactly the 763 digests that build an IR: static property names moved from
``identifiers`` to the new ``property_names`` table (name -> count) and every IR carries that
field; the parse results and every other IR field were verified unchanged against the previous
implementation, and the old identifier names equal the union of both new tables. Digests
depend on the parser environment (Python minor, Unicode database, esprima/Tree-sitter grammar and
pydantic versions), so the strict golden
comparison runs only where the recorded environment matches; the environment-independent
oracle tests below always run. Regenerate goldens only from a reviewed reference
implementation with ``python tests/test_parser/test_wpk_parse_equivalence.py --write-golden``.
"""

from __future__ import annotations

import bisect
import copy
import dataclasses
import hashlib
import importlib.metadata
import json
import re
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from bundleInspector.core.admission_dimensions import capture_ast_node_count
from bundleInspector.core.ir_cache_runtime import _known_builder
from bundleInspector.core.parse_cache_runtime import _known_parser
from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.ir_builder import IRBuilder, build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.parser.js_string_codec import (
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    attach_ast_source_coordinate_metadata,
)

GOLDEN_PATH = (
    Path(__file__).resolve().parents[1] / "fixtures" / "wpk_parse_equivalence" / "golden.json"
)
GOLDEN_SCHEMA = 1
ENVIRONMENT_PACKAGES = (
    "esprima",
    "tree-sitter",
    "tree-sitter-javascript",
    "tree-sitter-typescript",
    "regex",
    "pydantic",
    "pydantic-core",
)

# ---------------------------------------------------------------------------------------------
# Canonical, alias-aware encoding
# ---------------------------------------------------------------------------------------------


class _Close:
    __slots__ = ("token",)

    def __init__(self, token: bytes) -> None:
        self.token = token


_CLOSE_DICT = _Close(b"}")
_CLOSE_LIST = _Close(b"]")
_CLOSE_TUPLE = _Close(b")")
_CLOSE_OBJECT = _Close(b">")


def _type_token(value_type: type) -> bytes:
    return f"{value_type.__module__}.{value_type.__qualname__}".encode("utf-8", "surrogatepass")


def canonical_encode(value: object, emit: Callable[[bytes], object]) -> None:
    """Stream a canonical encoding of ``value`` into ``emit``.

    Exact built-in types have compact tags; subclasses and other objects carry their qualified
    type name. Mutable containers and objects are encoded once; a repeated occurrence of the
    same object is encoded as a back-reference, so aliasing differences change the digest.
    Immutable str/tuple/scalar values are never treated as aliases. Iterative, so arbitrarily
    deep ASTs cannot raise RecursionError here.
    """

    seen: dict[int, int] = {}
    stack: list[object] = [value]
    pop = stack.pop
    push = stack.append
    while stack:
        item = pop()
        item_type = type(item)
        if item_type is str:
            data = item.encode("utf-8", "surrogatepass")
            emit(b"S%d:" % len(data))
            emit(data)
            continue
        if item_type is _Close:
            emit(item.token)
            continue
        if item_type is dict or item_type is list:
            identity = id(item)
            reference = seen.get(identity)
            if reference is not None:
                emit(b"R%d;" % reference)
                continue
            seen[identity] = len(seen)
            if item_type is dict:
                emit(b"D%d{" % len(item))
                push(_CLOSE_DICT)
                for key, entry in reversed(item.items()):
                    push(entry)
                    push(key)
            else:
                emit(b"L%d[" % len(item))
                push(_CLOSE_LIST)
                for entry in reversed(item):
                    push(entry)
            continue
        if item_type is int:
            emit(b"I%d;" % item)
            continue
        if item is None:
            emit(b"N;")
            continue
        if item_type is bool:
            emit(b"B1;" if item else b"B0;")
            continue
        if item_type is float:
            emit(b"F" + repr(item).encode("ascii") + b";")
            continue
        if item_type is tuple:
            emit(b"T%d(" % len(item))
            push(_CLOSE_TUPLE)
            for entry in reversed(item):
                push(entry)
            continue
        if item_type is bytes:
            emit(b"Y%d:" % len(item))
            emit(item)
            continue
        _encode_object(item, emit, seen, push)


def _encode_object(
    item: object,
    emit: Callable[[bytes], object],
    seen: dict[int, int],
    push: Callable[[object], None],
) -> None:
    item_type = type(item)
    if isinstance(item, BaseException):
        emit(b"!" + _type_token(item_type) + b":")
        push(str(item))
        return
    if isinstance(item, (str, int, float)):
        # bool and subclasses of str/int/float (e.g. enums) keep their exact type identity.
        emit(b"X" + _type_token(item_type) + b":" + repr(item).encode("utf-8", "surrogatepass"))
        return
    identity = id(item)
    reference = seen.get(identity)
    if reference is not None:
        emit(b"R%d;" % reference)
        return
    seen[identity] = len(seen)
    if isinstance(item, BaseModel):
        emit(b"M" + _type_token(item_type) + b"<")
        entries = list(vars(item).items())
        push(_CLOSE_OBJECT)
        for name, value in reversed(entries):
            push(value)
            push(name)
        push(item.__pydantic_extra__)
        push(tuple(sorted(item.model_fields_set)))
        return
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        emit(b"C" + _type_token(item_type) + b"<")
        names = [field.name for field in dataclasses.fields(item)]
        entries = [(name, getattr(item, name)) for name in names]
        extra = getattr(item, "__dict__", {})
        entries.extend((name, value) for name, value in extra.items() if name not in names)
        push(_CLOSE_OBJECT)
        for name, value in reversed(entries):
            push(value)
            push(name)
        return
    if isinstance(item, (set, frozenset)):
        emit(b"Z" + _type_token(item_type) + b"<")
        push(_CLOSE_OBJECT)
        push(tuple(sorted(repr(entry) for entry in item)))
        return
    if isinstance(item, (dict, list, tuple)):
        emit(b"O" + _type_token(item_type) + b"<")
        push(_CLOSE_OBJECT)
        push(dict(item) if isinstance(item, dict) else list(item))
        return
    emit(b"O" + _type_token(item_type) + b":" + repr(item).encode("utf-8", "surrogatepass"))


def canonical_digest(value: object) -> str:
    digest = hashlib.sha256()
    canonical_encode(value, digest.update)
    return digest.hexdigest()


def canonical_dump(value: object, path: Path) -> None:
    """Write one escaped token per line (for diffing two mismatching outputs)."""

    with path.open("wb") as handle:
        canonical_encode(value, lambda token: handle.write(repr(token)[2:-1].encode() + b"\n"))


# ---------------------------------------------------------------------------------------------
# Variants (one entry point each) and their outputs
# ---------------------------------------------------------------------------------------------

IR_DEFAULT: tuple[tuple[str, dict[str, bool]], ...] = (("ir", {}),)
IR_EXTENDED: tuple[tuple[str, dict[str, bool]], ...] = (
    ("ir", {}),
    ("ir:no_strings", {"extract_strings": False}),
    ("ir:no_calls", {"extract_calls": False}),
    ("ir:no_imports", {"extract_imports": False}),
    ("ir:no_call_graph", {"build_call_graph": False}),
    (
        "ir:none",
        {
            "extract_strings": False,
            "extract_calls": False,
            "extract_imports": False,
            "build_call_graph": False,
        },
    ),
)

VARIANTS: tuple[str, ...] = (
    "parse:default",
    "parse:no_partial",
    "parse:intolerant",
    "parse:intolerant_no_partial",
    "parse:hint:javascript",
    "parse:hint:jsx",
    "parse:hint:typescript",
    "parse:hint:tsx",
    "tree_sitter:auto",
    "legacy:esprima",
    "legacy:regex",
    "import_assertions",
)


def legacy_esprima_chain(source: str) -> Any:
    """Run the complete legacy esprima chain: complete parse, else its recovery chain.

    The equivalence harness substitutes the single-method chain of the pre-WP-K reference
    implementation when it generates golden digests from that implementation.
    """

    parser = JSParser()
    result, error = parser._parse_esprima_complete(source)
    return result if result is not None else parser._parse_esprima_recovery(source, error)


def _call_variant(source: str, variant: str) -> Any:
    if variant == "parse:default":
        return parse_js(source)
    if variant == "parse:no_partial":
        return parse_js(source, partial_on_error=False)
    if variant == "parse:intolerant":
        return parse_js(source, tolerant=False)
    if variant == "parse:intolerant_no_partial":
        return parse_js(source, tolerant=False, partial_on_error=False)
    if variant.startswith("parse:hint:"):
        return parse_js(source, language_hint=variant.removeprefix("parse:hint:"))
    if variant == "tree_sitter:auto":
        return tree_sitter_backend.parse_tree_sitter(source)
    if variant == "legacy:esprima":
        return legacy_esprima_chain(source)
    if variant == "legacy:regex":
        return JSParser()._parse_regex_fallback(source)
    if variant == "import_assertions":
        return tree_sitter_backend._normalize_import_assertions(source)
    raise ValueError(f"unknown WP-K variant {variant!r}")


def run_variant(source: str, variant: str) -> dict[str, Any]:
    """Return every observable output of one variant (result, raised error, built IRs)."""

    output: dict[str, Any] = {"variant": variant}
    try:
        result = _call_variant(source, variant)
    except Exception as exc:
        output["result"] = exc
        return output
    output["result"] = result
    ast = getattr(result, "ast", None)
    if type(ast) is dict:
        flag_sets = IR_EXTENDED if variant == "parse:default" else IR_DEFAULT
        built: list[Any] = []
        for name, flags in flag_sets:
            try:
                built.append((name, build_ir(ast, "fixture.js", "fixture-hash", **flags)))
            except Exception as exc:
                built.append((name, exc))
        output["ir"] = built
    return output


def variant_digest(source: str, variant: str) -> str:
    return canonical_digest(run_variant(source, variant))


def parser_environment() -> dict[str, Any]:
    packages = {}
    for name in ENVIRONMENT_PACKAGES:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = "unavailable"
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "unicodedata": unicodedata.unidata_version,
        "packages": packages,
    }


# ---------------------------------------------------------------------------------------------
# Self-contained source corpus
# ---------------------------------------------------------------------------------------------

SNIPPETS: dict[str, str] = {
    # Legacy-complete ES5 (esprima wins without any structural parse).
    "es5_basic": (
        'var a = 1; function f(x) { if (x) { return fetch("/api/a?x=" + x); } return null; }'
    ),
    "es5_statements": (
        "outer: for (var i = 0; i < 3; i++) { inner: while (i) { if (i > 1) break outer; "
        "continue inner; } do { i--; } while (i > 5); for (var k in obj) { use(k); } }\n"
        "switch (mode) { case 1: one(); break; case 'b': two(); default: three(); }\n"
        "try { risky(); } catch (e) { report(e); } finally { done(); }\n"
        "with (scope) { value = 1; } debugger; throw new Error('x');"
    ),
    "es5_literals": (
        "var r = /a[b/]c\\/d/gim; var n = [0x1F, 1e3, .5, 0777, 1.5e-7, 0]; "
        "var s = '\\u0041\\x42\\n\\t\\'q\\\\'; var t = \"line\\\ncontinued\"; var u = null, v = true;"
    ),
    "es5_guards": (
        "function view(user) { if (!user.isAdmin) { return; } loadAdmin(); }\n"
        'function del(u) { if (u.role !== "admin") throw new Error("no"); removeAll(); }\n'
        'var page = user.role === "admin" ? adminPage() : userPage();\n'
        'flags.beta && enableBeta(); if (perms.indexOf("write") >= 0) { save(); }'
    ),
    "es5_object_accessors": (
        "var o = { get x() { return 1; }, set x(v) { this._x = v; }, run: function (a) { return a; }, "
        "'quoted-key': 2, 3: 'num', nested: { deep: function () { return fetch('/api/n'); } } };"
    ),
    "es5_webpack_jsonp": (
        '(window.webpackJsonp = window.webpackJsonp || []).push([[1], { 12: function (e, t, n) { '
        '"use strict"; n.d(t, "a", function () { return r; }); var r = function () { '
        'return n.e(3).then(n.bind(null, 99)); }; } }]);'
    ),
    "es5_crlf": "var a = 1;\r\nfunction g() {\r\n  return fetch('/api/crlf');\r\n}\r\n",
    # ES2015+ forms esprima still parses (script or module goal).
    "es6_module": (
        'import d, {x as y, z} from "pkg"; import * as ns from "ns"; import "side-effect";\n'
        "export default function () { return y(z); }\nexport const k = 1, j = 2;\n"
        'export {y as w}; export * from "all"; export function ef() {} export class EC {}'
    ),
    "es6_classes": (
        "class A extends B { constructor() { super(); this.v = 1; } static m() { return 2; } "
        "get g() { return this.v; } set s(v) { this.v = v; } *gen() { yield 1; yield* other(); } "
        "['computed' + k]() {} }\nconst E = class Named {}; new A().m();"
    ),
    "es6_templates": (
        "const u = `/api/${id}/items?q=${encodeURIComponent(q)}`; tag`a${b}c${d}`;\n"
        "String.raw`\\n${x}`; window.String.raw`raw`; const plain = `no-subst`; const e = ``;"
    ),
    "es6_destructuring": (
        "const {a, b: {c = 1}, ...rest} = obj; const [x, , y = 2, ...zs] = arr;\n"
        "function f({p, q: [r]}, [s] = [], ...t) { return [p, r, s, t]; }\n"
        "for (const [k, v] of Object.entries(m)) { use(k, v); } ({a, b} = c); [a, b] = [b, a];"
    ),
    "es6_arrows_generators": (
        "const id = x => x; const add = (a, b) => { return a + b; }; const obj = () => ({k: 1});\n"
        "function* g() { const v = yield 1; yield* [v]; }\n"
        "async function af(u) { const r = await fetch(u); return r.json(); }\n"
        "const aa = async (x) => await x; label: { break label; }"
    ),
    "es6_dynamic_import": (
        'import("./chunk.js").then(m => m.default); import(`./static.js`); import(name);'
    ),
    "es6_operators": (
        "x = a ** 2; y = b >>> 1; z = c instanceof D; w = 'k' in o; v = typeof q; delete o.p; "
        "void 0; u = !a; t = ~b; s = -c; r = +d; ++i; i--; q = (1, 2, 3); p += 1; o -= 2; "
        "n *= 3; m /= 4; l %= 5; k <<= 1; j >>= 1; h >>>= 1; g &= 1; f |= 1; e ^= 1; d **= 2;"
    ),
    # Modern syntax that esprima rejects (structural backend decides the result).
    "modern_optional_chaining": (
        "const v = a?.b?.[c]?.(d) ?? e; x ||= 1; y &&= 2; z ??= 3; const t = cond ?.5 : 1;"
    ),
    "modern_class_members": (
        "class C { #p = 1; static s = 2; q; static { init(); } #m() { return this.#p; } "
        "get #g() { return 1; } static async *ag() {} accessor_like = () => this.#p; }\n"
        "const inst = new C(); #p in inst;"
    ),
    "modern_numbers": (
        "const n = 1_000_000n + 0xFFn; const f = 1_0.5e1_0; const o = 0o17; const b = 0b101; "
        "const big = 1e400; const legacy = 08; const tiny = .1e-1; const zero = 0n;"
    ),
    "modern_import_attributes": (
        'import data from "./x.json" with { type: "json" };\n'
        'import cfg from "./c.json" assert { type: "json" };\n'
        'export { a } from "./m.js" with { type: "json" };\n'
        'import "./plain.js" assert\n{}'
    ),
    "modern_top_level_await": 'const r = await fetch("/api/tla"); export { r };',
    "modern_await_projection": (
        "async function f() { return await (g)(); }\n"
        "function h() { var await = 1; return await; }\n"
        "const k = async () => { await (load)(1); };\n"
        "class M { async m() { return await (x)(); } n() { return 1; } }"
    ),
    "modern_await_identifier_script": "function plain() { var await = 2; return await + 1; }",
    "modern_using": "{ using res = open(); await using conn = connect(); }",
    "modern_regex_flags": "const y = /(?<year>\\d{4})/dgimsuy; const v = /[\\p{L}--\\p{N}]/v;",
    "modern_meta": (
        "function F() { if (!new.target) throw new TypeError(); } "
        'const w = new Worker(new URL("./w.js", import.meta.url));'
    ),
    # FIX-RX2 item 6 (R3-01): `default` and string module export names (Rollup/Vite/esbuild
    # chunk tails, component barrels, ES2022 arbitrary module namespace names).
    "modern_export_default_specifiers": (
        'import{default as x}from"./x.js";const m=x(1),n=2;'
        'export{n as a,m as default};export{default as Foo}from"./Foo.js";'
    ),
    "modern_reexport_default_and_string_names": (
        'export{default}from"./d.js";import{"a-b" as y}from"./y.js";'
        'export{y as "c-d"};export*as"ns-x"from"./f.js";'
    ),
    "modern_namespace_export_default": 'export*as default from"./e.js";',
    "modern_hashbang": "#!/usr/bin/env node\nconsole.log(process.argv);",
    "modern_labels": (
        "\\u006Fut: for (;;) { continue o\\u{75}t; }\n\ubc14\uae65: while (run) { break \ubc14\uae65; }\n"
        "\\u0030x: {}\nx\\u{110000}: {}"
    ),
    "modern_html_comments": "x = 1; <!-- html comment\n--> also a comment\ny = 2;",
    "modern_object_methods": (
        "const o = { async *gen() { yield 1; }, get [k]() { return 1; }, set v(x) {}, "
        "async m() { await n(); }, ...spread, short, [computed]: 1, 'str': 2, 3: 4 };"
    ),
    "modern_for_await": "async function f(xs) { for await (const x of xs) { await consume(x); } }",
    "modern_optional_call_fetch": 'window.fetch?.("/api/opt"); api?.post?.("/api/v2/x", body);',
    # JSX / TSX.
    "jsx_basic": (
        'const el = <div className="a" onClick={h} {...props}><span>{text}</span>&amp;'
        "<br/>{/* comment */}{}</div>;"
    ),
    "jsx_security": (
        "const a = <div dangerouslySetInnerHTML={{__html: html}} />;\n"
        'const b = <a href={url} target="_blank">x</a>;\n'
        'const c = <iframe srcdoc={doc} src="literal" onLoad={cb}/>;\n'
        "const d = <Comp href={x}/>; const e = <my-el src={s}/>;\n"
        "const f = <div dangerouslySetInnerHTML={markup}></div>;"
    ),
    "jsx_fragment_names": '<><Foo.Bar x:y="1" data-x={v}/><svg:rect xlink:href={h}/></>;',
    "tsx_generic_arrow": "const f = <T,>(x: T) => <div>{x as any}</div>;",
    # TypeScript.
    "ts_types": (
        "interface I { a: string; b?: number; [k: string]: unknown }\n"
        "type T = A | (B & C) | `tpl-${string}` | keyof I | I['a'] | readonly string[];\n"
        "let x: Array<string> = []; let fn: (a: number) => void;\n"
        "function f<T extends object = {}>(a: T, b?: number, ...c: string[]): asserts a is T {}"
    ),
    "ts_declarations": (
        'enum E { A = 1, B, C = "c" } const enum CE { X }\n'
        "namespace N { export const v = 1; } module M2 { }\n"
        'declare module "m" { export function f(): void; }\n'
        "abstract class K<T> implements I { abstract m(): void; private p: number = 1; "
        "protected static readonly r = 2; constructor(public q: string, private z?: T) { super(); } "
        "override o(): void {} }"
    ),
    "ts_expressions": (
        "const a = b as unknown as string; const c = d!; const e = <string>f;\n"
        "const g = h satisfies I; const j = k<number>; const l = m!.n!.o;\n"
        "fetch(url as string, { method: 'POST' } as RequestInit);"
    ),
    "ts_decorators": (
        '@Component({selector: "x", template: "<p></p>"}) export class C { '
        '@Input() v: string; @HostListener("click", ["$event"]) onClick(e) {} '
        "constructor(@Inject(TOKEN) private t: T) {} }"
    ),
    "ts_type_only_modules": (
        'import type { A } from "./a"; import { type B, C } from "./b";\n'
        'export type { D } from "./d"; export type E = string; export { type F, G };\n'
        'import def, * as all from "./all";'
    ),
    "ts_overloads_ambient": (
        "declare const x: number; declare function f(a: string): void;\n"
        "function g(a: string): void; function g(a: any) { return a; }\n"
        "declare global { interface Window { api: unknown } }"
    ),
    "ts_generics_calls": (
        "const r = http.get<User[]>(`/api/users/${id}`); const m = new Map<string, number>();\n"
        "function id<T>(v: T): T { return v; } const q = id<string>('x');"
    ),
    # Syntax recovery, missing nodes and lexical fallbacks.
    "error_missing_operand": 'const x = ; fetch("/api/recovered")',
    "error_missing_paren": "function f(a { return a; }",
    "error_garbage": '@@@ ### $$$ fetch("/x") %%% "tail"',
    "error_unterminated_string": 'var s = "abc\nfetch("/y")',
    "error_unterminated_template": "var t = `abc ${x",
    "error_unterminated_regex": "var r = /abc",
    "error_unbalanced": "function f() { if (x) { return 1; }",
    "error_blank_line_chunks": 'var a = 1;\n\nvar b = ;\n\nfetch("/api/p");\n\nvar c = a?.b;',
    "error_crlf_chunks": 'var a = 1;\r\n\r\nvar b = ;\r\n\r\nfetch("/api/crlf");',
    "error_cr_chunks": 'var a = 1;\r\rvar b = ;\r\rfetch("/api/cr");',
    "error_regex_fallback_json": (
        "@@@ var s = '{\"url\": \"/api/json\", \"k\": [\"/v1/x\"]}'; var d = \"x\"; "
        "// \"comment\"\n/* 'block' */ var t = `tpl`; var u = `dyn${v}`;"
    ),
    # Coordinates and encodings.
    "pos_cr_only": 'const x = 1;\r\rfetch("/api/cr");',
    "pos_mixed_terminators": "a();\r\nb();\rc();\nd();\u2028e();\u2029f();",
    "pos_non_ascii": (
        'const \ud55c = "\ud55c\uad6d\uc5b4\U0001f642"; fetch("/api/\u00e9"); const \U00010400$ = `\U0001f600${\ud55c}`;'
    ),
    "pos_template_multiline": "const t = `line1\r\nline2\u2028line3 ${a}\nline4`;",
    "pos_bom_tabs": "\ufeffvar\ta\t=\t'tab';\vvar b = 2;\fvar c = 3;",
    "strings_escapes": (
        "var a = '\\uD83D\\uDE00'; var b = '\\uD800'; var c = '\\uDC00\\uD800'; "
        "var d = '\\u{1F600}'; var e = '\\0'; var f = '\\x41\\u0042\\u{43}';"
    ),
    "strings_invalid_escapes": "var a = '\\u{110000}'; var b = '\\x4'; var c = '\\8'; var d = '\\u12';",
    "template_invalid_escapes": "tag`\\unicode and \\u{` ; tag`\\xZ${a}\\u{110000}`;",
    # Structure-heavy and degenerate inputs.
    # Nesting sizes stay far from the interpreter recursion limit in every calling context:
    # esprima always overflows on the first two (recovery path), never on the last two, and
    # the structural projection reaches its explicit depth cap only on the parentheses.
    "deep_parentheses": "(" * 260 + "x" + ")" * 260 + ";",
    "deep_blocks": "{" * 320 + 'fetch("/api/deep");' + "}" * 320,
    "deep_member_chain": "a" + ".b" * 150 + "();",
    "deep_binary_chain": "x = " + " + ".join(["'p'"] * 150) + ";",
    "empty": "",
    "whitespace_only": "  \n\t \r\n ",
    "comments_only": "// line\n/* block */\n/** doc */",
    "ir_call_graph": (
        "function a() { b(); } function b() { c(); } const c = () => a();\n"
        "const o = { m() { a(); }, n: function () { b(); }, p: () => c() };\n"
        "class K { q() { b(); } static r() { o.m(); } }"
    ),
    "ir_calls_members": (
        'a[b](); a["c"](); a.b.c.d(); (0, o.default)(); new X(1); x?.y(); f()(); '
        "obj.method.call(t, 1); arr.map(v => v * 2).filter(Boolean);"
    ),
    "ir_identifier_occurrences": "var " + ", ".join(f"v{i}" for i in range(120)) + "; " + "v1;" * 120,
}


def golden_cases() -> list[tuple[str, str]]:
    return [(name, variant) for name in SNIPPETS for variant in VARIANTS]


def _load_golden() -> dict[str, Any]:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def write_golden() -> None:
    digests = {f"{name}|{variant}": variant_digest(SNIPPETS[name], variant) for name, variant in golden_cases()}
    GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN_PATH.write_text(
        json.dumps(
            {
                "schema": GOLDEN_SCHEMA,
                "environment": parser_environment(),
                "digests": digests,
            },
            indent=1,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------------------------

# Snippets whose unhinted parse is decided by the structural backend (complete and partial,
# JavaScript/TypeScript/TSX grammars, recovery, decode gaps and the depth cap).
UNHINTED_STRUCTURAL_SNIPPETS = (
    "modern_optional_chaining",
    "modern_class_members",
    "modern_import_attributes",
    "modern_labels",
    "modern_reexport_default_and_string_names",
    "modern_namespace_export_default",
    "jsx_security",
    "tsx_generic_arrow",
    "ts_types",
    "ts_expressions",
    "error_missing_operand",
    "error_regex_fallback_json",
    "template_invalid_escapes",
    "deep_parentheses",
)
# A language hint always selects the structural backend; these add coordinate-heavy inputs
# whose unhinted parse is complete in esprima.
HINTED_STRUCTURAL_SNIPPETS = (
    *UNHINTED_STRUCTURAL_SNIPPETS,
    "modern_await_projection",
    "modern_export_default_specifiers",
    "error_blank_line_chunks",
    "pos_mixed_terminators",
    "pos_non_ascii",
    "pos_template_multiline",
)

_JS_LINE_TERMINATOR = re.compile("\\r\\n|[\\r\\n\\u2028\\u2029]")


@pytest.fixture(autouse=True)
def _default_parser_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)


def test_canonical_digest_detects_order_alias_and_type_drift() -> None:
    shared = {"k": 1}

    def sample(**overrides: Any) -> dict[str, Any]:
        value: dict[str, Any] = {"a": [shared, {"k": 1}], "b": (1, 2)}
        value.update(overrides)
        return value

    reference = canonical_digest(sample())
    assert canonical_digest(sample()) == reference
    assert canonical_digest({"b": (1, 2), "a": [shared, {"k": 1}]}) != reference
    assert canonical_digest(sample(a=[shared, shared])) != reference
    assert canonical_digest(sample(b=[1, 2])) != reference
    assert canonical_digest(sample(a=[shared, {"k": 1.0}])) != reference
    assert canonical_digest(sample(a=[shared, {"k": True}])) != reference
    assert canonical_digest(ValueError("x")) != canonical_digest(TypeError("x"))
    assert canonical_digest("\u00e9") != canonical_digest("e\u0301")


def test_golden_covers_every_snippet_and_variant() -> None:
    golden = _load_golden()
    assert golden["schema"] == GOLDEN_SCHEMA
    assert set(golden["digests"]) == {f"{name}|{variant}" for name, variant in golden_cases()}


@pytest.mark.parametrize("name", sorted(SNIPPETS))
def test_parse_and_ir_outputs_match_pre_optimization_reference(name: str) -> None:
    golden = _load_golden()
    recorded = golden["environment"]
    current = parser_environment()
    if recorded != current:
        pytest.skip(
            "golden digests were recorded for parser environment "
            f"{recorded}; current environment is {current}"
        )
    source = SNIPPETS[name]
    mismatches = [
        variant
        for variant in VARIANTS
        if variant_digest(source, variant) != golden["digests"][f"{name}|{variant}"]
    ]
    assert mismatches == []


def _reference_unhinted_parse(
    source: str,
    *,
    tolerant: bool,
    partial_on_error: bool,
) -> Any:
    """Pre-WP-K unhinted decision: eager legacy chain, then one structural parse, then a seal."""

    parser = JSParser(tolerant=tolerant, partial_on_error=partial_on_error)
    result, error = parser._parse_esprima_complete(source)
    legacy = result if result is not None else parser._parse_esprima_recovery(source, error)

    def sealed(selected: Any) -> Any:
        if selected.ast is not None:
            attach_ast_source_coordinate_metadata(selected.ast, source, "unicode_code_point")
        return selected

    if legacy.completeness == "complete":
        return sealed(legacy)
    structural = tree_sitter_backend.parse_tree_sitter(source)
    if (
        structural is not None
        and structural.success
        and (
            not structural.partial
            or legacy.parser_used == "regex"
            or not legacy.success
        )
    ):
        return sealed(parser._tree_sitter_result(structural))
    return sealed(legacy)


@pytest.mark.parametrize(
    ("tolerant", "partial_on_error"),
    [(True, True), (True, False), (False, True), (False, False)],
)
def test_unhinted_parse_matches_the_eager_reference_decision(
    tolerant: bool,
    partial_on_error: bool,
) -> None:
    mismatches = [
        name
        for name, source in SNIPPETS.items()
        if canonical_digest(
            parse_js(source, tolerant=tolerant, partial_on_error=partial_on_error)
        )
        != canonical_digest(
            _reference_unhinted_parse(
                source, tolerant=tolerant, partial_on_error=partial_on_error
            )
        )
    ]
    assert mismatches == []


@pytest.mark.parametrize("hint", [None, *tree_sitter_backend.SUPPORTED_LANGUAGE_HINTS])
def test_tree_sitter_results_are_returned_with_their_final_seal(hint: Any) -> None:
    for name in UNHINTED_STRUCTURAL_SNIPPETS if hint is None else HINTED_STRUCTURAL_SNIPPETS:
        source = SNIPPETS[name]
        with capture_ast_node_count() as capture:
            result = parse_js(source, language_hint=hint)
            sealed_count = capture.for_ast(result.ast)
        assert result.ast is not None, name
        assert result.parser_used.startswith("tree-sitter-"), name
        resealed = copy.deepcopy(result.ast)
        attach_ast_source_coordinate_metadata(resealed, source, "unicode_code_point")
        assert canonical_digest(resealed) == canonical_digest(result.ast), name
        assert result.ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY), name
        assert sealed_count is not None, name
        assert sealed_count.structural_digest == result.ast[AST_STRUCTURAL_SHA256_METADATA_KEY]


def _iter_with_parent(ast: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    found: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    stack: list[tuple[Any, dict[str, Any] | None]] = [(ast, None)]
    while stack:
        node, parent = stack.pop()
        if isinstance(node, list):
            stack.extend((item, parent) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        if "type" in node:
            found.append((node, parent))
            parent_for_children: dict[str, Any] | None = node
        else:
            parent_for_children = parent
        stack.extend(
            (value, parent_for_children)
            for key, value in node.items()
            if key not in {"loc", "range"} and isinstance(value, (dict, list))
        )
    return found


def _oracle_position(line_starts: list[int], offset: int) -> dict[str, int]:
    row = bisect.bisect_right(line_starts, offset) - 1
    return {"line": row + 1, "column": offset - line_starts[row]}


@pytest.mark.parametrize("hint", tree_sitter_backend.SUPPORTED_LANGUAGE_HINTS)
def test_structural_coordinates_match_an_independent_source_oracle(hint: Any) -> None:
    checked = 0
    for name, source in SNIPPETS.items():
        result = parse_js(source, language_hint=hint)
        if result.ast is None or not result.parser_used.startswith("tree-sitter-"):
            continue
        line_starts = [0, *(match.end() for match in _JS_LINE_TERMINATOR.finditer(source))]
        for node, parent in _iter_with_parent(result.ast):
            source_range = node.get("range")
            if not isinstance(source_range, list):
                continue
            start, end = source_range
            assert 0 <= start <= end <= len(source), (name, node["type"])
            assert node["loc"] == {
                "start": _oracle_position(line_starts, start),
                "end": _oracle_position(line_starts, end),
            }, (
                name,
                node["type"],
            )
            text = source[start:end]
            if node.get("synthetic"):
                continue
            if node["type"] == "Literal" and isinstance(node.get("raw"), str):
                assert text == node["raw"], (name, text)
            elif (
                node["type"] == "Identifier"
                and "\\" not in text
                and (parent is None or parent.get("type") != "MetaProperty")
            ):
                assert text == node["name"], (name, text)
            checked += 1
    assert checked > 1000


def test_parser_and_ir_builder_keep_the_cache_runtime_identity_contract() -> None:
    parser = JSParser()
    builder = IRBuilder()
    for name in ("es5_guards", "modern_optional_chaining", "jsx_security", "deep_blocks"):
        for hint in (None, "tsx"):
            parsed = parser.parse(SNIPPETS[name], language_hint=hint)
            assert parsed.ast is not None
            builder.build(parsed.ast, "fixture.js", "fixture-hash")
            assert _known_builder(builder), (name, hint)
    assert _known_parser(parser)
    assert builder._visit_depth == 0


if __name__ == "__main__":
    if sys.argv[1:] != ["--write-golden"]:
        raise SystemExit("usage: python test_wpk_parse_equivalence.py --write-golden")
    write_golden()
