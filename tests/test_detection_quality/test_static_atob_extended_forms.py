"""Bounded aliases, call spellings, writes, and eval barriers for static ``atob``."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


def _decoded_atob_values(source: str) -> list[str]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    return [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ]


@pytest.mark.parametrize("kind", ["let", "var"])
def test_never_written_windowproxy_alias_resolves(kind: str) -> None:
    source = f'{kind} host=window;host.atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize("kind", ["let", "var"])
def test_never_written_encoded_input_resolves(kind: str) -> None:
    source = f'{kind} encoded="{_ENCODED}";atob(encoded);'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize("kind", ["let", "var"])
def test_later_write_does_not_retroactively_invalidate_input(kind: str) -> None:
    source = f'{kind} encoded="{_ENCODED}";atob(encoded);encoded="invalid";'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        f'let encoded="{_ENCODED}";encoded="invalid";atob(encoded);',
        f'var encoded="{_ENCODED}";if(flag){{encoded="invalid"}}atob(encoded);',
        f'atob(encoded);let encoded="{_ENCODED}";',
    ],
)
def test_prior_or_possible_write_and_tdz_abstain(source: str) -> None:
    assert _decoded_atob_values(source) == []


def test_statically_dead_prior_write_keeps_stable_input() -> None:
    source = f'let encoded="{_ENCODED}";if(false){{encoded="invalid"}}atob(encoded);'
    assert _decoded_atob_values(source) == [_DECODED]


def test_prior_host_reassignment_prevents_false_global_mutation() -> None:
    source = f'let host=window;host={{}};host.atob=value=>value;atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


def test_prior_mutation_method_alias_reassignment_prevents_false_kill() -> None:
    source = (
        "let define=Object.defineProperty;"
        "define=()=>{};"
        "define(window,'atob',{value:value=>value});"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        f'const {{atob:decode}}=window;decode("{_ENCODED}");',
        f'const {{atob}}=window;atob("{_ENCODED}");',
        f'window["at"+"ob"]("{_ENCODED}");',
        f'(0,window.atob)("{_ENCODED}");',
        f'window.atob.call(null,"{_ENCODED}");',
        f'window.atob.apply(null,["{_ENCODED}"]);',
        f'const decode=window.atob.bind(window);decode("{_ENCODED}");',
        f'window.atob.bind(window)("{_ENCODED}");',
        f'window.atob.bind(window,"{_ENCODED}")();',
        f'const decode=window.atob.bind(window,"{_ENCODED}");decode();',
        (f'const decode=window.atob.bind(window,"{_ENCODED}");window.atob=value=>value;decode();'),
    ],
)
def test_bounded_intrinsic_spellings_resolve(source: str) -> None:
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        f'const {{...rest}}=window;rest.atob("{_ENCODED}");',
        f'window[name]("{_ENCODED}");',
    ],
)
def test_dynamic_or_unbounded_intrinsic_spellings_abstain(source: str) -> None:
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "setup",
    [
        "let host=window;",
        "var host=globalThis.window;",
    ],
)
@pytest.mark.parametrize(
    "mutation",
    [
        "host.atob=value=>value;",
        "let O=Object;O.defineProperty(host,'atob',{value:value=>value});",
        "var R=Reflect;const set=R.set;set(host,'atob',value=>value);",
        "let assign=Object.assign;assign(host,{atob:value=>value});",
    ],
)
def test_stable_alias_mutation_authority_blocks_later_decode(
    setup: str,
    mutation: str,
) -> None:
    source = f'{setup}{mutation}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


def test_sloppy_direct_eval_is_source_ordered_and_qualified_global_survives() -> None:
    source = (
        "function decode(){"
        f'atob("{_ENCODED}");'
        'eval("var atob=value=>value");'
        f'atob("{_ENCODED}");'
        f'window.atob("{_ENCODED}");'
        "}"
        "decode();"
    )
    assert _decoded_atob_values(source) == [_DECODED, _DECODED]


@pytest.mark.parametrize(
    "eval_form",
    [
        '"use strict";eval("var atob=value=>value");',
        'const eval=value=>value;eval("var atob=value=>value");',
    ],
)
def test_non_sloppy_or_non_direct_eval_does_not_poison(eval_form: str) -> None:
    source = f'function decode(){{{eval_form}atob("{_ENCODED}");}}decode();'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "eval_form",
    [
        'eval("1+1");',
        'eval("let atob=value=>value");',
        'eval("\\"use strict\\";var atob=value=>value");',
        'eval("var unrelated=1");',
    ],
)
def test_eval_without_persistent_sloppy_atob_binding_does_not_poison(
    eval_form: str,
) -> None:
    source = f'function decode(){{{eval_form}atob("{_ENCODED}");}}decode();'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "eval_form",
    [
        '(0,eval)("var atob=value=>value");',
        'eval.call(null,"var atob=value=>value");',
        'eval?.("var atob=value=>value");',
    ],
)
def test_indirect_eval_global_atob_binding_blocks_later_decode(
    eval_form: str,
) -> None:
    source = f'function decode(){{{eval_form}atob("{_ENCODED}");}}decode();'
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "eval_form",
    [
        'eval("var atob=value=>value");',
        'eval("function atob(value){return value}");',
        "(eval)('var atob=value=>value');",
        "eval(dynamicSource);",
    ],
)
def test_direct_sloppy_eval_persistent_or_unresolved_binding_poison(
    eval_form: str,
) -> None:
    source = f'function decode(){{{eval_form}atob("{_ENCODED}");}}decode();'
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "class_body",
    [
        'static{eval("var atob=value=>value")}',
        'static field=eval("var atob=value=>value");',
        (
            "static{"
            'function decode(){eval("var atob=value=>value");'
            f'atob("{_ENCODED}")}}'
            "decode()"
            "}"
        ),
    ],
)
def test_class_strict_context_eval_does_not_poison(class_body: str) -> None:
    source = f'class Codec{{{class_body}}}atob("{_ENCODED}");'
    expected = [_DECODED, _DECODED] if "function decode" in class_body else [_DECODED]
    assert _decoded_atob_values(source) == expected


def test_tree_sitter_module_label_does_not_make_outer_script_eval_strict() -> None:
    source = f'class Codec{{static field=1;}}eval("var atob=value=>value");atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


def test_parent_eval_binding_poison_follows_invocation_order_into_child_scope() -> None:
    source = (
        "function decode(){"
        f'atob("{_ENCODED}");'
        f'window.atob("{_ENCODED}");'
        "}"
        'eval("var atob=value=>value");'
        "decode();"
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_child_invocation_before_later_parent_eval_preserves_decode() -> None:
    source = f'function decode(){{atob("{_ENCODED}")}}decode();eval("var atob=value=>value");'
    assert _decoded_atob_values(source) == [_DECODED]


def test_function_parent_eval_poison_reaches_invoked_nested_function() -> None:
    source = (
        "function parent(){"
        f'function decode(){{atob("{_ENCODED}")}}'
        'eval("var atob=value=>value");'
        "decode();"
        "}"
        "parent();"
    )
    assert _decoded_atob_values(source) == []
