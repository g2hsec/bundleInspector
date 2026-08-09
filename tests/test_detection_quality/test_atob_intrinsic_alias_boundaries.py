"""Static ``atob`` must respect WindowProxy aliases and dynamic lexical boundaries."""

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


@pytest.mark.parametrize(
    "source",
    [
        f'const host=window;host.atob("{_ENCODED}");',
        (
            "const root=globalThis.window;"
            "const intermediate=root;"
            "const host=intermediate;"
            f'host.atob("{_ENCODED}");'
        ),
        f'globalThis.window.atob("{_ENCODED}");',
    ],
)
def test_immutable_windowproxy_aliases_resolve_browser_atob(source: str) -> None:
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "initializer",
    [
        "atob",
        "window.atob",
        "globalThis.window.atob",
    ],
)
def test_immutable_intrinsic_function_alias_resolves_atob(
    initializer: str,
) -> None:
    source = f'const decode={initializer};decode("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


def test_intrinsic_function_alias_chain_preserves_original_capture() -> None:
    source = (
        f'const decode=atob;window.atob=value=>value;const captured=decode;captured("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (f'window.atob=value=>value;const decode=atob;decode("{_ENCODED}");'),
            [],
        ),
        (
            (f'const decode=atob;window.atob=value=>value;decode("{_ENCODED}");'),
            [_DECODED],
        ),
        (
            f'decode("{_ENCODED}");const decode=atob;',
            [],
        ),
        (
            f'let decode=atob;decode("{_ENCODED}");',
            [_DECODED],
        ),
        (
            (f'let decode=atob;decode=value=>value;decode("{_ENCODED}");'),
            [],
        ),
        (
            (f'function local(atob){{const decode=atob;decode("{_ENCODED}")}}'),
            [],
        ),
        (
            (f'with({{atob:value=>value}}){{const decode=atob;decode("{_ENCODED}")}}'),
            [],
        ),
    ],
)
def test_intrinsic_function_alias_obeys_capture_and_lexical_boundaries(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


@pytest.mark.parametrize(
    "body_shadow",
    [
        "var atob=value=>value;",
        "let atob=value=>value;",
        "function atob(value){return value}",
    ],
)
def test_uninvoked_parameter_default_is_not_executed(
    body_shadow: str,
) -> None:
    source = f'function decode(value=atob("{_ENCODED}")){{{body_shadow}}}'
    assert _decoded_atob_values(source) == []


def test_parameter_default_respects_parameter_atob_shadow() -> None:
    source = f'function decode(atob,value=atob("{_ENCODED}")){{}}'
    assert _decoded_atob_values(source) == []


def test_invoked_parameter_default_precedes_body_mutation() -> None:
    source = f'function decode(value=atob("{_ENCODED}")){{window.atob=value=>value;}}decode();'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (f'function decode(){{atob("{_ENCODED}");window.atob=value=>value;}}'),
            [],
        ),
        (
            (f'function decode(){{window.atob=value=>value;atob("{_ENCODED}");}}'),
            [],
        ),
        (
            (f'function mutate(){{window.atob=value=>value}}atob("{_ENCODED}");'),
            [_DECODED],
        ),
        (
            (f'function mutate(){{window.atob=value=>value}}mutate();atob("{_ENCODED}");'),
            [],
        ),
        (
            (f'function mutate(){{window.atob=value=>value}}atob("{_ENCODED}");mutate();'),
            [_DECODED],
        ),
    ],
)
def test_atob_mutation_effects_follow_bounded_execution_order(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


def test_invoked_function_later_mutation_does_not_kill_earlier_candidate() -> None:
    source = f'function decode(){{atob("{_ENCODED}");window.atob=value=>value;}}decode();'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        f'const codecs={{get decode(){{return value=>atob(value)}}}};codecs.decode("{_ENCODED}");',
        (
            "const codecs={decode(value){return atob(value)}};"
            f'codecs.decode=value=>value;codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            f'delete codecs.decode;codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            f'const escaped=codecs;consume(escaped);codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            f'consume(codecs);codecs.decode("{_ENCODED}");'
        ),
    ],
    ids=["getter", "overwrite", "delete", "alias-argument-escape", "argument-escape"],
)
def test_object_method_execution_requires_stable_data_property_authority(
    source: str,
) -> None:
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "initializer",
    [
        "{decode(value){return atob(value)}}",
        "{decode:function(value){return atob(value)}}",
        "{decode:(value)=>atob(value)}",
    ],
    ids=["concise", "function-data-property", "arrow-data-property"],
)
def test_stable_object_data_property_functions_execute(
    initializer: str,
) -> None:
    source = f'const codecs={initializer};codecs.decode("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


def test_repeated_stable_object_method_calls_keep_distinct_invocation_contexts() -> None:
    source = (
        "const codecs={decode(value){return atob(value)}};"
        f'fetch(codecs.decode("{_ENCODED}"));'
        'fetch(codecs.decode("L2FwaS90d28="));'
    )

    assert _decoded_atob_values(source) == [_DECODED, "/api/two"]


@pytest.mark.parametrize(
    "source",
    [
        (
            "const codecs={decode(value){return atob(value)}};"
            "const alias=codecs;const second=alias;"
            f'second.decode("{_ENCODED}");'
        ),
        (
            'const key="decode";'
            "const codecs={[key](value){return atob(value)}};"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            'const key="other";'
            "const codecs={[key]:value=>value,decode(value){return atob(value)}};"
            f'codecs.decode("{_ENCODED}");'
        ),
    ],
    ids=["immutable-alias-chain", "static-computed-method", "static-noncolliding-key"],
)
def test_exact_object_method_aliases_and_computed_names_execute(source: str) -> None:
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        (
            "const codecs={decode(value){return atob(value)},"
            "[globalThis.runtimeKey]:value=>value};"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={[globalThis.runtimeKey]:value=>value,"
            "decode(value){return atob(value)}};"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "const alias=codecs;alias.decode=value=>value;"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "let alias=codecs;alias={decode:value=>value};"
            f'alias.decode("{_ENCODED}");'
        ),
        f'const first=second;const second=first;first.decode("{_ENCODED}");',
    ],
    ids=[
        "dynamic-computed-key-after",
        "dynamic-computed-key-before",
        "mutation-through-alias",
        "reassigned-alias",
        "alias-cycle",
    ],
)
def test_ambiguous_object_method_aliases_and_computed_names_abstain(
    source: str,
) -> None:
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "const codecs={decode(value){return atob(value)}};"
            "let alias=codecs;alias={};"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "codecs.other=1;"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "const alias=codecs;alias.other=1;"
            f'codecs.decode("{_ENCODED}");'
        ),
    ],
    ids=["detached-alias", "unrelated-own-write", "unrelated-alias-write"],
)
def test_exact_unrelated_object_effects_preserve_method_authority(source: str) -> None:
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "source",
    [
        (
            "const codecs={decode(value){return atob(value)}};"
            "let alias=codecs;alias.decode=value=>value;alias={};"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "const key=globalThis.runtimeKey;codecs[key]=value=>value;"
            f'codecs.decode("{_ENCODED}");'
        ),
        (
            "const codecs={decode(value){return atob(value)}};"
            "Object.setPrototypeOf(codecs,{decode:value=>value});"
            f'codecs.decode("{_ENCODED}");'
        ),
    ],
    ids=["selected-alias-write-before-detach", "dynamic-member-write", "prototype-mutation"],
)
def test_method_or_identity_ambiguity_revokes_object_authority(source: str) -> None:
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    ("source_template", "expected"),
    [
        (
            "const codec={decode(value){return atob(value)}};"
            "void codec;codec.decode(\"{E}\");",
            [_DECODED],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "codec.decode;codec.decode(\"{E}\");",
            [_DECODED],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "function dormant(){codec.decode=value=>value}"
            "codec.decode(\"{E}\");",
            [_DECODED],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "if(false){codec.decode=value=>value}"
            "codec.decode(\"{E}\");",
            [_DECODED],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "let alias=codec;alias=alias;alias.decode=value=>value;"
            "codec.decode(\"{E}\");",
            [],
        ),
    ],
    ids=[
        "void-owner-read",
        "discarded-selected-member-read",
        "uninvoked-mutator",
        "statically-false-mutator",
        "self-assignment-keeps-alias-identity",
    ],
)
def test_object_method_authority_distinguishes_safe_reads_and_live_writes(
    source_template: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source_template.replace("{E}", _ENCODED)) == expected


@pytest.mark.parametrize(
    ("source_template", "expected"),
    [
        (
            "const codec={decode(value){return atob(value)}};"
            "mutate();codec.decode(\"{E}\");"
            "function mutate(){codec.decode=value=>value}",
            [],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "function mutate(){codec.decode=value=>value}"
            "codec.decode(\"{E}\");mutate();",
            [_DECODED],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "function mutate(){codec.decode=value=>value}"
            "mutate();codec.decode(\"{E}\");",
            [],
        ),
        (
            "const codec={decode(value){return atob(value)}};"
            "codec.decode(\"{E}\");"
            "function mutate(){codec.decode=value=>value}",
            [_DECODED],
        ),
    ],
    ids=[
        "invoked-before-use-declared-after",
        "declared-before-invoked-after",
        "declared-and-invoked-before",
        "never-invoked-declared-after",
    ],
)
def test_object_method_authority_uses_invocation_occurrence_not_definition_offset(
    source_template: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source_template.replace("{E}", _ENCODED)) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (f'const mutate=()=>{{window.atob=value=>value}};mutate();atob("{_ENCODED}");'),
            [],
        ),
        (
            (f'(()=>{{window.atob=value=>value}})();atob("{_ENCODED}");'),
            [],
        ),
        (
            (f'function mutate(){{window.atob=value=>value}}mutate(atob("{_ENCODED}"));'),
            [_DECODED],
        ),
        (
            f'window.atob=atob("{_ENCODED}");',
            [_DECODED],
        ),
    ],
)
def test_mutation_effect_position_follows_javascript_evaluation_order(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


@pytest.mark.parametrize(
    "mutation",
    [
        "host.atob=value=>value;",
        "delete host.atob;",
        "host.atob++;",
        'Object.defineProperty(host,"atob",{value:value=>value});',
        ("Object.defineProperties(host,{atob:{value:value=>value}});"),
        "Object.assign(host,{atob:value=>value});",
        'Reflect.set(host,"atob",value=>value);',
    ],
)
def test_windowproxy_alias_mutation_blocks_later_intrinsic_fold(
    mutation: str,
) -> None:
    source = f'const root=globalThis.window;const host=root;{mutation}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (f'const host=window;host.atob("{_ENCODED}");host.atob=value=>value;'),
            [_DECODED],
        ),
        (
            (
                "function mutate(window){"
                "const host=window;"
                "host.atob=value=>value"
                "}"
                "mutate({});"
                f'atob("{_ENCODED}");'
            ),
            [_DECODED],
        ),
        (
            f'host.atob("{_ENCODED}");const host=window;',
            [],
        ),
        (
            f'let host=window;host.atob("{_ENCODED}");',
            [_DECODED],
        ),
        (
            (f'let host=window;host={{atob:value=>value}};host.atob("{_ENCODED}");'),
            [],
        ),
        (
            (f'const host=window;{{const host={{atob:value=>value}};host.atob("{_ENCODED}");}}'),
            [],
        ),
    ],
)
def test_windowproxy_alias_resolution_is_stable_ordered_and_lexical(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


def test_named_class_expression_name_shadows_atob_only_inside_class() -> None:
    source = f'const Codec=class atob {{method(){{return atob("{_ENCODED}")}}}};atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (f'const Codec=class atob {{method(){{return atob("{_ENCODED}")}}}};'),
            [],
        ),
        (
            (f'class atob {{method(){{return atob("{_ENCODED}")}}}}'),
            [],
        ),
        (
            (f'const Codec=class {{method(){{return atob("{_ENCODED}")}}}};'),
            [],
        ),
        (
            (f'class Codec {{method(){{return atob("{_ENCODED}")}}}}'),
            [],
        ),
    ],
)
def test_class_name_scope_preserves_declaration_and_global_controls(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            f'const Codec=class atob extends atob("{_ENCODED}") {{}};',
            [],
        ),
        (
            f'const Codec=class extends atob("{_ENCODED}") {{}};',
            [_DECODED],
        ),
        (
            f'class atob extends atob("{_ENCODED}") {{}}',
            [],
        ),
        (
            f'class Codec extends atob("{_ENCODED}") {{}}',
            [_DECODED],
        ),
    ],
)
def test_class_heritage_respects_named_expression_tdz(
    source: str,
    expected: list[str],
) -> None:
    assert _decoded_atob_values(source) == expected


@pytest.mark.parametrize("declaration_kind", ["const", "let", "var"])
def test_static_block_bindings_shadow_only_inside_block(
    declaration_kind: str,
) -> None:
    source = (
        "class Codec {static {"
        f"{declaration_kind} atob=value=>value;"
        f'atob("{_ENCODED}");'
        "}}"
        f'atob("{_ENCODED}");'
    )
    assert _decoded_atob_values(source) == [_DECODED]


def test_static_block_without_shadow_uses_outer_intrinsic() -> None:
    source = f'class Codec {{static {{const decoded=atob("{_ENCODED}");}}}}'
    assert _decoded_atob_values(source) == [_DECODED]


@pytest.mark.parametrize(
    "callee",
    [
        "atob",
        "window.atob",
        "globalThis.window.atob",
    ],
)
def test_exact_empty_with_environment_preserves_static_intrinsics(
    callee: str,
) -> None:
    assert _decoded_atob_values(f'with({{}}){{{callee}("{_ENCODED}")}}') == [_DECODED]


@pytest.mark.parametrize(
    "callee",
    [
        "atob",
        "window.atob",
        "globalThis.window.atob",
    ],
)
def test_dynamic_with_environment_blocks_static_intrinsics(
    callee: str,
) -> None:
    assert _decoded_atob_values(f'with(runtimeObject){{{callee}("{_ENCODED}")}}') == []


def test_with_object_expression_and_outer_code_keep_outer_scope() -> None:
    source = f'with({{seed:atob("{_ENCODED}")}}){{}}atob("{_ENCODED}");'
    assert _decoded_atob_values(source) == [_DECODED, _DECODED]
