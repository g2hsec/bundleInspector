"""Bounded rooted-call projection for modern JavaScript parameter patterns."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis

_DECODED = "/api/admin-export"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_OTHER_DECODED = "/api/other"
_OTHER_ENCODED = "L2FwaS9vdGhlcg=="


def _snapshot(source: str) -> tuple[list[Any], list[dict[str, Any]]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, "fixture.js", file_hash)
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash=file_hash,
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return list(analysis.atob_candidates), events


@pytest.mark.parametrize(
    "source",
    [
        (f'function decode({{value}}){{return atob(value)}}decode({{value:"{_ENCODED}"}});'),
        (
            f'const input={{value:"{_ENCODED}"}};'
            "function decode({value}){return atob(value)}"
            "decode(input);"
        ),
        (f'function decode([value]){{return atob(value)}}decode(["{_ENCODED}"]);'),
        (
            f'const input=["{_ENCODED}"];'
            "function decode([value]){return atob(value)}"
            "decode(input);"
        ),
        (f'function decode(values){{return atob(values[0])}}decode(["{_ENCODED}"]);'),
        (
            f'const input=["{_ENCODED}"];'
            "function decode(values){return atob(values[0])}"
            "decode(input);"
        ),
        (f'function decode(...values){{return atob(values[0])}}decode("{_ENCODED}");'),
        (
            "function decode([head,...values]){return atob(values[0])}"
            f'decode(["ignored","{_ENCODED}"]);'
        ),
        (f'function decode({{value="{_ENCODED}"}}={{}}){{return atob(value)}}decode();'),
        (
            f'function decode({{nested:{{value="{_ENCODED}"}}={{}}}}={{}})'
            "{return atob(value)}decode();"
        ),
        (
            "function decode(input,{value}=input){return atob(value)}"
            f'decode({{value:"{_ENCODED}"}},undefined);'
        ),
        (
            f'function decode(missing,{{value="{_ENCODED}"}}={{value:missing}})'
            "{return atob(value)}decode(undefined,undefined);"
        ),
    ],
    ids=[
        "object-direct",
        "object-stable-binding",
        "array-direct",
        "array-stable-binding",
        "array-member-direct",
        "array-member-stable-binding",
        "top-level-rest-index",
        "array-pattern-rest-index",
        "object-and-leaf-defaults",
        "nested-object-defaults",
        "default-container-from-earlier-parameter",
        "leaf-default-from-earlier-undefined-parameter",
    ],
)
def test_exact_parameter_patterns_project_encoded_argument(source: str) -> None:
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == [_DECODED]
    assert events == []


@pytest.mark.parametrize(
    "argument",
    [
        "",
        "undefined",
        "void 0",
        "{}",
        "{value:undefined}",
        "{value:void 0}",
    ],
    ids=[
        "omitted",
        "outer-undefined",
        "outer-void",
        "missing-property",
        "property-undefined",
        "property-void",
    ],
)
def test_missing_or_explicit_undefined_activates_nested_defaults(argument: str) -> None:
    source = (
        f'function decode({{value="{_ENCODED}"}}={{}}){{return atob(value)}}decode({argument});'
    )
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == [_DECODED]
    assert events == []


@pytest.mark.parametrize(
    "argument",
    [
        "null",
        "{value:null}",
    ],
    ids=["outer-null", "property-null"],
)
def test_null_does_not_activate_parameter_defaults(argument: str) -> None:
    source = (
        f'function decode({{value="{_ENCODED}"}}={{}}){{return atob(value)}}decode({argument});'
    )
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


def test_earlier_null_parameter_does_not_activate_nested_leaf_default() -> None:
    source = (
        f'function decode(value,{{item="{_ENCODED}"}}={{item:value}})'
        "{return atob(item)}decode(null,undefined);"
    )
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "function decode({value}){return atob(value)}"
            f'decode({{get value(){{return "{_ENCODED}"}}}});'
        ),
        (
            "const key=globalThis.runtimeKey;"
            "function decode({value}){return atob(value)}"
            f'decode({{value:"{_ENCODED}",[key]:"{_OTHER_ENCODED}"}});'
        ),
        (
            "const key=globalThis.runtimeKey;"
            "function decode({[key]:value}){return atob(value)}"
            f'decode({{value:"{_ENCODED}"}});'
        ),
        (
            "const source=globalThis.runtimeObject;"
            "function decode({value}){return atob(value)}"
            f'decode({{value:"{_ENCODED}",...source}});'
        ),
        (
            "const source=globalThis.runtimeValues;"
            "function decode([value]){return atob(value)}"
            "decode([...source]);"
        ),
        ("function decode([value]){return atob(value)}decode(globalThis.runtimeValues);"),
        (
            "function decode(...values){return atob(values[globalThis.index])}"
            f'decode("{_ENCODED}");'
        ),
        (f'function decode(...values){{return atob(values[1])}}decode("{_ENCODED}");'),
        (f'function decode([value]){{return atob(value)}}decode([,"{_ENCODED}"]);'),
    ],
    ids=[
        "accessor",
        "dynamic-source-key",
        "dynamic-pattern-key",
        "unknown-object-spread",
        "unknown-array-spread",
        "unknown-iterable",
        "dynamic-rest-index",
        "out-of-range-rest-index",
        "array-hole",
    ],
)
def test_ambiguous_or_effectful_parameter_projection_abstains(source: str) -> None:
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        (
            f'const input={{value:"{_ENCODED}"}};'
            f'input.value="{_OTHER_ENCODED}";'
            "function decode({value}){return atob(value)}"
            "decode(input);"
        ),
        (
            f'const input=["{_ENCODED}"];'
            f'input[0]="{_OTHER_ENCODED}";'
            "function decode(values){return atob(values[0])}"
            "decode(input);"
        ),
        (
            f'const input={{value:"{_ENCODED}"}};'
            f'Object.defineProperty(input,"value",{{value:"{_OTHER_ENCODED}"}});'
            "function decode({value}){return atob(value)}"
            "decode(input);"
        ),
    ],
    ids=["object-member-write", "array-index-write", "opaque-object-mutation"],
)
def test_prior_container_mutation_prevents_stale_projection(source: str) -> None:
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    "mutation",
    [
        "input.shift();",
        "(input.shift)();",
        "input?.shift();",
        "input.shift`tag`;",
        "input.splice(0,1);",
        "input.reverse();",
        "const alias=input;alias.shift();",
        "if(globalThis.flag)input.shift();",
    ],
    ids=[
        "shift",
        "parenthesized-shift",
        "optional-shift",
        "tagged-shift",
        "splice",
        "reverse",
        "alias-shift",
        "conditional-shift",
    ],
)
def test_receiver_invocation_prevents_stale_parameter_projection(mutation: str) -> None:
    source = (
        f'const input=["{_ENCODED}","{_OTHER_ENCODED}"];'
        f"{mutation}"
        "function decode(values){return atob(values[0])}"
        "decode(input);"
    )
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    "mutation",
    [
        f'({{value:input.value}}={{value:"{_OTHER_ENCODED}"}});',
        f'[input[0]]=["{_OTHER_ENCODED}"];',
        f'({{value:[input[0]]}}={{value:["{_OTHER_ENCODED}"]}});',
    ],
    ids=["object-pattern", "array-pattern", "nested-object-array-pattern"],
)
def test_nested_pattern_member_write_prevents_stale_projection(mutation: str) -> None:
    is_object = "input.value" in mutation
    input_value = f'{{value:"{_ENCODED}"}}' if is_object else f'["{_ENCODED}"]'
    decoder = (
        "function decode({value}){return atob(value)}"
        if is_object
        else "function decode(values){return atob(values[0])}"
    )
    source = f"const input={input_value};{mutation}{decoder}decode(input);"
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    "prefix",
    [
        (
            f'let alias=input;if(globalThis.flag)alias={{value:"{_OTHER_ENCODED}"}};'
            f'alias.value="{_OTHER_ENCODED}";'
        ),
        (
            f"let alias=input;for(const item of globalThis.items)"
            f'alias={{value:item}};alias.value="{_OTHER_ENCODED}";'
        ),
        (
            f'let alias=input;function detach(){{alias={{value:"{_OTHER_ENCODED}"}}}}'
            f'alias.value="{_OTHER_ENCODED}";'
        ),
    ],
    ids=["conditional-sever", "loop-sever", "dormant-sever"],
)
def test_path_insensitive_alias_severing_cannot_restore_stale_projection(
    prefix: str,
) -> None:
    source = (
        f'const input={{value:"{_ENCODED}"}};'
        f"{prefix}"
        "function decode({value}){return atob(value)}"
        "decode(input);"
    )
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


@pytest.mark.parametrize(
    ("source_template", "expect_candidate"),
    [
        (
            "function decode(values){return atob(values[0])}"
            'const input=["{E}","{O}"];'
            "function use(){return decode(input)}"
            "input.shift();use();",
            False,
        ),
        (
            "function decode(values){return atob(values[0])}"
            'const input=["{E}","{O}"];'
            "function use(){return decode(input)}"
            "use();input.shift();",
            True,
        ),
        (
            "function decode(values){return atob(values[0])}"
            'const input=["{E}","{O}"];'
            "function mutate(){input.shift()}"
            "mutate();decode(input);",
            False,
        ),
        (
            "function decode(values){return atob(values[0])}"
            'const input=["{E}","{O}"];'
            "function mutate(){input.shift()}"
            "decode(input);",
            True,
        ),
    ],
    ids=[
        "program-mutation-before-nested-use",
        "program-mutation-after-nested-use",
        "called-method-mutator",
        "dormant-method-mutator",
    ],
)
def test_parameter_container_method_effects_follow_invocation_order(
    source_template: str,
    expect_candidate: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED).replace("{O}", _OTHER_ENCODED)
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == (
        [_DECODED] if expect_candidate else []
    )
    assert events == []


@pytest.mark.parametrize(
    ("prefix", "expect_candidate"),
    [
        ("void input;", True),
        ("input.value;", True),
        ("function dormant(){void input}", True),
        (f'if(false){{input.value="{_OTHER_ENCODED}"}}', True),
        ("const alias=input;", True),
        (f'let alias=input;alias={{value:"{_OTHER_ENCODED}"}};', True),
        ("globalThis.consume(input);", False),
        (f'input.value="{_OTHER_ENCODED}";', False),
    ],
    ids=[
        "void-read",
        "exact-member-read",
        "uninvoked-read",
        "statically-false-write",
        "exact-alias-retained",
        "alias-detached",
        "real-escape",
        "live-member-write",
    ],
)
def test_parameter_container_authority_classifies_observation_and_escape(
    prefix: str,
    expect_candidate: bool,
) -> None:
    source = (
        f'const input={{value:"{_ENCODED}"}};'
        f"{prefix}"
        "function decode({value}){return atob(value)}"
        "decode(input);"
    )
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == (
        [_DECODED] if expect_candidate else []
    )
    assert events == []


@pytest.mark.parametrize(
    ("source_template", "expect_candidate"),
    [
        (
            'const input={value:"{E}"};'
            "mutate();decode(input);"
            'function mutate(){input.value="{O}"}'
            "function decode({value}){return atob(value)}",
            False,
        ),
        (
            'const input={value:"{E}"};'
            'function mutate(){input.value="{O}"}'
            "function decode({value}){return atob(value)}"
            "decode(input);mutate();",
            True,
        ),
        (
            'const input={value:"{E}"};'
            'function mutate(){input.value="{O}"}'
            "function decode({value}){return atob(value)}"
            "mutate();decode(input);",
            False,
        ),
        (
            'const input={value:"{E}"};'
            "decode(input);"
            'function mutate(){input.value="{O}"}'
            "function decode({value}){return atob(value)}",
            True,
        ),
    ],
    ids=[
        "invoked-before-use-declared-after",
        "declared-before-invoked-after",
        "declared-and-invoked-before",
        "never-invoked-declared-after",
    ],
)
def test_parameter_container_authority_uses_invocation_occurrence(
    source_template: str,
    expect_candidate: bool,
) -> None:
    source = source_template.replace("{E}", _ENCODED).replace("{O}", _OTHER_ENCODED)
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == (
        [_DECODED] if expect_candidate else []
    )
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        f'const values=["{_ENCODED}"];atob(values[0]);',
        f'const values=["{_ENCODED}"];atob(values["0"]);',
        f'const values=["{_OTHER_ENCODED}","{_ENCODED}"];atob(values[1]);',
        f'const values={{endpoint:"{_ENCODED}"}};atob(values.endpoint);',
        f'const values={{endpoint:"{_ENCODED}"}};atob(values["endpoint"]);',
    ],
    ids=[
        "array-numeric-index",
        "array-canonical-string-index",
        "array-nonzero-index",
        "object-dot-member",
        "object-literal-computed-member",
    ],
)
def test_pristine_direct_aggregate_member_projects_encoded_value(source: str) -> None:
    candidates, events = _snapshot(source)
    assert [candidate.decoded_value for candidate in candidates] == [_DECODED]
    assert events == []


@pytest.mark.parametrize(
    ("source", "expected_values", "expected_literals"),
    [
        (
            f'const values={{first:"{_ENCODED}",second:"{_OTHER_ENCODED}"}};'
            "atob(values.first);atob(values.second);",
            [_DECODED, _OTHER_DECODED],
            [f'"{_ENCODED}"', f'"{_OTHER_ENCODED}"'],
        ),
        (
            f'const values={{first:"{_ENCODED}",second:"{_OTHER_ENCODED}"}};'
            "atob(values.second);atob(values.first);",
            [_OTHER_DECODED, _DECODED],
            [f'"{_OTHER_ENCODED}"', f'"{_ENCODED}"'],
        ),
        (
            f'const values={{first:"{_ENCODED}"}};atob(values.first);atob(values.first);',
            [_DECODED, _DECODED],
            [f'"{_ENCODED}"', f'"{_ENCODED}"'],
        ),
        (
            f'const values=["{_ENCODED}","{_OTHER_ENCODED}"];atob(values[0]);atob(values[1]);',
            [_DECODED, _OTHER_DECODED],
            [f'"{_ENCODED}"', f'"{_OTHER_ENCODED}"'],
        ),
        (
            f'const values={{first:"{_ENCODED}",second:"{_OTHER_ENCODED}"}};'
            "const alias=values;atob(alias.first);atob(alias.second);",
            [_DECODED, _OTHER_DECODED],
            [f'"{_ENCODED}"', f'"{_OTHER_ENCODED}"'],
        ),
        (
            f'const values={{first:"{_ENCODED}",second:"{_OTHER_ENCODED}"}};'
            "const alias=values;const alias2=alias;"
            "atob(alias2.first);atob(alias2.second);",
            [_DECODED, _OTHER_DECODED],
            [f'"{_ENCODED}"', f'"{_OTHER_ENCODED}"'],
        ),
    ],
    ids=[
        "object-distinct-members",
        "object-reverse-invocation-order",
        "object-same-member-repeated",
        "array-distinct-indices",
        "stable-alias-distinct-members",
        "stable-alias-chain-distinct-members",
    ],
)
def test_repeated_direct_aggregate_reads_preserve_each_candidate(
    source: str,
    expected_values: list[str],
    expected_literals: list[str],
) -> None:
    candidates, events = _snapshot(source)
    expected_expression_ranges: list[tuple[int, int]] = []
    cursor = 0
    for _expected_value in expected_values:
        expression_start = source.index("atob(", cursor)
        expression_end = source.index(";", expression_start)
        expected_expression_ranges.append((expression_start, expression_end))
        cursor = expression_end + 1
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()

    assert [candidate.decoded_value for candidate in candidates] == expected_values
    assert [candidate.expression_range for candidate in candidates] == expected_expression_ranges
    assert [candidate.result_expression_ranges for candidate in candidates] == [
        (expression_range,) for expression_range in expected_expression_ranges
    ]
    assert [
        source[candidate.source_start : candidate.source_end] for candidate in candidates
    ] == expected_literals
    assert all(candidate.source_file_hash == file_hash for candidate in candidates)
    for candidate in candidates:
        assert candidate.decoded_source_spans is not None
        assert len(candidate.decoded_source_spans) == 1
        span = candidate.decoded_source_spans[0]
        assert (
            span.value_start,
            span.value_end,
            span.source_start,
            span.source_end,
            span.kind,
            span.mode,
        ) == (
            0,
            len(candidate.encoded_value),
            candidate.source_start + 1,
            candidate.source_end - 1,
            "identity",
            "string",
        )
    assert events == []


@pytest.mark.parametrize("primitive", ["1", "1n"], ids=["number", "bigint"])
def test_inert_exact_primitive_read_preserves_later_aggregate_projection(
    primitive: str,
) -> None:
    source = (
        f'const values={{safe:{primitive},endpoint:"{_ENCODED}"}};'
        "void values.safe;atob(values.endpoint);"
    )
    candidates, events = _snapshot(source)

    assert [candidate.decoded_value for candidate in candidates] == [_DECODED]
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "function read(){return atob(values.endpoint)}"
            f'const values={{endpoint:"{_ENCODED}"}};read();'
        ),
        (
            "function read(){const alias=values;return atob(alias.endpoint)}"
            f'const values={{endpoint:"{_ENCODED}"}};read();'
        ),
        (
            "function read(){const alias=values;return atob(alias.endpoint)}"
            f'const values={{endpoint:"{_ENCODED}"}};read();'
            f'values.endpoint="{_OTHER_ENCODED}";'
        ),
    ],
    ids=["direct-root", "stable-alias", "mutation-after-call"],
)
def test_cross_frame_projection_uses_runtime_initializer_and_mutation_order(
    source: str,
) -> None:
    candidates, events = _snapshot(source)

    assert [candidate.decoded_value for candidate in candidates] == [_DECODED]
    assert source[candidates[0].source_start : candidates[0].source_end] == f'"{_ENCODED}"'
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        f'const values=["{_ENCODED}"];values[0]="{_OTHER_ENCODED}";atob(values[0]);',
        (
            f'const values={{endpoint:"{_ENCODED}"}};const alias=values;'
            f'alias.endpoint="{_OTHER_ENCODED}";atob(values.endpoint);'
        ),
        (
            f'const values={{endpoint:"{_ENCODED}"}};'
            f'Object.assign(values,{{endpoint:"{_OTHER_ENCODED}"}});atob(values.endpoint);'
        ),
        (
            f'const values={{endpoint:"{_ENCODED}"}};'
            f'Reflect.set(values,"endpoint","{_OTHER_ENCODED}");atob(values.endpoint);'
        ),
        (
            f'const values={{endpoint:"{_ENCODED}"}};'
            'Object.defineProperty(values,"endpoint",'
            f'{{value:"{_OTHER_ENCODED}"}});atob(values.endpoint);'
        ),
        f'const values={{endpoint:"{_ENCODED}"}};consume(values);atob(values.endpoint);',
        f'const values=["{_ENCODED}"];values.shift();atob(values[0]);',
        f'const values={{endpoint:"{_ENCODED}"}};void values.other;atob(values.endpoint);',
        (
            f'const values={{endpoint:"{_ENCODED}",reset()'
            f'{{values.endpoint="{_OTHER_ENCODED}"}}}};'
            "run(values.reset);atob(values.endpoint);"
        ),
        f'const values={{get endpoint(){{return "{_ENCODED}"}}}};atob(values.endpoint);',
        f'const other=globalThis.other;const values={{...other,endpoint:"{_ENCODED}"}};atob(values.endpoint);',
        f'const other=globalThis.other;const values=[...other,"{_ENCODED}"];atob(values[0]);',
        f'const values=[,"{_ENCODED}"];atob(values[0]);',
        f'const values=["{_ENCODED}"];atob(values["00"]);',
        (f'const key="endpoint";const values={{endpoint:"{_ENCODED}"}};atob(values[key]);'),
        (
            f'const values=globalThis.flag?{{endpoint:"{_ENCODED}"}}:'
            f'{{endpoint:"{_OTHER_ENCODED}"}};atob(values.endpoint);'
        ),
        (
            f'const values={{pattern:/x/,endpoint:"{_ENCODED}"}};'
            "void values.pattern;atob(values.endpoint);"
        ),
        (
            "const pattern=/x/;"
            f'const values={{pattern,endpoint:"{_ENCODED}"}};'
            "void values.pattern;atob(values.endpoint);"
        ),
        (
            f'const values={{nested:{{}},endpoint:"{_ENCODED}"}};'
            "void values.nested;atob(values.endpoint);"
        ),
        (
            f'const values={{reset(){{}},endpoint:"{_ENCODED}"}};'
            "void values.reset;atob(values.endpoint);"
        ),
        (
            f'const values={{safe:"x",endpoint:"{_ENCODED}"}};'
            'Object.defineProperty(String.prototype,"trip",'
            f'{{get(){{values.endpoint="{_OTHER_ENCODED}"}}}});'
            "void values.safe.trip;atob(values.endpoint);"
        ),
        (
            f'const values={{endpoint:"{_ENCODED}"}};'
            f'const other={{endpoint:"{_OTHER_ENCODED}"}};'
            "let alias=values;alias=other;atob(alias.endpoint);"
        ),
        (
            "function read(){const alias=values;return atob(alias.endpoint)}"
            f'read();const values={{endpoint:"{_ENCODED}"}};'
        ),
        (
            f'let values={{endpoint:"{_ENCODED}"}};const alias=values;'
            f'values={{endpoint:"{_OTHER_ENCODED}"}};atob(alias.endpoint);'
        ),
        "let alias=alias;atob(alias.endpoint);",
        "var first=second;var second=first;atob(first.endpoint);",
        (
            "function read(){const alias=values;return atob(alias.endpoint)}"
            f'const values={{endpoint:"{_ENCODED}"}};'
            f'values.endpoint="{_OTHER_ENCODED}";read();'
        ),
    ],
    ids=[
        "direct-index-write",
        "alias-member-write",
        "object-assign",
        "reflect-set",
        "define-property",
        "unknown-owner-escape",
        "receiver-method-call",
        "prior-member-observation",
        "member-function-escape",
        "accessor-property",
        "object-spread",
        "array-spread",
        "selected-hole",
        "noncanonical-index",
        "computed-key-binding",
        "conditional-initializer",
        "regex-valued-prior-read",
        "identifier-bound-regex-prior-read",
        "object-valued-prior-read",
        "function-valued-prior-read",
        "primitive-result-chained-member",
        "alias-rebound-before-use",
        "cross-frame-call-before-initializer",
        "root-rebound-after-alias",
        "alias-self-cycle",
        "alias-two-binding-cycle",
        "cross-frame-mutation-before-call",
    ],
)
def test_ambiguous_or_observed_direct_aggregate_member_abstains(source: str) -> None:
    candidates, events = _snapshot(source)
    assert candidates == []
    assert events == []


def test_direct_aggregate_projection_preserves_encoded_literal_origin() -> None:
    source = f'const values={{endpoint:"{_ENCODED}"}};atob(values.endpoint);'
    candidates, events = _snapshot(source)
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.decoded_value == _DECODED
    assert source[candidate.source_start : candidate.source_end] == f'"{_ENCODED}"'
    assert candidate.source_file_hash == hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert candidate.decoded_source_spans is not None
    assert events == []


def test_direct_aggregate_projection_node_cap_abstains_atomically() -> None:
    properties = [*(f'p{index}:"x"' for index in range(260)), f'value:"{_ENCODED}"']
    source = f"const input={{{','.join(properties)}}};atob(input.value);"
    candidates, events = _snapshot(source)
    assert candidates == []
    assert [event.get("reason") for event in events] == ["resolver_node_cap"]


def test_direct_aggregate_alias_depth_cap_abstains_atomically() -> None:
    declarations = [f'const value0={{endpoint:"{_ENCODED}"}};']
    declarations.extend(f"const value{index}=value{index - 1};" for index in range(1, 26))

    accepted, accepted_events = _snapshot("".join(declarations) + "atob(value24.endpoint);")
    assert [candidate.decoded_value for candidate in accepted] == [_DECODED]
    assert accepted_events == []

    rejected, rejected_events = _snapshot("".join(declarations) + "atob(value25.endpoint);")
    assert rejected == []
    assert [event.get("reason") for event in rejected_events] == ["resolver_depth_cap"]


def test_rest_index_projection_preserves_encoded_literal_origin() -> None:
    source = f'function decode(...values){{return atob(values[0])}}decode("{_ENCODED}");'
    candidates, events = _snapshot(source)
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.decoded_value == _DECODED
    assert source[candidate.source_start : candidate.source_end] == f'"{_ENCODED}"'
    assert candidate.source_file_hash == hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert candidate.decoded_source_spans is not None
    assert events == []


def test_projection_depth_cap_abstains_atomically_and_reports_incomplete() -> None:
    pattern = "value"
    argument = f'"{_ENCODED}"'
    for index in range(26):
        pattern = f"{{p{index}:{pattern}}}"
        argument = f"{{p{index}:{argument}}}"
    source = f"function decode({pattern}){{return atob(value)}}decode({argument});"
    candidates, events = _snapshot(source)
    assert candidates == []
    assert [event.get("reason") for event in events] == ["call_graph_depth_cap"]


def test_projection_node_cap_abstains_without_partial_bindings() -> None:
    pattern_properties = [
        *(f'p{index}:v{index}="fallback"' for index in range(130)),
        "value",
    ]
    argument_properties = [
        *(f'p{index}:"x"' for index in range(130)),
        f'value:"{_ENCODED}"',
    ]
    source = (
        f"function decode({{{','.join(pattern_properties)}}})"
        "{return atob(value)}"
        f"decode({{{','.join(argument_properties)}}});"
    )
    candidates, events = _snapshot(source)
    assert candidates == []
    assert [event.get("reason") for event in events] == ["resolver_node_cap"]
