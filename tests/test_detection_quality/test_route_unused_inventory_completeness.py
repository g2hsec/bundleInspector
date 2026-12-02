"""Unused route-inventory completeness and precision authority."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator, MutableMapping
from typing import Any, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.storage.models import Category, Confidence, Severity

_FILE_HASH = "route-unused-inventory-completeness-hash"


def _analyze(
    source: str,
    *,
    file_url: str = "route-unused-inventory.ts",
) -> tuple[list[RuleResult], AnalysisContext, bool]:
    parsed = parse_js(source, language_hint="typescript")
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, _FILE_HASH)
    context = AnalysisContext(
        file_url=file_url,
        file_hash=_FILE_HASH,
        source_content=source,
    )
    return list(RouteDetector().match(ir, context)), context, parsed.partial


def _analyze_with_detector(
    source: str,
    *,
    file_url: str = "route-unused-inventory.ts",
) -> tuple[list[RuleResult], AnalysisContext, bool, RouteDetector]:
    parsed = parse_js(source, language_hint="typescript")
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, _FILE_HASH)
    context = AnalysisContext(
        file_url=file_url,
        file_hash=_FILE_HASH,
        source_content=source,
    )
    detector = RouteDetector()
    return list(detector.match(ir, context)), context, parsed.partial, detector


def _catalog_results(results: list[RuleResult]) -> list[RuleResult]:
    return [
        result
        for result in results
        if result.value_type == "client_route"
        and result.metadata.get("kind") in {"route_catalog", "route_enum"}
    ]


def _catalog_values(results: list[RuleResult]) -> list[str]:
    return [result.extracted_value for result in _catalog_results(results)]


def _incomplete_events(context: AnalysisContext) -> list[dict[str, object]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "route_detector"
    ]


def _incomplete_reasons(context: AnalysisContext) -> set[str]:
    return {str(event.get("reason")) for event in _incomplete_events(context)}


_PRIVATE_EVENT_KEYS = {
    "extracted_value",
    "matched_text",
    "payload",
    "raw_path",
    "source",
    "text",
    "value",
}


def _nested_keys(value: object) -> set[str]:
    if isinstance(value, dict):
        dict_keys = {str(key) for key in value}
        for child in value.values():
            dict_keys.update(_nested_keys(child))
        return dict_keys
    if isinstance(value, list):
        list_keys: set[str] = set()
        for child in value:
            list_keys.update(_nested_keys(child))
        return list_keys
    return set()


def _assert_atomic_dynamic_abstention(
    results: list[RuleResult],
    context: AnalysisContext,
    private_values: list[str],
) -> None:
    events = _incomplete_events(context)

    assert results == []
    assert len(events) == 1
    assert events[0].get("reason") == "route_catalog_dynamic_mutation"
    assert set(events[0]) == {
        "component",
        "reason",
        "partial_results",
        "declaration_name",
        "mutation_kind",
        "line",
    }
    assert events[0].get("component") == "route_detector"
    assert events[0].get("partial_results") is True
    assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(events, sort_keys=True)
    assert all(value not in serialized for value in private_values)


def _canonical_catalog_signature(results: list[RuleResult]) -> list[tuple[object, ...]]:
    return [
        (
            result.rule_id,
            result.category,
            result.confidence,
            result.value_type,
            result.extracted_value,
            result.line,
            result.column,
            result.ast_node_type,
            tuple(result.tags),
            tuple(sorted(result.metadata.items())),
        )
        for result in results
    ]


def _assert_exact_catalog_results(
    source: str,
    results: list[RuleResult],
    context: AnalysisContext,
    partial: bool,
    *,
    expected: list[str],
    members: list[str],
    source_tokens: list[str],
    declaration_name: str = "ROUTES",
) -> None:
    catalogs = _catalog_results(results)

    assert not partial
    assert results == catalogs
    assert _catalog_values(results) == expected
    assert [result.metadata.get("member_name") for result in catalogs] == members
    assert [(result.line, result.column) for result in catalogs] == [
        (1, source.index(token)) for token in source_tokens
    ]
    for result, value, member in zip(catalogs, expected, members, strict=True):
        sensitive = value == "/admin"
        expected_tags = ["route", "client-route", "static-catalog", "route_catalog"]
        if sensitive:
            expected_tags.extend(("sensitive-route", "sensitive"))
        assert result.rule_id == "route-detector"
        assert result.category is Category.ENDPOINT
        assert result.severity is Severity.INFO
        assert result.confidence is Confidence.MEDIUM
        assert result.value_type == "client_route"
        assert result.ast_node_type == "Literal"
        assert result.tags == expected_tags
        assert result.metadata == {
            "framework": "static-catalog",
            "raw_path": value,
            "parent_path": "",
            "component": None,
            "chunk": None,
            "redirect_to": None,
            "kind": "route_catalog",
            "declaration_name": declaration_name,
            "member_name": member,
            "resolution_status": "static",
            "catalog_size": len(expected),
            "sensitive": sensitive,
            "reachability": "unknown",
        }
    assert len(
        {(result.extracted_value, result.line, result.column) for result in catalogs}
    ) == len(catalogs)
    assert _incomplete_reasons(context) == set()


def _assert_exact_catalog_inventory(
    source: str,
    results: list[RuleResult],
    context: AnalysisContext,
    partial: bool,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...] = (),
) -> None:
    catalogs = _catalog_results(results)
    group_sizes: dict[str, int] = {}
    for declaration, _member, _value, _token in expected:
        group_sizes[declaration] = group_sizes.get(declaration, 0) + 1

    assert not partial
    assert results == catalogs
    assert [
        (
            result.metadata.get("declaration_name"),
            result.metadata.get("member_name"),
            result.extracted_value,
            result.line,
            result.column,
        )
        for result in catalogs
    ] == [
        (declaration, member, value, 1, source.index(token))
        for declaration, member, value, token in expected
    ]
    for result, (declaration, member, value, _token) in zip(
        catalogs,
        expected,
        strict=True,
    ):
        sensitive = RouteDetector()._is_sensitive(value)
        expected_tags = [
            "route",
            "client-route",
            "static-catalog",
            "route_catalog",
        ]
        if sensitive:
            expected_tags.extend(("sensitive-route", "sensitive"))
        assert result.rule_id == "route-detector"
        assert result.category is Category.ENDPOINT
        assert result.severity is Severity.INFO
        assert result.confidence is Confidence.MEDIUM
        assert result.value_type == "client_route"
        assert result.ast_node_type == "Literal"
        assert result.tags == expected_tags
        assert result.metadata == {
            "framework": "static-catalog",
            "raw_path": value,
            "parent_path": "",
            "component": None,
            "chunk": None,
            "redirect_to": None,
            "kind": "route_catalog",
            "declaration_name": declaration,
            "member_name": member,
            "resolution_status": "static",
            "catalog_size": group_sizes[declaration],
            "sensitive": sensitive,
            "reachability": "unknown",
        }
    assert len(
        {
            (
                result.metadata.get("declaration_name"),
                result.metadata.get("member_name"),
                result.extracted_value,
                result.line,
                result.column,
            )
            for result in catalogs
        }
    ) == len(catalogs)
    assert not set(forbidden_values) & set(_catalog_values(results))
    assert _incomplete_events(context) == []


def _assert_repeated_exact_catalog_inventory(
    source: str,
    expected: list[tuple[str, str, str, str]],
    *,
    forbidden_values: tuple[str, ...] = (),
) -> None:
    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)

    _assert_exact_catalog_inventory(
        source,
        first_results,
        first_context,
        first_partial,
        expected,
        forbidden_values,
    )
    _assert_exact_catalog_inventory(
        source,
        repeated_results,
        repeated_context,
        repeated_partial,
        expected,
        forbidden_values,
    )
    assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
        repeated_results
    )
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    ("at_limit", "over_limit"),
    [
        (
            'const ROUTES=["/a","/b"];',
            'const ROUTES=["/a","/b","/c"];',
        ),
        (
            'const ROUTES={A:"/a",B:"/b"};',
            'const ROUTES={A:"/a",B:"/b",C:"/c"};',
        ),
        (
            'const ROUTES={};ROUTES.A="/a";ROUTES.B="/b";',
            'const ROUTES={};ROUTES.A="/a";ROUTES.B="/b";ROUTES.C="/c";',
        ),
        (
            'const App={};App.ROUTES={A:"/a",B:"/b"};',
            'const App={};App.ROUTES={A:"/a",B:"/b",C:"/c"};',
        ),
        (
            'class App{static ROUTES={A:"/a",B:"/b"}}',
            'class App{static ROUTES={A:"/a",B:"/b",C:"/c"}}',
        ),
        (
            'enum Routes{A="/a",B="/b"}',
            'enum Routes{A="/a",B="/b",C="/c"}',
        ),
        (
            ('var Routes;(function(Routes){Routes.A="/a";Routes.B="/b";})(Routes||(Routes={}));'),
            (
                "var Routes;(function(Routes){"
                'Routes.A="/a";Routes.B="/b";Routes.C="/c";'
                "})(Routes||(Routes={}));"
            ),
        ),
    ],
)
def test_every_direct_catalog_lane_has_atomic_item_cap(
    monkeypatch: pytest.MonkeyPatch,
    at_limit: str,
    over_limit: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    at_results, at_context, _ = _analyze(at_limit)
    over_results, over_context, _ = _analyze(over_limit)
    over_events = [
        event
        for event in _incomplete_events(over_context)
        if event.get("reason") == "route_catalog_item_budget_exhausted"
    ]

    assert _catalog_values(at_results) == ["/a", "/b"]
    assert _incomplete_reasons(at_context) == set()
    assert _catalog_values(over_results) == []
    assert len(over_events) == 1
    serialized = json.dumps(over_events, sort_keys=True)
    assert all(value not in serialized for value in ("/a", "/b", "/c"))


@pytest.mark.parametrize(
    "source",
    [
        (
            'const ROUTES={A:"/small-a",B:"/small-b"};'
            'const ADMIN_ROUTES={A:"/large-a",B:"/large-b",C:"/large-c"};'
        ),
        (
            'const ADMIN_ROUTES={A:"/large-a",B:"/large-b",C:"/large-c"};'
            'const ROUTES={A:"/small-a",B:"/small-b"};'
        ),
        (
            'const ROUTES={};ROUTES.A="/small-a";ROUTES.B="/small-b";'
            'const ADMIN_ROUTES={A:"/large-a",B:"/large-b",C:"/large-c"};'
        ),
        (
            'const ADMIN_ROUTES={A:"/large-a",B:"/large-b",C:"/large-c"};'
            'const ROUTES={};ROUTES.A="/small-a";ROUTES.B="/small-b";'
        ),
    ],
)
def test_oversized_catalog_rolls_back_without_suppressing_independent_group(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _ = _analyze(source)
    cap_events = [
        event
        for event in _incomplete_events(context)
        if event.get("reason") == "route_catalog_item_budget_exhausted"
    ]

    assert _catalog_values(results) == ["/small-a", "/small-b"]
    assert len(cap_events) == 1
    serialized = json.dumps(cap_events, sort_keys=True)
    assert all(
        value not in serialized
        for value in (
            "/small-a",
            "/small-b",
            "/large-a",
            "/large-b",
            "/large-c",
        )
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const B={Home:"/"};const ROUTES=Object.values({...B,Admin:"/admin"});',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=Object.values({...{Home:"/"},Admin:"/admin"});',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=Object.values({Home:"/",...{Admin:"/admin"}});',
            ["/", "/admin"],
        ),
        (
            (
                'const B={"10":"/ten","2":"/two",Home:"/old"};'
                'const ROUTES=Object.values({...B,Home:"/home",Admin:"/admin"});'
            ),
            ["/two", "/ten", "/home", "/admin"],
        ),
        (
            (
                'const A={Home:"/old",Admin:"/admin"};'
                'const B={Home:"/home",Settings:"/settings"};'
                "const ROUTES=Object.values({...A,...B});"
            ),
            ["/home", "/admin", "/settings"],
        ),
    ],
)
def test_object_values_accepts_exact_plain_data_spreads(
    source: str,
    expected: list[str],
) -> None:
    results, context, partial = _analyze(source)

    assert not partial
    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const B={get Home(){return runtimeRoute()},Admin:'/admin'};"
                "const ROUTES=Object.values({...B});"
            ),
            None,
        ),
        (
            'const B=new Proxy({Home:"/",Admin:"/admin"},{});const ROUTES=Object.values({...B});',
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
        (
            'const ROUTES=Object.values({...runtimeRoutes,Admin:"/admin"});',
            None,
        ),
        (
            'const B={__proto__:{Home:"/evil"},Admin:"/admin"};const ROUTES=Object.values({...B});',
            [("ROUTES", "Admin", "/admin", '"/admin"')],
        ),
        (
            (
                "Object.values=function(){return ['/evil','/evil2']};"
                'const ROUTES=Object.values({...{Home:"/",Admin:"/admin"}});'
            ),
            None,
        ),
        (
            (
                "function build(Object){"
                'const ROUTES=Object.values({...{Home:"/evil",Admin:"/evil2"}});'
                "return ROUTES}build(runtimeObject);"
            ),
            None,
        ),
    ],
    ids=(
        "runtime-getter",
        "empty-proxy",
        "runtime-spread",
        "proto-own-only",
        "mutated-native",
        "shadowed-native",
    ),
)
def test_object_values_spread_rejects_effectful_or_unproven_sources(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    first_results, first_context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)
    _assert_atomic_dynamic_abstention(first_results, first_context, ["/evil", "/evil2"])
    _assert_atomic_dynamic_abstention(repeated_results, repeated_context, ["/evil", "/evil2"])
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            ('const B={Home:"/"};const ROUTES=Object.assign({},B,{Admin:"/admin"});'),
            ["/", "/admin"],
        ),
        (
            'const ROUTES=Object.assign({Home:"/"},{Admin:"/admin"});',
            ["/", "/admin"],
        ),
        (
            (
                'const A={Home:"/old",Admin:"/admin"};'
                'const ROUTES=Object.assign({},A,{Home:"/home",Settings:"/settings"});'
            ),
            ["/home", "/admin", "/settings"],
        ),
        (
            (
                'const B={Home:"/"};'
                "const ROUTES=Object.values("
                'Object.assign({},B,{Admin:"/admin"})'
                ");"
            ),
            ["/", "/admin"],
        ),
        (
            ('const B={Home:"/"};const ROUTES=(()=>Object.assign({},B,{Admin:"/admin"}))();'),
            ["/", "/admin"],
        ),
        (
            (
                'const B={Home:"/"};'
                "const ROUTES=Object.freeze("
                'Object.assign({},B,{Admin:"/admin"})'
                ");"
            ),
            ["/", "/admin"],
        ),
        (
            ('const B={Home:"/"};const App={};App.ROUTES=Object.assign({},B,{Admin:"/admin"});'),
            ["/", "/admin"],
        ),
        (
            (
                'const B={"10":"/ten","2":"/two",Home:"/old"};'
                "const ROUTES=Object.assign("
                '{},B,{Home:"/home",Admin:"/admin"}'
                ");"
            ),
            ["/two", "/ten", "/home", "/admin"],
        ),
    ],
)
def test_object_assign_is_an_exact_plain_data_value_producer(
    source: str,
    expected: list[str],
) -> None:
    results, context, partial = _analyze(source)

    assert not partial
    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "mode", "expected"),
    [
        (
            (
                "const B={get Home(){return runtimeRoute()},Admin:'/admin'};"
                "const ROUTES=Object.assign({},B);"
            ),
            "dynamic",
            None,
        ),
        (
            'const B=new Proxy({Home:"/",Admin:"/admin"},{});const ROUTES=Object.assign({},B);',
            "exact",
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
        (
            'const ROUTES=Object.assign({},runtimeRoutes,{Admin:"/admin"});',
            "dynamic",
            None,
        ),
        (
            (
                "const target={set Home(v){sink(v)}};"
                'const ROUTES=Object.assign(target,{Home:"/",Admin:"/admin"});'
            ),
            "dynamic",
            None,
        ),
        (
            (
                "Object.assign=function(){return {Home:'/evil',Admin:'/evil2'}};"
                "const ROUTES=Object.assign({},runtimeRoutes);"
            ),
            "dynamic",
            None,
        ),
        (
            (
                "const O=Object;"
                "O.assign=function(){return {Home:'/evil',Admin:'/evil2'}};"
                "const ROUTES=Object.assign({},runtimeRoutes);"
            ),
            "dynamic",
            None,
        ),
        (
            (
                "function build(Object){"
                'const ROUTES=Object.assign({},{Home:"/evil",Admin:"/evil2"});'
                "return ROUTES}build(runtimeObject);"
            ),
            "dynamic",
            None,
        ),
        (
            'const ROUTES=Object.assign(Object.freeze({}),{Home:"/",Admin:"/admin"});',
            "abrupt",
            None,
        ),
    ],
    ids=(
        "runtime-getter",
        "empty-proxy",
        "runtime-source",
        "effectful-target-setter",
        "mutated-native",
        "mutated-native-alias",
        "shadowed-native",
        "frozen-target-abrupt",
    ),
)
def test_object_assign_producer_rejects_effectful_or_unproven_inputs(
    source: str,
    mode: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if mode == "exact":
        assert expected is not None
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)
    assert not first_partial
    assert not repeated_partial
    if mode == "abrupt":
        assert first_results == repeated_results == []
        assert _incomplete_events(first_context) == _incomplete_events(repeated_context) == []
        return

    _assert_atomic_dynamic_abstention(first_results, first_context, ["/evil", "/evil2"])
    _assert_atomic_dynamic_abstention(repeated_results, repeated_context, ["/evil", "/evil2"])
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            ('const APP={ROUTES:{Home:"/",Admin:"/admin"}};const ROUTES=APP.ROUTES;'),
            ["/", "/admin"],
        ),
        (
            ('const APP={ROUTES:{Home:"/",Admin:"/admin"}};const ROUTES=APP["ROUTES"];'),
            ["/", "/admin"],
        ),
        (
            ('const APP={ROUTES:{Home:"/",Admin:"/admin"}};const {ROUTES}=APP;'),
            ["/", "/admin"],
        ),
        (
            ('const APP={catalog:{Home:"/",Admin:"/admin"}};const {catalog:ROUTES}=APP;'),
            ["/", "/admin"],
        ),
        (
            ('const APP=[{Home:"/",Admin:"/admin"}];const [ROUTES]=APP;'),
            ["/", "/admin"],
        ),
        (
            (
                'const APP={config:{catalog:{Home:"/",Admin:"/admin"}}};'
                "const {config:{catalog:ROUTES}}=APP;"
            ),
            ["/", "/admin"],
        ),
        (
            'const APP={ROUTES:{Home:"/",Admin:"/admin"}};',
            ["/", "/admin"],
        ),
        (
            'module.exports={ROUTES:{Home:"/",Admin:"/admin"}};',
            ["/", "/admin"],
        ),
        (
            'exports.bundle={ROUTES:{Home:"/",Admin:"/admin"}};',
            ["/", "/admin"],
        ),
        (
            ('__webpack_exports__.default={ROUTES:{Home:"/",Admin:"/admin"}};'),
            ["/", "/admin"],
        ),
        (
            ('const APP={config:{ROUTES:{Home:"/",Admin:"/admin"}}};'),
            ["/", "/admin"],
        ),
        (
            'const APP={Pages:{Home:"/",Admin:"/admin"}};',
            ["/", "/admin"],
        ),
    ],
)
def test_exact_aliases_and_inline_route_named_members_are_inventory(
    source: str,
    expected: list[str],
) -> None:
    results, context, partial = _analyze(source)

    assert not partial
    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


def test_inline_member_alias_observes_exact_final_member_state() -> None:
    results, context, _ = _analyze(
        """
        const APP={ROUTES:{Home:"/",Admin:"/stale"}};
        const ROUTES=APP.ROUTES;
        APP.ROUTES.Admin="/admin";
        """
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const APP={get ROUTES(){return {Home:"/evil",Admin:"/evil2"}}};const {ROUTES}=APP;',
            [
                ("ROUTES", "Home", "/evil", '"/evil"'),
                ("ROUTES", "Admin", "/evil2", '"/evil2"'),
            ],
        ),
        (
            'const APP=new Proxy({ROUTES:{Home:"/evil",Admin:"/evil2"}},{});'
            "const ROUTES=APP.ROUTES;",
            [
                ("ROUTES", "Home", "/evil", '"/evil"'),
                ("ROUTES", "Admin", "/evil2", '"/evil2"'),
            ],
        ),
        (
            (
                "const key=runtimeKey();"
                'const APP={[key]:{Home:"/evil",Admin:"/evil2"}};'
                "const {ROUTES}=APP;"
            ),
            None,
        ),
        (
            (
                'const APP={ROUTES:{Home:"/",Admin:"/admin"}};'
                "APP.ROUTES=runtimeRoutes;"
                "const ROUTES=APP.ROUTES;"
            ),
            None,
        ),
        (
            (
                'const APP={ROUTES:{Home:"/",Admin:"/admin"}};'
                "APP.ROUTES.Admin=runtimeRoute();"
                "const ROUTES=APP.ROUTES;"
            ),
            None,
        ),
        (
            'const APP={ROUTES:{Home:"/",Admin:runtimeRoute()}};',
            None,
        ),
        (
            'module.exports={ROUTES:new Proxy({Home:"/evil",Admin:"/evil2"},{})};',
            [
                ("module.exports.ROUTES", "Home", "/evil", '"/evil"'),
                ("module.exports.ROUTES", "Admin", "/evil2", '"/evil2"'),
            ],
        ),
    ],
    ids=(
        "pure-getter",
        "empty-proxy-member",
        "dynamic-key",
        "reassigned-member",
        "dynamic-member",
        "dynamic-value",
        "exported-empty-proxy",
    ),
)
def test_alias_and_nested_inventory_rejects_dynamic_or_effectful_state(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    first_results, first_context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)
    _assert_atomic_dynamic_abstention(first_results, first_context, ["/evil", "/evil2"])
    _assert_atomic_dynamic_abstention(repeated_results, repeated_context, ["/evil", "/evil2"])
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    "source",
    [
        'const e={a:"/a",b:"/b"};',
        'export default {Home:"/",Admin:"/admin"};',
        'const values={a:"application/json",b:"#fff"};',
        'const assets={a:"/assets/logo.svg",b:"/assets/font.woff"};',
        'const paths={only:"/admin"};',
        'const APP={Pages:{only:"/admin"}};',
    ],
)
def test_provenance_free_and_incidental_maps_remain_silent(source: str) -> None:
    results, _context, _ = _analyze(source)

    assert _catalog_values(results) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            ('const B={Home:"/",Admin:"/admin"};const ROUTES=new Map(Object.entries(B));'),
            ["/", "/admin"],
        ),
        (
            ('const B={Home:"/"};const ROUTES=new Map(Object.entries({...B,Admin:"/admin"}));'),
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=new Map(Object.entries(Object.freeze({Home:"/",Admin:"/admin"})));'),
            ["/", "/admin"],
        ),
        (
            (
                'const B={"10":"/ten","2":"/two",Home:"/home"};'
                "const ROUTES=new Map(Object.entries(B));"
            ),
            ["/two", "/ten", "/home"],
        ),
    ],
)
def test_map_accepts_exact_native_object_entries(
    source: str,
    expected: list[str],
) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const B={get Home(){return runtimeRoute()},Admin:'/admin'};"
                "const ROUTES=new Map(Object.entries(B));"
            ),
            None,
        ),
        (
            'const B=new Proxy({Home:"/",Admin:"/admin"},{});'
            "const ROUTES=new Map(Object.entries(B));",
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
        (
            "const ROUTES=new Map(Object.entries(runtimeRoutes));",
            None,
        ),
        (
            (
                "Object.entries=function(){return [['Home','/evil'],['Admin','/evil2']]};"
                "const ROUTES=new Map(Object.entries(runtimeRoutes));"
            ),
            None,
        ),
        (
            (
                "function build(Object){"
                'const ROUTES=new Map(Object.entries({Home:"/evil",Admin:"/evil2"}));'
                "return ROUTES}build(runtimeObject);"
            ),
            None,
        ),
        (
            (
                "Map.prototype.set=function(){return this};"
                'const B={Home:"/",Admin:"/admin"};'
                "const ROUTES=new Map(Object.entries(B));"
            ),
            None,
        ),
    ],
    ids=(
        "runtime-getter",
        "empty-proxy",
        "runtime-source",
        "mutated-native",
        "shadowed-native",
        "mutated-map-prototype",
    ),
)
def test_object_entries_map_rejects_effectful_or_unproven_inputs(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    first_results, first_context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)
    _assert_atomic_dynamic_abstention(first_results, first_context, ["/evil", "/evil2"])
    _assert_atomic_dynamic_abstention(repeated_results, repeated_context, ["/evil", "/evil2"])
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const ROUTES=new Set().add("/").add("/admin");',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=new Set(["/"]).add("/admin").add("/");',
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=new Map().set("Home","/").set("Admin","/admin");'),
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=new Map([["Home","/stale"]]).set("Home","/").set("Admin","/admin");'),
            ["/", "/admin"],
        ),
        (
            'const ROUTES=new Map().set(1,"/").set(2,"/admin");',
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=new Set().add("/").add("/admin");Set.prototype.add=runtimeAdd;'),
            ["/", "/admin"],
        ),
    ],
)
def test_fluent_set_and_map_build_exact_catalogs(
    source: str,
    expected: list[str],
) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=new Set().add("/").add(runtimeRoute());',
        (
            "Set.prototype.add=function(v){return this};"
            'const ROUTES=new Set().add("/evil").add("/evil2");'
        ),
        (
            "function build(Set){"
            'const ROUTES=new Set().add("/evil").add("/evil2");'
            "return ROUTES}build(RuntimeSet);"
        ),
        ('const ROUTES=new Map().set("Home","/").set("Admin",runtimeRoute());'),
        ('const ROUTES=new Map().set(runtimeKey(),"/").set("Admin","/admin");'),
        (
            "Map.prototype.set=function(k,v){return this};"
            'const ROUTES=new Map().set("Home","/evil").set("Admin","/evil2");'
        ),
        (
            "function build(Map){"
            'const ROUTES=new Map().set("Home","/evil").set("Admin","/evil2");'
            "return ROUTES}build(RuntimeMap);"
        ),
        ('const ROUTES=new Set().add("/").add("/admin");ROUTES.add(runtimeRoute());'),
    ],
)
def test_fluent_set_and_map_rejects_dynamic_or_mutated_authority(
    source: str,
) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    [
        (
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/";Routes.Admin="/admin";'
            "}).call(null,Routes||(Routes={}));"
        ),
        ('var e;(0,function(e){e.Home="/";e.Admin="/admin";}).call(null,e||(e={}));'),
    ],
)
def test_exact_native_call_wrapper_recovers_compiler_enum(source: str) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        (
            "Function.prototype.call=function(){return null};"
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/evil";Routes.Admin="/evil2";'
            "}).call(null,Routes||(Routes={}));"
        ),
        (
            "const P=Function.prototype;P.call=runtimeCall;"
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/evil";Routes.Admin="/evil2";'
            "}).call(null,Routes||(Routes={}));"
        ),
        (
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/evil";Routes.Admin="/evil2";'
            "}).call(runtimeThis,Routes||(Routes={}));"
        ),
        (
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/evil";Routes.Admin="/evil2";'
            "}).call(null,Routes||(Routes={}),runtimeValue);"
        ),
        (
            "var Routes;"
            "(function(Routes){"
            'Routes.Home="/";Routes.Admin=runtimeRoute();'
            "}).call(null,Routes||(Routes={}));"
        ),
        ('const e={};(function(e){e.Home="/evil";e.Admin="/evil2";}).call(null,e);'),
    ],
)
def test_compiler_call_wrapper_rejects_unproven_native_or_shape(source: str) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == []
    if "Routes" in source:
        assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const ROUTES=(0,{Home:"/",Admin:"/admin"});',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=(void 0,["/","/admin"]);',
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=true?{Home:"/",Admin:"/admin"}:{Home:"/wrong",Admin:"/wrong2"};'),
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=false?{Home:"/wrong",Admin:"/wrong2"}:{Home:"/",Admin:"/admin"};'),
            ["/", "/admin"],
        ),
        (
            'const ROUTES=Array.of("/","/admin");',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=Array.from(["/","/admin"]);',
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=Object.fromEntries([["Home","/"],["Admin","/admin"]]);'),
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=Object.values(Object.fromEntries([["Home","/"],["Admin","/admin"]]));'),
            ["/", "/admin"],
        ),
        (
            'const ROUTES=new Set(Array.from(["/","/admin"]));',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=(()=>Array.of("/","/admin"))();',
            ["/", "/admin"],
        ),
        (
            (
                "const ROUTES=Object.fromEntries("
                '[["Home","/stale"],["Home","/"],["Admin","/admin"]]'
                ");"
            ),
            ["/", "/admin"],
        ),
    ],
)
def test_bounded_static_forms_build_exact_catalogs(
    source: str,
    expected: list[str],
) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=(sideEffect(),{Home:"/evil",Admin:"/evil2"});',
        (
            "const condition=runtimeFlag();"
            'const ROUTES=condition?{Home:"/evil",Admin:"/evil2"}:'
            '{Home:"/wrong",Admin:"/wrong2"};'
        ),
        ("Array.of=function(){return ['/evil','/evil2']};const ROUTES=Array.of(\"/\",\"/admin\");"),
        (
            "function build(Array){"
            'const ROUTES=Array.of("/evil","/evil2");'
            "return ROUTES}build(RuntimeArray);"
        ),
        (
            "Array.from=function(){return ['/evil','/evil2']};"
            'const ROUTES=Array.from(["/","/admin"]);'
        ),
        "const ROUTES=Array.from(runtimeIterable);",
        (
            "Object.fromEntries=function(){"
            "return {Home:'/evil',Admin:'/evil2'}};"
            "const ROUTES=Object.fromEntries(runtimeEntries);"
        ),
        "const ROUTES=Object.fromEntries(runtimeEntries);",
        ('const ROUTES=Object.fromEntries([["Home","/"],[runtimeKey(),"/admin"]]);'),
        ('const ROUTES=Object.fromEntries([["Home","/"],["Admin",runtimeRoute()]]);'),
    ],
)
def test_bounded_static_forms_reject_dynamic_or_mutated_authority(
    source: str,
) -> None:
    results, context, _ = _analyze(source)

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=Array.of("/a","/b","/c");',
        'const ROUTES=Array.from(["/a","/b","/c"]);',
        ('const ROUTES=Object.fromEntries([["A","/a"],["B","/b"],["C","/c"]]);'),
        'const ROUTES=new Set().add("/a").add("/b").add("/c");',
        ('const ROUTES=new Map().set("A","/a").set("B","/b").set("C","/c");'),
    ],
)
def test_new_static_producers_propagate_atomic_item_cap(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _ = _analyze(source)
    cap_events = [
        event
        for event in _incomplete_events(context)
        if event.get("reason") == "route_catalog_item_budget_exhausted"
    ]

    assert _catalog_values(results) == []
    assert len(cap_events) == 1
    serialized = json.dumps(cap_events, sort_keys=True)
    assert all(value not in serialized for value in ("/a", "/b", "/c"))


@pytest.mark.parametrize(
    ("source", "expected", "members", "source_tokens", "forbidden"),
    [
        (
            (
                "let p='/old';const B={Home:p,Admin:'/admin'};p='/new';"
                "const ROUTES=Object.values({...B});"
            ),
            ["/old", "/admin"],
            ["Home", "Admin"],
            ["'/old'", "'/admin'"],
            ["/new"],
        ),
        (
            (
                "let p='/old';p='/new';const B={Home:p,Admin:'/admin'};"
                "const ROUTES=Object.values({...B});"
            ),
            ["/new", "/admin"],
            ["Home", "Admin"],
            ["'/new'", "'/admin'"],
            ["/old"],
        ),
        (
            (
                "let p='/old';const B={Home:p,Admin:'/admin'};p='/new';"
                "const ROUTES=Object.assign({},B);"
            ),
            ["/old", "/admin"],
            ["Home", "Admin"],
            ["'/old'", "'/admin'"],
            ["/new"],
        ),
        (
            ("let p='/old';const APP={box:{Home:p,Admin:'/admin'}};p='/new';const ROUTES=APP.box;"),
            ["/old", "/admin"],
            ["Home", "Admin"],
            ["'/old'", "'/admin'"],
            ["/new"],
        ),
        (
            "const B={};B.Home='/';B.Admin='/admin';const ROUTES=Object.values({...B});",
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            ("const B={Home:'/',Admin:'/old'};B.Admin='/admin';const ROUTES=Object.assign({},B);"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/old"],
        ),
        (
            (
                "const B={Home:'/',Admin:'/admin'};"
                "const ROUTES=Object.values({...B});B.Admin='/later';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/later"],
        ),
        (
            (
                "const B={Home:'/',Admin:'/admin'};"
                "const ROUTES=Object.assign({},B);B.Admin='/later';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/later"],
        ),
        (
            ("const t={Home:'/'};const ROUTES=Object.assign(t,{Admin:'/stale'});t.Admin='/admin';"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/stale"],
        ),
        (
            ("const s={Admin:'/stale'};const ROUTES=Object.assign({Home:'/'},s);s.Admin='/later';"),
            ["/", "/stale"],
            ["Home", "Admin"],
            ["'/'", "'/stale'"],
            ["/later"],
        ),
        (
            (
                "const t={Home:'/'};const ROUTES=Object.assign(t,{Admin:'/stale'});"
                "const a=t;a.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/stale"],
        ),
        (
            (
                "const APP={primary:{Home:'/',Admin:'/admin'},"
                "secondary:{Home:'/wrong',Admin:'/wrong2'}};"
                "let k='primary';const ROUTES=APP[k];k='secondary';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/wrong", "/wrong2"],
        ),
        (
            (
                "const APP={primary:{Home:'/',Admin:'/admin'},"
                "secondary:{Home:'/wrong',Admin:'/wrong2'}};"
                "let k='secondary';k='primary';const ROUTES=APP[k];"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            ["/wrong", "/wrong2"],
        ),
        (
            (
                "let k='Home';const B={[k]:'/',Admin:'/admin'};k='Other';"
                "const ROUTES=Object.values({...B});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "let k='Other';k='Home';const B={[k]:'/',Admin:'/admin'};"
                "const ROUTES=Object.values({...B});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "const v=Object.values;Object.values=runtimeValues;Object.values=v;"
                "const ROUTES=Object.values({Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "const values=Object.values;Object.values=runtimeValues;"
                "const ROUTES=values({Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "const assign=Object.assign;Object.assign=runtimeAssign;"
                "const ROUTES=assign({},{Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "const a=Object.assign;Object.assign=runtimeAssign;Object.assign=a;"
                "const ROUTES=Object.assign({},{Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
        (
            (
                "const d=Object.getOwnPropertyDescriptor(Object,'values');"
                "Object.values=runtimeValues;Object.defineProperty(Object,'values',d);"
                "const ROUTES=Object.values({Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            [],
        ),
    ],
)
def test_temporal_catalog_snapshots_and_native_restore_are_exact(
    source: str,
    expected: list[str],
    members: list[str],
    source_tokens: list[str],
    forbidden: list[str],
) -> None:
    results, context, partial = _analyze(source)
    _assert_exact_catalog_results(
        source,
        results,
        context,
        partial,
        expected=expected,
        members=members,
        source_tokens=source_tokens,
    )
    assert all(value not in _catalog_values(results) for value in forbidden)


@pytest.mark.parametrize(
    ("source", "private_values"),
    [
        (
            ("const B={};B.Home='/';B.Admin=runtimeRoute();const ROUTES=Object.values({...B});"),
            ["/"],
        ),
        (
            (
                "const t={Home:'/'};const ROUTES=Object.assign(t,{Admin:'/stale'});"
                "t.Admin=runtimeRoute();"
            ),
            ["/", "/stale"],
        ),
        (
            ("const APP={primary:{Home:'/',Admin:'/admin'}};const ROUTES=APP[runtimeKey()];"),
            ["/", "/admin"],
        ),
        (
            (
                "let k=runtimeKey();const B={[k]:'/',Admin:'/admin'};"
                "const ROUTES=Object.values({...B});"
            ),
            ["/", "/admin"],
        ),
        (
            ("Object.values=runtimeValues;const ROUTES=Object.values({Home:'/',Admin:'/admin'});"),
            ["/", "/admin"],
        ),
        (
            (
                "Object.assign=runtimeAssign;"
                "const ROUTES=Object.assign({},{Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
        ),
        (
            (
                "Object.values=runtimeValues;const values=Object.values;"
                "const ROUTES=values({Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
        ),
        (
            (
                "Object.assign=runtimeAssign;const assign=Object.assign;"
                "const ROUTES=assign({},{Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
        ),
        (
            (
                "const d=runtimeDescriptor();Object.values=runtimeValues;"
                "Object.defineProperty(Object,'values',d);"
                "const ROUTES=Object.values({Home:'/',Admin:'/admin'});"
            ),
            ["/", "/admin"],
        ),
    ],
)
def test_temporal_or_ambiguous_catalog_state_abstains_atomically(
    source: str,
    private_values: list[str],
) -> None:
    results, context, _ = _analyze(source)

    _assert_atomic_dynamic_abstention(results, context, private_values)


@pytest.mark.parametrize(
    (
        "source",
        "expected",
        "members",
        "source_tokens",
        "declaration_name",
        "forbidden",
    ),
    [
        (
            "const APP={...{ROUTES:{Home:'/',Admin:'/admin'}}};",
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            [],
        ),
        (
            "const k='ROUTES';const APP={[k]:{Home:'/',Admin:'/admin'}};",
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            [],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'}};const CFG=APP;"
                "CFG.ROUTES.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/stale"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/old',Admin:'/stale'}};const CFG=APP;"
                "CFG.ROUTES={Home:'/',Admin:'/admin'};"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/old", "/stale"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'}};const CFG={...APP};"
                "CFG.ROUTES.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/stale"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'}};"
                "const CFG=Object.assign({},APP);CFG.ROUTES.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/stale"],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/stale'}};"
                "const ROUTES=APP.catalog;APP.catalog.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            ["/stale"],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/stale'}};"
                "const {catalog:ROUTES}=APP;APP.catalog.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            ["/stale"],
        ),
        (
            ("const APP=[{Home:'/',Admin:'/stale'}];const [ROUTES]=APP;APP[0].Admin='/admin';"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            ["/stale"],
        ),
        (
            (
                "const APP=[{Home:'/',Admin:'/admin'}];const [ROUTES]=APP;"
                "Array.prototype[Symbol.iterator]=runtimeIterator;"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            [],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/old'}};"
                "const ROUTES=APP.catalog;"
                "APP.catalog={Home:'/new',Admin:'/new-admin'};"
            ),
            ["/", "/old"],
            ["Home", "Admin"],
            ["'/'", "'/old'"],
            "ROUTES",
            ["/new", "/new-admin"],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/old'}};"
                "const {catalog:ROUTES}=APP;"
                "APP.catalog={Home:'/new',Admin:'/new-admin'};"
            ),
            ["/", "/old"],
            ["Home", "Admin"],
            ["'/'", "'/old'"],
            "ROUTES",
            ["/new", "/new-admin"],
        ),
        (
            (
                "const APP=[{Home:'/',Admin:'/old'}];const [ROUTES]=APP;"
                "APP[0]={Home:'/new',Admin:'/new-admin'};"
            ),
            ["/", "/old"],
            ["Home", "Admin"],
            ["'/'", "'/old'"],
            "ROUTES",
            ["/new", "/new-admin"],
        ),
        (
            "const APP={};const {missing:ROUTES={Home:'/',Admin:'/admin'}}=APP;",
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            [],
        ),
        (
            ("const APP={missing:void 0};const {missing:ROUTES={Home:'/',Admin:'/admin'}}=APP;"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "ROUTES",
            [],
        ),
        (
            (
                "const APP=Object.freeze({ROUTES:{Home:'/',Admin:'/old'}});"
                "APP.ROUTES={Home:'/',Admin:'/new'};"
            ),
            ["/", "/old"],
            ["Home", "Admin"],
            ["'/'", "'/old'"],
            "APP.ROUTES",
            ["/new"],
        ),
        (
            (
                "const APP=Object.freeze({ROUTES:{Home:'/',Admin:'/old'}});"
                "APP.ROUTES.Admin='/admin';"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/old"],
        ),
        (
            (
                "const APP=Object.seal({ROUTES:{Home:'/',Admin:'/old'}});"
                "APP.ROUTES={Home:'/',Admin:'/admin'};"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/old"],
        ),
        (
            (
                "const APP=Object.preventExtensions({ROUTES:{Home:'/',Admin:'/old'}});"
                "APP.ROUTES={Home:'/',Admin:'/admin'};"
            ),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            ["/old"],
        ),
        (
            ("const APP={ROUTES:{Home:'/',Admin:'/admin'},count:1};Object.values(APP);"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            [],
        ),
        (
            ("const APP={ROUTES:{Home:'/',Admin:'/admin'},count:1};Object.entries(APP);"),
            ["/", "/admin"],
            ["Home", "Admin"],
            ["'/'", "'/admin'"],
            "APP.ROUTES",
            [],
        ),
    ],
)
def test_nested_catalog_identity_and_authority_are_exact(
    source: str,
    expected: list[str],
    members: list[str],
    source_tokens: list[str],
    declaration_name: str,
    forbidden: list[str],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_results(
        source,
        results,
        context,
        partial,
        expected=expected,
        members=members,
        source_tokens=source_tokens,
        declaration_name=declaration_name,
    )
    assert all(value not in _catalog_values(results) for value in forbidden)


@pytest.mark.parametrize(
    ("source", "private_values"),
    [
        (
            ("const APP={ROUTES:{Home:'/',Admin:'/admin'},...runtimeConfig};"),
            ["/", "/admin"],
        ),
        (
            ("const APP={...runtimeConfig,ROUTES:{Home:'/',Admin:'/admin'}};"),
            ["/", "/admin"],
        ),
        (
            ("const APP={ROUTES:{Home:'/',Admin:'/admin'},[runtimeKey()]:runtimeValue};"),
            ["/", "/admin"],
        ),
        (
            ("const APP={[runtimeKey()]:runtimeValue,ROUTES:{Home:'/',Admin:'/admin'}};"),
            ["/", "/admin"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'}};const CFG=APP;"
                "CFG.ROUTES.Admin=runtimeRoute();"
            ),
            ["/", "/stale"],
        ),
        (
            ("const APP={ROUTES:{Home:'/',Admin:'/admin'}};const CFG=APP;consume(CFG);"),
            ["/", "/admin"],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/stale'}};"
                "const ROUTES=APP.catalog;APP.catalog.Admin=runtimeRoute();"
            ),
            ["/", "/stale"],
        ),
        (
            (
                "const APP={catalog:{Home:'/',Admin:'/stale'}};"
                "const {catalog:ROUTES}=APP;APP.catalog.Admin=runtimeRoute();"
            ),
            ["/", "/stale"],
        ),
        (
            (
                "const APP=[{Home:'/',Admin:'/stale'}];const [ROUTES]=APP;"
                "APP[0].Admin=runtimeRoute();"
            ),
            ["/", "/stale"],
        ),
        (
            (
                "Array.prototype[Symbol.iterator]=runtimeIterator;"
                "const APP=[{Home:'/evil',Admin:'/evil2'}];const [ROUTES]=APP;"
            ),
            ["/evil", "/evil2"],
        ),
        (
            (
                "const APP={missing:runtimeRoutes};"
                "const {missing:ROUTES={Home:'/',Admin:'/admin'}}=APP;"
            ),
            ["/", "/admin"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'},"
                "get poison(){APP.ROUTES.Admin=runtimeRoute();return 0}};"
                "Object.values(APP);"
            ),
            ["/", "/stale"],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/',Admin:'/stale'},"
                "get poison(){APP.ROUTES.Admin=runtimeRoute();return 0}};"
                "Object.entries(APP);"
            ),
            ["/", "/stale"],
        ),
    ],
)
def test_nested_catalog_unknown_identity_or_authority_abstains(
    source: str,
    private_values: list[str],
) -> None:
    results, context, _ = _analyze(source)

    _assert_atomic_dynamic_abstention(results, context, private_values)


@pytest.mark.parametrize("defined_value", ["null", "false", "0"])
def test_defined_destructured_value_does_not_trigger_catalog_default(
    defined_value: str,
) -> None:
    source = (
        f"const APP={{missing:{defined_value}}};"
        "const {missing:ROUTES={Home:'/',Admin:'/admin'}}=APP;"
    )

    results, context, partial = _analyze(source)

    assert not partial
    assert results == []
    assert _incomplete_events(context) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "const ROUTES=Object.values({A:'/small-a',B:'/small-b'});"
            "const ADMIN_ROUTES=Object.values({A:'/large-a',B:'/large-b',C:'/large-c'});"
        ),
        (
            "const ADMIN_ROUTES=Object.values({A:'/large-a',B:'/large-b',C:'/large-c'});"
            "const ROUTES=Object.values({A:'/small-a',B:'/small-b'});"
        ),
        (
            "const ROUTES=Object.assign({},{A:'/small-a',B:'/small-b'});"
            "const ADMIN_ROUTES=Object.assign("
            "{},{A:'/large-a',B:'/large-b',C:'/large-c'});"
        ),
        (
            "const ADMIN_ROUTES=Object.assign("
            "{},{A:'/large-a',B:'/large-b',C:'/large-c'});"
            "const ROUTES=Object.assign({},{A:'/small-a',B:'/small-b'});"
        ),
        (
            "const APP={ROUTES:{A:'/small-a',B:'/small-b'},"
            "ADMIN_ROUTES:{A:'/large-a',B:'/large-b',C:'/large-c'}};"
        ),
        (
            "const APP={ADMIN_ROUTES:{A:'/large-a',B:'/large-b',C:'/large-c'},"
            "ROUTES:{A:'/small-a',B:'/small-b'}};"
        ),
    ],
)
def test_new_ui3_catalog_groups_preserve_cap_order_invariance(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _ = _analyze(source)
    events = _incomplete_events(context)

    assert _catalog_values(results) == ["/small-a", "/small-b"]
    assert len(events) == 1
    assert events[0].get("reason") == "route_catalog_item_budget_exhausted"
    assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(events, sort_keys=True)
    assert all(
        value not in serialized
        for value in (
            "/small-a",
            "/small-b",
            "/large-a",
            "/large-b",
            "/large-c",
        )
    )


@pytest.mark.parametrize(
    "copy_expression",
    ["{...APP}", "Object.assign({},APP)"],
)
def test_shallow_parent_copy_does_not_share_whole_catalog_replacement(
    copy_expression: str,
) -> None:
    source = (
        "const APP={ROUTES:{Home:'/',Admin:'/old'}};"
        f"const CFG={copy_expression};"
        "CFG.ROUTES={Home:'/copy',Admin:'/admin'};"
    )

    results, context, partial = _analyze(source)
    catalogs = _catalog_results(results)

    assert not partial
    assert results == catalogs
    assert _catalog_values(results) == ["/", "/old", "/copy", "/admin"]
    expected = [
        ("APP.ROUTES", "Home", "/", "'/'"),
        ("APP.ROUTES", "Admin", "/old", "'/old'"),
        ("CFG.ROUTES", "Home", "/copy", "'/copy'"),
        ("CFG.ROUTES", "Admin", "/admin", "'/admin'"),
    ]
    assert [(result.line, result.column) for result in catalogs] == [
        (1, source.index(token)) for _declaration, _member, _value, token in expected
    ]
    for result, (declaration, member, value, _token) in zip(
        catalogs,
        expected,
        strict=True,
    ):
        sensitive = value == "/admin"
        tags = ["route", "client-route", "static-catalog", "route_catalog"]
        if sensitive:
            tags.extend(("sensitive-route", "sensitive"))
        assert result.rule_id == "route-detector"
        assert result.category is Category.ENDPOINT
        assert result.confidence is Confidence.MEDIUM
        assert result.value_type == "client_route"
        assert result.ast_node_type == "Literal"
        assert result.tags == tags
        assert result.metadata == {
            "framework": "static-catalog",
            "raw_path": value,
            "parent_path": "",
            "component": None,
            "chunk": None,
            "redirect_to": None,
            "kind": "route_catalog",
            "declaration_name": declaration,
            "member_name": member,
            "resolution_status": "static",
            "catalog_size": 2,
            "sensitive": sensitive,
            "reachability": "unknown",
        }
    assert _incomplete_events(context) == []


def test_inline_discovery_static_work_boundary_is_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", 20)

    def source_with_padding(count: int) -> str:
        properties = [f"p{index}:{index}" for index in range(count)]
        properties.append("ROUTES:{A:'/a',B:'/b'}")
        return "const APP={" + ",".join(properties) + "};"

    at_results, at_context, _ = _analyze(source_with_padding(9))
    over_results, over_context, _ = _analyze(source_with_padding(10))
    over_events = _incomplete_events(over_context)

    assert _catalog_values(at_results) == ["/a", "/b"]
    assert _incomplete_events(at_context) == []
    assert _catalog_values(over_results) == []
    assert len(over_events) == 1
    assert over_events[0].get("reason") == "route_static_resolution_budget_exhausted"
    assert set(over_events[0]) == {
        "component",
        "reason",
        "partial_results",
        "work",
        "max_work",
    }
    assert over_events[0].get("work") == 21
    assert over_events[0].get("max_work") == 20
    assert _nested_keys(over_events) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(over_events, sort_keys=True)
    assert all(value not in serialized for value in ("/a", "/b"))


def test_route_catalog_signatures_are_repeatable_and_permutation_stable() -> None:
    first = (
        "const ROUTES={Home:'/',Admin:'/admin'};"
        "const BILLING_ROUTES={List:'/billing',Detail:'/billing/:id'};"
    )
    permuted = (
        "const BILLING_ROUTES={List:'/billing',Detail:'/billing/:id'};"
        "const ROUTES={Home:'/',Admin:'/admin'};"
    )

    first_results, first_context, _ = _analyze(first)
    repeated_results, repeated_context, _ = _analyze(first)
    permuted_results, permuted_context, _ = _analyze(permuted)

    assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
        repeated_results
    )
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context) == []

    def semantic_signature(results: list[RuleResult]) -> list[tuple[object, ...]]:
        return sorted(
            (
                result.metadata.get("declaration_name"),
                result.metadata.get("member_name"),
                result.extracted_value,
                result.rule_id,
                result.category,
                result.confidence,
                result.value_type,
                tuple(result.tags),
            )
            for result in results
        )

    assert semantic_signature(first_results) == semantic_signature(permuted_results)
    assert _incomplete_events(permuted_context) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let p='/direct-object-old';"
                "const ROUTES={Home:p,Panel:'/direct-object-stable'};"
                "p='/direct-object-new';"
            ),
            [
                ("ROUTES", "Home", "/direct-object-old", "'/direct-object-old'"),
                (
                    "ROUTES",
                    "Panel",
                    "/direct-object-stable",
                    "'/direct-object-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/direct-object-unused';p='/direct-object-before';"
                "const ROUTES={Home:p,Panel:'/direct-object-before-stable'};"
            ),
            [
                (
                    "ROUTES",
                    "Home",
                    "/direct-object-before",
                    "'/direct-object-before'",
                ),
                (
                    "ROUTES",
                    "Panel",
                    "/direct-object-before-stable",
                    "'/direct-object-before-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/nested-object-old';"
                "const APP={ROUTES:{Home:p,Panel:'/nested-object-stable'}};"
                "p='/nested-object-new';"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/nested-object-old",
                    "'/nested-object-old'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/nested-object-stable",
                    "'/nested-object-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/nested-object-unused';p='/nested-object-before';"
                "const APP={ROUTES:{Home:p,Panel:'/nested-object-before-stable'}};"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/nested-object-before",
                    "'/nested-object-before'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/nested-object-before-stable",
                    "'/nested-object-before-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/direct-array-old';"
                "const ROUTES=[p,'/direct-array-stable'];p='/direct-array-new';"
            ),
            [
                ("ROUTES", "0", "/direct-array-old", "'/direct-array-old'"),
                (
                    "ROUTES",
                    "1",
                    "/direct-array-stable",
                    "'/direct-array-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/direct-array-unused';p='/direct-array-before';"
                "const ROUTES=[p,'/direct-array-before-stable'];"
            ),
            [
                (
                    "ROUTES",
                    "0",
                    "/direct-array-before",
                    "'/direct-array-before'",
                ),
                (
                    "ROUTES",
                    "1",
                    "/direct-array-before-stable",
                    "'/direct-array-before-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/nested-array-old';"
                "const APP={ROUTES:[p,'/nested-array-stable']};p='/nested-array-new';"
            ),
            [
                (
                    "APP.ROUTES",
                    "0",
                    "/nested-array-old",
                    "'/nested-array-old'",
                ),
                (
                    "APP.ROUTES",
                    "1",
                    "/nested-array-stable",
                    "'/nested-array-stable'",
                ),
            ],
        ),
        (
            (
                "let p='/nested-array-unused';p='/nested-array-before';"
                "const APP={ROUTES:[p,'/nested-array-before-stable']};"
            ),
            [
                (
                    "APP.ROUTES",
                    "0",
                    "/nested-array-before",
                    "'/nested-array-before'",
                ),
                (
                    "APP.ROUTES",
                    "1",
                    "/nested-array-before-stable",
                    "'/nested-array-before-stable'",
                ),
            ],
        ),
        (
            (
                "let k='ROUTES';"
                "const APP={[k]:{Home:'/computed-key-old-a',Panel:'/computed-key-old-b'}};"
                "k='OTHER';"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/computed-key-old-a",
                    "'/computed-key-old-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/computed-key-old-b",
                    "'/computed-key-old-b'",
                ),
            ],
        ),
        (
            (
                "let k='OTHER';k='ROUTES';"
                "const APP={[k]:{Home:'/computed-key-before-a',"
                "Panel:'/computed-key-before-b'}};"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/computed-key-before-a",
                    "'/computed-key-before-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/computed-key-before-b",
                    "'/computed-key-before-b'",
                ),
            ],
        ),
        (
            (
                "let k='Home';"
                "const ROUTES={[k]:'/member-key-old-a',Panel:'/member-key-old-b'};"
                "k='Other';"
            ),
            [
                ("ROUTES", "Home", "/member-key-old-a", "'/member-key-old-a'"),
                ("ROUTES", "Panel", "/member-key-old-b", "'/member-key-old-b'"),
            ],
        ),
        (
            (
                "let k='Other';k='Home';"
                "const ROUTES={[k]:'/member-key-before-a',Panel:'/member-key-before-b'};"
            ),
            [
                (
                    "ROUTES",
                    "Home",
                    "/member-key-before-a",
                    "'/member-key-before-a'",
                ),
                (
                    "ROUTES",
                    "Panel",
                    "/member-key-before-b",
                    "'/member-key-before-b'",
                ),
            ],
        ),
    ],
)
def test_catalog_creation_snapshots_are_source_ordered(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let R={Home:'/child-member-home',Panel:'/child-member-old'};"
                "const APP={ROUTES:R};R.Panel='/child-member-new';"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/child-member-home",
                    "'/child-member-home'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/child-member-new",
                    "'/child-member-new'",
                ),
            ],
        ),
        (
            (
                "let R={Home:'/child-rebind-home',Panel:'/child-rebind-old'};"
                "const APP={ROUTES:R};"
                "R={Home:'/child-replacement-home',Panel:'/child-replacement-panel'};"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/child-rebind-home",
                    "'/child-rebind-home'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/child-rebind-old",
                    "'/child-rebind-old'",
                ),
            ],
        ),
        (
            (
                "let R={Home:'/child-before-home',Panel:'/child-before-old'};"
                "R.Panel='/child-before-new';const APP={ROUTES:R};"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/child-before-home",
                    "'/child-before-home'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/child-before-new",
                    "'/child-before-new'",
                ),
            ],
        ),
        (
            (
                "let R={Home:'/child-dynamic-rebind-home',"
                "Panel:'/child-dynamic-rebind-panel'};"
                "const APP={ROUTES:R};R=runtimeRoutes;"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/child-dynamic-rebind-home",
                    "'/child-dynamic-rebind-home'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/child-dynamic-rebind-panel",
                    "'/child-dynamic-rebind-panel'",
                ),
            ],
        ),
    ],
)
def test_referenced_child_identity_distinguishes_member_write_from_rebind(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


def test_referenced_child_dynamic_member_write_abstains_atomically() -> None:
    source = (
        "let R={Home:'/child-dynamic-home',Panel:'/child-dynamic-old'};"
        "const APP={ROUTES:R};R.Panel=runtimeRoute();"
    )

    results, context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)

    _assert_atomic_dynamic_abstention(
        results,
        context,
        ["/child-dynamic-home", "/child-dynamic-old"],
    )
    _assert_atomic_dynamic_abstention(
        repeated_results,
        repeated_context,
        ["/child-dynamic-home", "/child-dynamic-old"],
    )
    assert _incomplete_events(context) == _incomplete_events(repeated_context)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={ROUTES:{Home:'/spread-app-a',Panel:'/spread-app-b'}};"
                "const CFG={...APP,ROUTES:{Home:'/spread-own-a',Panel:'/spread-own-old'}};"
                "CFG.ROUTES.Panel='/spread-own-final';"
            ),
            [
                ("APP.ROUTES", "Home", "/spread-app-a", "'/spread-app-a'"),
                ("APP.ROUTES", "Panel", "/spread-app-b", "'/spread-app-b'"),
                ("CFG.ROUTES", "Home", "/spread-own-a", "'/spread-own-a'"),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/spread-own-final",
                    "'/spread-own-final'",
                ),
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/spread-final-a',Panel:'/spread-final-b'}};"
                "const CFG={ROUTES:{Home:'/spread-stale-a',Panel:'/spread-stale-b'},...APP};"
                "CFG.ROUTES.Panel='/spread-final-after';"
            ),
            [
                ("APP.ROUTES", "Home", "/spread-final-a", "'/spread-final-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/spread-final-after",
                    "'/spread-final-after'",
                ),
            ],
        ),
        (
            (
                "const A={ROUTES:{Home:'/multi-a-1',Panel:'/multi-a-2'}};"
                "const B={ROUTES:{Home:'/multi-b-1',Panel:'/multi-b-2'}};"
                "const CFG={...A,ROUTES:{Home:'/multi-own-1',Panel:'/multi-own-2'},...B};"
            ),
            [
                ("A.ROUTES", "Home", "/multi-a-1", "'/multi-a-1'"),
                ("A.ROUTES", "Panel", "/multi-a-2", "'/multi-a-2'"),
                ("B.ROUTES", "Home", "/multi-b-1", "'/multi-b-1'"),
                ("B.ROUTES", "Panel", "/multi-b-2", "'/multi-b-2'"),
            ],
        ),
        (
            (
                "const A={ROUTES:{Home:'/multi-tail-a-1',Panel:'/multi-tail-a-2'}};"
                "const B={ROUTES:{Home:'/multi-tail-b-1',Panel:'/multi-tail-b-2'}};"
                "const CFG={...A,...B,ROUTES:{Home:'/multi-tail-own-1',"
                "Panel:'/multi-tail-own-2'}};"
            ),
            [
                ("A.ROUTES", "Home", "/multi-tail-a-1", "'/multi-tail-a-1'"),
                ("A.ROUTES", "Panel", "/multi-tail-a-2", "'/multi-tail-a-2'"),
                ("B.ROUTES", "Home", "/multi-tail-b-1", "'/multi-tail-b-1'"),
                ("B.ROUTES", "Panel", "/multi-tail-b-2", "'/multi-tail-b-2'"),
                (
                    "CFG.ROUTES",
                    "Home",
                    "/multi-tail-own-1",
                    "'/multi-tail-own-1'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/multi-tail-own-2",
                    "'/multi-tail-own-2'",
                ),
            ],
        ),
    ],
)
def test_object_spread_catalog_slots_follow_source_order(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP=Object.assign({},"
                "{ROUTES:{Home:'/assign-inline-a',Panel:'/assign-inline-b'}});"
            ),
            [
                ("APP.ROUTES", "Home", "/assign-inline-a", "'/assign-inline-a'"),
                ("APP.ROUTES", "Panel", "/assign-inline-b", "'/assign-inline-b'"),
            ],
        ),
        (
            (
                "const BASE={ROUTES:{Home:'/assign-base-a',Panel:'/assign-base-b'}};"
                "const APP=Object.assign({},BASE,"
                "{ROUTES:{Home:'/assign-own-a',Panel:'/assign-own-b'}});"
            ),
            [
                ("BASE.ROUTES", "Home", "/assign-base-a", "'/assign-base-a'"),
                ("BASE.ROUTES", "Panel", "/assign-base-b", "'/assign-base-b'"),
                ("APP.ROUTES", "Home", "/assign-own-a", "'/assign-own-a'"),
                ("APP.ROUTES", "Panel", "/assign-own-b", "'/assign-own-b'"),
            ],
        ),
        (
            (
                "const BASE={ROUTES:{Home:'/assign-final-a',Panel:'/assign-final-b'}};"
                "const APP=Object.assign({},"
                "{ROUTES:{Home:'/assign-stale-a',Panel:'/assign-stale-b'}},BASE);"
                "APP.ROUTES.Panel='/assign-final-after';"
            ),
            [
                ("BASE.ROUTES", "Home", "/assign-final-a", "'/assign-final-a'"),
                (
                    "BASE.ROUTES",
                    "Panel",
                    "/assign-final-after",
                    "'/assign-final-after'",
                ),
            ],
        ),
    ],
)
def test_object_assign_inline_catalog_slots_follow_source_order(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    "copy_expression",
    ["{...APP}", "Object.assign({},APP)"],
)
@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={config:{ROUTES:{Home:'/shared-old-a',Panel:'/shared-old-b'}}};"
                "const CFG={...APP};"
                "CFG.config.ROUTES={Home:'/shared-new-a',Panel:'/shared-new-b'};"
            ),
            [
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/shared-new-a",
                    "'/shared-new-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/shared-new-b",
                    "'/shared-new-b'",
                ),
            ],
        ),
        (
            (
                "const APP={config:{ROUTES:{Home:'/detach-old-a',Panel:'/detach-old-b'}}};"
                "const CFG={...APP};"
                "CFG.config={ROUTES:{Home:'/detach-new-a',Panel:'/detach-new-b'}};"
            ),
            [
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/detach-old-a",
                    "'/detach-old-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/detach-old-b",
                    "'/detach-old-b'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Home",
                    "/detach-new-a",
                    "'/detach-new-a'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Panel",
                    "/detach-new-b",
                    "'/detach-new-b'",
                ),
            ],
        ),
        (
            (
                "const APP={config:{ROUTES:{Home:'/inner-shared-a',Panel:'/inner-old'}}};"
                "const CFG={...APP};CFG.config.ROUTES.Panel='/inner-final';"
            ),
            [
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/inner-shared-a",
                    "'/inner-shared-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/inner-final",
                    "'/inner-final'",
                ),
            ],
        ),
    ],
)
def test_shallow_copy_intermediate_identity_and_slot_ownership_are_distinct(
    copy_expression: str,
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    source = source.replace("{...APP}", copy_expression)
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    "copy_expression",
    ["{...APP}", "Object.assign({},APP)"],
)
@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let APP={ROUTES:{Home:'/source-leaf-old-a',"
                "Panel:'/source-leaf-old-b'}};"
                "const CFG={...APP};"
                "APP.ROUTES={Home:'/source-leaf-new-a',"
                "Panel:'/source-leaf-new-b'};"
                "CFG.ROUTES.Panel='/source-leaf-old-final';"
            ),
            [
                (
                    "CFG.ROUTES",
                    "Home",
                    "/source-leaf-old-a",
                    "'/source-leaf-old-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/source-leaf-old-final",
                    "'/source-leaf-old-final'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/source-leaf-new-a",
                    "'/source-leaf-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/source-leaf-new-b",
                    "'/source-leaf-new-b'",
                ),
            ],
        ),
        (
            (
                "let APP={config:{ROUTES:{Home:'/source-inner-old-a',"
                "Panel:'/source-inner-old-b'}}};"
                "const CFG={...APP};"
                "APP.config={ROUTES:{Home:'/source-inner-new-a',"
                "Panel:'/source-inner-new-b'}};"
                "CFG.config.ROUTES.Panel='/source-inner-old-final';"
            ),
            [
                (
                    "CFG.config.ROUTES",
                    "Home",
                    "/source-inner-old-a",
                    "'/source-inner-old-a'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Panel",
                    "/source-inner-old-final",
                    "'/source-inner-old-final'",
                ),
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/source-inner-new-a",
                    "'/source-inner-new-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/source-inner-new-b",
                    "'/source-inner-new-b'",
                ),
            ],
        ),
    ],
)
def test_source_slot_rebind_preserves_shallow_copied_object_identity(
    copy_expression: str,
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    source = source.replace("{...APP}", copy_expression)
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let R={Home:'/external-app-old-a',Panel:'/external-app-old-b'};"
                "const APP={ROUTES:R};"
                "APP.ROUTES={Home:'/external-app-new-a',Panel:'/external-app-new-b'};"
                "R.Panel='/external-app-old-final';"
            ),
            [
                ("R", "Home", "/external-app-old-a", "'/external-app-old-a'"),
                (
                    "R",
                    "Panel",
                    "/external-app-old-final",
                    "'/external-app-old-final'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/external-app-new-a",
                    "'/external-app-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/external-app-new-b",
                    "'/external-app-new-b'",
                ),
            ],
        ),
        (
            (
                "let R={Home:'/external-r-old-a',Panel:'/external-r-old-b'};"
                "const APP={ROUTES:R};"
                "R={Home:'/external-r-new-a',Panel:'/external-r-new-b'};"
                "APP.ROUTES.Panel='/external-r-old-final';"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/external-r-old-a",
                    "'/external-r-old-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/external-r-old-final",
                    "'/external-r-old-final'",
                ),
            ],
        ),
    ],
)
def test_external_child_rebind_preserves_the_still_referenced_object(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const BASE={ROUTES:{Home:'/promote-leaf-old-a',"
                "Panel:'/promote-leaf-old-b'}};"
                "let APP={config:{...BASE}};"
                "const CFG={...APP};"
                "APP.config={ROUTES:{Home:'/promote-leaf-new-a',"
                "Panel:'/promote-leaf-new-b'}};"
                "CFG.config.ROUTES.Panel='/promote-leaf-old-final';"
            ),
            [
                (
                    "BASE.ROUTES",
                    "Home",
                    "/promote-leaf-old-a",
                    "'/promote-leaf-old-a'",
                ),
                (
                    "BASE.ROUTES",
                    "Panel",
                    "/promote-leaf-old-final",
                    "'/promote-leaf-old-final'",
                ),
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/promote-leaf-new-a",
                    "'/promote-leaf-new-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/promote-leaf-new-b",
                    "'/promote-leaf-new-b'",
                ),
            ],
        ),
        (
            (
                "const BASE={config:{ROUTES:{Home:'/promote-object-old-a',"
                "Panel:'/promote-object-old-b'}}};"
                "let APP={shell:{...BASE}};"
                "const CFG={...APP};"
                "APP.shell={config:{ROUTES:{Home:'/promote-object-new-a',"
                "Panel:'/promote-object-new-b'}}};"
                "CFG.shell.config.ROUTES.Panel='/promote-object-old-final';"
            ),
            [
                (
                    "BASE.config.ROUTES",
                    "Home",
                    "/promote-object-old-a",
                    "'/promote-object-old-a'",
                ),
                (
                    "BASE.config.ROUTES",
                    "Panel",
                    "/promote-object-old-final",
                    "'/promote-object-old-final'",
                ),
                (
                    "APP.shell.config.ROUTES",
                    "Home",
                    "/promote-object-new-a",
                    "'/promote-object-new-a'",
                ),
                (
                    "APP.shell.config.ROUTES",
                    "Panel",
                    "/promote-object-new-b",
                    "'/promote-object-new-b'",
                ),
            ],
        ),
        (
            (
                "let APP={ROUTES:{Home:'/promote-ident-old-a',"
                "Panel:'/promote-ident-old-b'}};"
                "const RR=APP.ROUTES;"
                "APP.ROUTES={Home:'/promote-ident-new-a',"
                "Panel:'/promote-ident-new-b'};"
                "RR.Panel='/promote-ident-old-final';"
            ),
            [
                (
                    "RR",
                    "Home",
                    "/promote-ident-old-a",
                    "'/promote-ident-old-a'",
                ),
                (
                    "RR",
                    "Panel",
                    "/promote-ident-old-final",
                    "'/promote-ident-old-final'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/promote-ident-new-a",
                    "'/promote-ident-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/promote-ident-new-b",
                    "'/promote-ident-new-b'",
                ),
            ],
        ),
    ],
)
def test_source_slot_promotion_rebases_every_surviving_identity_edge(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    "source",
    [
        (
            "let R={Home:'/detach-source-old-a',Panel:'/detach-source-old-b'};"
            "const APP={ROUTES:R};"
            "R={Home:'/detach-source-new-a',Panel:'/detach-source-new-b'};"
            "R.Panel='/detach-source-new-final';"
        ),
        (
            "let R={Home:'/detach-dynamic-old-a',Panel:'/detach-dynamic-old-b'};"
            "const APP={ROUTES:R};"
            "R=runtimeRoutes;R.Panel=runtimeRoute();"
        ),
    ],
)
def test_external_source_binding_rebind_detaches_before_later_member_writes(
    source: str,
) -> None:
    old_prefix = "/detach-dynamic-old" if "dynamic" in source else "/detach-source-old"
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(
        source,
        results,
        context,
        partial,
        [
            (
                "APP.ROUTES",
                "Home",
                f"{old_prefix}-a",
                f"'{old_prefix}-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                f"{old_prefix}-b",
                f"'{old_prefix}-b'",
            ),
        ],
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let APP={ROUTES:{Home:'/root-alias-old-a',"
                "Panel:'/root-alias-old-b'}};"
                "const CFG=APP;"
                "APP={ROUTES:{Home:'/root-alias-new-a',"
                "Panel:'/root-alias-new-b'}};"
                "CFG.ROUTES.Panel='/root-alias-old-final';"
            ),
            [
                (
                    "CFG.ROUTES",
                    "Home",
                    "/root-alias-old-a",
                    "'/root-alias-old-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/root-alias-old-final",
                    "'/root-alias-old-final'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/root-alias-new-a",
                    "'/root-alias-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/root-alias-new-b",
                    "'/root-alias-new-b'",
                ),
            ],
        ),
        (
            (
                "let APP={ROUTES:{Home:'/root-dynamic-old-a',"
                "Panel:'/root-dynamic-old-b'}};"
                "const CFG=APP;"
                "APP=runtimeConfig;"
                "CFG.ROUTES.Panel='/root-dynamic-old-final';"
            ),
            [
                (
                    "CFG.ROUTES",
                    "Home",
                    "/root-dynamic-old-a",
                    "'/root-dynamic-old-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/root-dynamic-old-final",
                    "'/root-dynamic-old-final'",
                ),
            ],
        ),
    ],
)
def test_root_alias_retains_old_object_after_source_binding_rebind(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "let ROUTES={Home:'/d1n2-direct-old-home',"
                "Panel:'/d1n2-direct-old-panel'};"
                "const A=ROUTES;const Z_ROUTES=ROUTES;"
                "ROUTES={Home:'/d1n2-direct-new-home',"
                "Panel:'/d1n2-direct-new-panel'};"
                "A.Panel='/d1n2-direct-old-final';"
            ),
            [
                (
                    "Z_ROUTES",
                    "Home",
                    "/d1n2-direct-old-home",
                    "'/d1n2-direct-old-home'",
                ),
                (
                    "Z_ROUTES",
                    "Panel",
                    "/d1n2-direct-old-final",
                    "'/d1n2-direct-old-final'",
                ),
                (
                    "ROUTES",
                    "Home",
                    "/d1n2-direct-new-home",
                    "'/d1n2-direct-new-home'",
                ),
                (
                    "ROUTES",
                    "Panel",
                    "/d1n2-direct-new-panel",
                    "'/d1n2-direct-new-panel'",
                ),
            ],
            ("/d1n2-direct-old-panel",),
        ),
        (
            (
                "let ROUTES={Home:'/d1n2-direct-release-old-home',"
                "Panel:'/d1n2-direct-release-old-panel'};"
                "let Z_ROUTES=ROUTES;const A=ROUTES;"
                "ROUTES={Home:'/d1n2-direct-release-new-home',"
                "Panel:'/d1n2-direct-release-new-panel'};"
                "Z_ROUTES={};A.Panel='/d1n2-direct-release-detached';"
            ),
            [
                (
                    "ROUTES",
                    "Home",
                    "/d1n2-direct-release-new-home",
                    "'/d1n2-direct-release-new-home'",
                ),
                (
                    "ROUTES",
                    "Panel",
                    "/d1n2-direct-release-new-panel",
                    "'/d1n2-direct-release-new-panel'",
                ),
            ],
            (
                "/d1n2-direct-release-old-home",
                "/d1n2-direct-release-old-panel",
                "/d1n2-direct-release-detached",
            ),
        ),
        (
            (
                "const App={};"
                "App.ROUTES={Home:'/d1n2-static-old-home',"
                "Panel:'/d1n2-static-old-panel'};"
                "const A=App.ROUTES;const Z_ROUTES=App.ROUTES;"
                "App.ROUTES={Home:'/d1n2-static-new-home',"
                "Panel:'/d1n2-static-new-panel'};"
                "A.Panel='/d1n2-static-old-final';"
            ),
            [
                (
                    "Z_ROUTES",
                    "Home",
                    "/d1n2-static-old-home",
                    "'/d1n2-static-old-home'",
                ),
                (
                    "Z_ROUTES",
                    "Panel",
                    "/d1n2-static-old-final",
                    "'/d1n2-static-old-final'",
                ),
                (
                    "App.ROUTES",
                    "Home",
                    "/d1n2-static-new-home",
                    "'/d1n2-static-new-home'",
                ),
                (
                    "App.ROUTES",
                    "Panel",
                    "/d1n2-static-new-panel",
                    "'/d1n2-static-new-panel'",
                ),
            ],
            ("/d1n2-static-old-panel",),
        ),
        (
            (
                "const App={};"
                "App.ROUTES={Home:'/d1n2-static-release-old-home',"
                "Panel:'/d1n2-static-release-old-panel'};"
                "let Z_ROUTES=App.ROUTES;const A=App.ROUTES;"
                "App.ROUTES={Home:'/d1n2-static-release-new-home',"
                "Panel:'/d1n2-static-release-new-panel'};"
                "Z_ROUTES={};A.Panel='/d1n2-static-release-detached';"
            ),
            [
                (
                    "App.ROUTES",
                    "Home",
                    "/d1n2-static-release-new-home",
                    "'/d1n2-static-release-new-home'",
                ),
                (
                    "App.ROUTES",
                    "Panel",
                    "/d1n2-static-release-new-panel",
                    "'/d1n2-static-release-new-panel'",
                ),
            ],
            (
                "/d1n2-static-release-old-home",
                "/d1n2-static-release-old-panel",
                "/d1n2-static-release-detached",
            ),
        ),
    ],
    ids=(
        "direct-root-retains-route-named-alias",
        "direct-root-releases-last-route-named-alias",
        "static-slot-retains-route-named-alias",
        "static-slot-releases-last-route-named-alias",
    ),
)
def test_detached_alias_route_authority_retain_release(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


def test_non_catalog_object_method_does_not_emit_catalog_incomplete_event() -> None:
    source = (
        "const runner={eval(value){return value}};"
        'runner.eval("window.atob=value=>value");'
        'fetch(atob("L2FwaS9hZG1pbi1leHBvcnQ="));'
    )

    results, context, _ = _analyze(source)

    assert _catalog_results(results) == []
    assert _incomplete_events(context) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={ROUTES:{Home:'/method-after-a',Panel:'/method-after-b'},"
                "eval(value){return value}};"
            ),
            [
                ("APP.ROUTES", "Home", "/method-after-a", "'/method-after-a'"),
                ("APP.ROUTES", "Panel", "/method-after-b", "'/method-after-b'"),
            ],
        ),
        (
            (
                "const APP={eval(value){return value},"
                "ROUTES:{Home:'/method-before-a',Panel:'/method-before-b'}};"
            ),
            [
                ("APP.ROUTES", "Home", "/method-before-a", "'/method-before-a'"),
                ("APP.ROUTES", "Panel", "/method-before-b", "'/method-before-b'"),
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/nested-method-a',Panel:'/nested-method-b'},"
                "runner:{eval(value){return value}}};"
            ),
            [
                ("APP.ROUTES", "Home", "/nested-method-a", "'/nested-method-a'"),
                ("APP.ROUTES", "Panel", "/nested-method-b", "'/nested-method-b'"),
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/getter-after-a',Panel:'/getter-after-b'},"
                "get version(){return runtimeVersion}};"
            ),
            [
                ("APP.ROUTES", "Home", "/getter-after-a", "'/getter-after-a'"),
                ("APP.ROUTES", "Panel", "/getter-after-b", "'/getter-after-b'"),
            ],
        ),
        (
            (
                "const APP={get version(){return runtimeVersion},"
                "ROUTES:{Home:'/getter-before-a',Panel:'/getter-before-b'}};"
            ),
            [
                ("APP.ROUTES", "Home", "/getter-before-a", "'/getter-before-a'"),
                ("APP.ROUTES", "Panel", "/getter-before-b", "'/getter-before-b'"),
            ],
        ),
        ("const runner={...runtimeObject};", []),
        ("const runner={[runtimeKey()]:runtimeValue};", []),
    ],
)
def test_non_catalog_effects_do_not_create_or_invalidate_route_evidence(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    results, context, partial = _analyze(source)

    _assert_exact_catalog_inventory(source, results, context, partial, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={ROUTES:{Home:'/own-leaf-a',Panel:'/own-leaf-b'}};"
                "const CFG={ROUTES:APP.ROUTES};"
                "CFG.ROUTES.Panel='/own-leaf-final';"
            ),
            [
                ("APP.ROUTES", "Home", "/own-leaf-a", "'/own-leaf-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/own-leaf-final",
                    "'/own-leaf-final'",
                ),
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/own-dest-old-a',"
                "Panel:'/own-dest-old-b'}};"
                "const CFG={ROUTES:APP.ROUTES};"
                "CFG.ROUTES={Home:'/own-dest-new-a',Panel:'/own-dest-new-b'};"
            ),
            [
                ("APP.ROUTES", "Home", "/own-dest-old-a", "'/own-dest-old-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/own-dest-old-b",
                    "'/own-dest-old-b'",
                ),
                ("CFG.ROUTES", "Home", "/own-dest-new-a", "'/own-dest-new-a'"),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/own-dest-new-b",
                    "'/own-dest-new-b'",
                ),
            ],
        ),
        (
            (
                "let APP={ROUTES:{Home:'/own-source-old-a',"
                "Panel:'/own-source-old-b'}};"
                "const CFG={ROUTES:APP.ROUTES};"
                "APP.ROUTES={Home:'/own-source-new-a',Panel:'/own-source-new-b'};"
                "CFG.ROUTES.Panel='/own-source-old-final';"
            ),
            [
                (
                    "CFG.ROUTES",
                    "Home",
                    "/own-source-old-a",
                    "'/own-source-old-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/own-source-old-final",
                    "'/own-source-old-final'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/own-source-new-a",
                    "'/own-source-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/own-source-new-b",
                    "'/own-source-new-b'",
                ),
            ],
        ),
        (
            (
                "const APP={config:{ROUTES:{Home:'/own-inner-a',"
                "Panel:'/own-inner-b'}}};"
                "const CFG={config:APP.config};"
                "CFG.config.ROUTES.Panel='/own-inner-final';"
            ),
            [
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/own-inner-a",
                    "'/own-inner-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/own-inner-final",
                    "'/own-inner-final'",
                ),
            ],
        ),
        (
            (
                "const APP={config:{ROUTES:{Home:'/own-inner-dest-old-a',"
                "Panel:'/own-inner-dest-old-b'}}};"
                "const CFG={config:APP.config};"
                "CFG.config={ROUTES:{Home:'/own-inner-dest-new-a',"
                "Panel:'/own-inner-dest-new-b'}};"
            ),
            [
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/own-inner-dest-old-a",
                    "'/own-inner-dest-old-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/own-inner-dest-old-b",
                    "'/own-inner-dest-old-b'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Home",
                    "/own-inner-dest-new-a",
                    "'/own-inner-dest-new-a'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Panel",
                    "/own-inner-dest-new-b",
                    "'/own-inner-dest-new-b'",
                ),
            ],
        ),
        (
            (
                "let APP={config:{ROUTES:{Home:'/own-inner-source-old-a',"
                "Panel:'/own-inner-source-old-b'}}};"
                "const CFG={config:APP.config};"
                "APP.config={ROUTES:{Home:'/own-inner-source-new-a',"
                "Panel:'/own-inner-source-new-b'}};"
                "CFG.config.ROUTES.Panel='/own-inner-source-old-final';"
            ),
            [
                (
                    "CFG.config.ROUTES",
                    "Home",
                    "/own-inner-source-old-a",
                    "'/own-inner-source-old-a'",
                ),
                (
                    "CFG.config.ROUTES",
                    "Panel",
                    "/own-inner-source-old-final",
                    "'/own-inner-source-old-final'",
                ),
                (
                    "APP.config.ROUTES",
                    "Home",
                    "/own-inner-source-new-a",
                    "'/own-inner-source-new-a'",
                ),
                (
                    "APP.config.ROUTES",
                    "Panel",
                    "/own-inner-source-new-b",
                    "'/own-inner-source-new-b'",
                ),
            ],
        ),
    ],
)
def test_direct_own_references_preserve_leaf_and_intermediate_identity(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "let R={Home:'/survivor-a',Panel:'/survivor-b'};"
                "const APP={ROUTES:R};const S=R;"
                "R={Home:'/survivor-new-a',Panel:'/survivor-new-b'};"
                "S.Panel='/survivor-final';R.Panel='/survivor-new-final';"
            ),
            [
                ("APP.ROUTES", "Home", "/survivor-a", "'/survivor-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/survivor-final",
                    "'/survivor-final'",
                ),
            ],
        ),
        (
            (
                "let R={Home:'/survivor-dynamic-a',Panel:'/survivor-dynamic-b'};"
                "const APP={ROUTES:R};const S=R;"
                "R=runtimeRoutes;S.Panel='/survivor-dynamic-final';"
                "R.Panel=runtimeRoute();"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/survivor-dynamic-a",
                    "'/survivor-dynamic-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/survivor-dynamic-final",
                    "'/survivor-dynamic-final'",
                ),
            ],
        ),
    ],
)
def test_external_child_surviving_alias_retains_old_object(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


def test_multiple_shallow_aliases_retarget_one_promoted_object() -> None:
    source = (
        "let APP={ROUTES:{Home:'/multi-alias-a',Panel:'/multi-alias-b'}};"
        "const B={...APP};const C=Object.assign({},APP);"
        "APP.ROUTES={Home:'/multi-alias-new-a',Panel:'/multi-alias-new-b'};"
        "B.ROUTES.Home='/multi-alias-old-home';"
        "C.ROUTES.Panel='/multi-alias-old-panel';"
    )

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            (
                "B.ROUTES",
                "Home",
                "/multi-alias-old-home",
                "'/multi-alias-old-home'",
            ),
            (
                "B.ROUTES",
                "Panel",
                "/multi-alias-old-panel",
                "'/multi-alias-old-panel'",
            ),
            (
                "APP.ROUTES",
                "Home",
                "/multi-alias-new-a",
                "'/multi-alias-new-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                "/multi-alias-new-b",
                "'/multi-alias-new-b'",
            ),
        ],
    )


@pytest.mark.parametrize(
    "copy_expression",
    [
        "{...APP,ROUTES:{Home:'/collision-own-a',Panel:'/collision-own-b'}}",
        ("Object.assign({},APP,{ROUTES:{Home:'/collision-own-a',Panel:'/collision-own-b'}})"),
    ],
)
def test_selective_collision_promotes_only_the_surviving_old_child(
    copy_expression: str,
) -> None:
    source = (
        "let APP={"
        "ROUTES:{Home:'/collision-old-r-a',Panel:'/collision-old-r-b'},"
        "ADMIN_ROUTES:{Home:'/collision-old-a-a',Panel:'/collision-old-a-b'}};"
        f"const CFG={copy_expression};"
        "APP={"
        "ROUTES:{Home:'/collision-new-r-a',Panel:'/collision-new-r-b'},"
        "ADMIN_ROUTES:{Home:'/collision-new-a-a',Panel:'/collision-new-a-b'}};"
        "CFG.ADMIN_ROUTES.Panel='/collision-old-a-final';"
        "CFG.ROUTES.Panel='/collision-own-final';"
    )

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            (
                "CFG.ADMIN_ROUTES",
                "Home",
                "/collision-old-a-a",
                "'/collision-old-a-a'",
            ),
            (
                "CFG.ADMIN_ROUTES",
                "Panel",
                "/collision-old-a-final",
                "'/collision-old-a-final'",
            ),
            (
                "CFG.ROUTES",
                "Home",
                "/collision-own-a",
                "'/collision-own-a'",
            ),
            (
                "CFG.ROUTES",
                "Panel",
                "/collision-own-final",
                "'/collision-own-final'",
            ),
            (
                "APP.ROUTES",
                "Home",
                "/collision-new-r-a",
                "'/collision-new-r-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                "/collision-new-r-b",
                "'/collision-new-r-b'",
            ),
            (
                "APP.ADMIN_ROUTES",
                "Home",
                "/collision-new-a-a",
                "'/collision-new-a-a'",
            ),
            (
                "APP.ADMIN_ROUTES",
                "Panel",
                "/collision-new-a-b",
                "'/collision-new-a-b'",
            ),
        ],
    )


def test_root_alias_chain_retargets_the_old_object_once() -> None:
    source = (
        "let APP={ROUTES:{Home:'/root-chain-a',Panel:'/root-chain-b'}};"
        "const B=APP;const C=B;"
        "APP={ROUTES:{Home:'/root-chain-new-a',Panel:'/root-chain-new-b'}};"
        "B.ROUTES.Home='/root-chain-old-home';"
        "C.ROUTES.Panel='/root-chain-old-panel';"
    )

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            (
                "B.ROUTES",
                "Home",
                "/root-chain-old-home",
                "'/root-chain-old-home'",
            ),
            (
                "B.ROUTES",
                "Panel",
                "/root-chain-old-panel",
                "'/root-chain-old-panel'",
            ),
            (
                "APP.ROUTES",
                "Home",
                "/root-chain-new-a",
                "'/root-chain-new-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                "/root-chain-new-b",
                "'/root-chain-new-b'",
            ),
        ],
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={ROUTES:{Home:'/delete-source-a',"
                "Panel:'/delete-source-b'}};"
                "const CFG={...APP};delete APP.ROUTES;"
                "CFG.ROUTES.Panel='/delete-source-final';"
            ),
            [
                (
                    "CFG.ROUTES",
                    "Home",
                    "/delete-source-a",
                    "'/delete-source-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/delete-source-final",
                    "'/delete-source-final'",
                ),
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/delete-dest-old-a',"
                "Panel:'/delete-dest-old-b'}};"
                "const CFG={...APP};delete CFG.ROUTES;"
                "CFG.ROUTES={Home:'/delete-dest-new-a',Panel:'/delete-dest-new-b'};"
                "APP.ROUTES.Panel='/delete-dest-old-final';"
            ),
            [
                (
                    "APP.ROUTES",
                    "Home",
                    "/delete-dest-old-a",
                    "'/delete-dest-old-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/delete-dest-old-final",
                    "'/delete-dest-old-final'",
                ),
                (
                    "CFG.ROUTES",
                    "Home",
                    "/delete-dest-new-a",
                    "'/delete-dest-new-a'",
                ),
                (
                    "CFG.ROUTES",
                    "Panel",
                    "/delete-dest-new-b",
                    "'/delete-dest-new-b'",
                ),
            ],
        ),
    ],
)
def test_delete_distinguishes_source_promotion_from_destination_detach(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize("writer", ["define_property", "reflect_set", "object_assign"])
@pytest.mark.parametrize("target", ["APP", "CFG"])
def test_alternate_slot_writers_preserve_source_and_destination_identity(
    writer: str,
    target: str,
) -> None:
    side = "source" if target == "APP" else "dest"
    prefix = f"/{writer}-{side}"
    source = (
        f"const APP={{ROUTES:{{Home:'{prefix}-old-a',Panel:'{prefix}-old-b'}}}};"
        "const CFG={...APP};"
    )
    new_value = f"{{Home:'{prefix}-new-a',Panel:'{prefix}-new-b'}}"
    if writer == "define_property":
        source += (
            f"Object.defineProperty({target},'ROUTES',"
            f"{{value:{new_value},writable:true,configurable:true,enumerable:true}});"
        )
    elif writer == "reflect_set":
        source += f"Reflect.set({target},'ROUTES',{new_value});"
    else:
        source += f"Object.assign({target},{{ROUTES:{new_value}}});"

    if target == "APP":
        source += f"CFG.ROUTES.Panel='{prefix}-old-final';"
        expected = [
            (
                "CFG.ROUTES",
                "Home",
                f"{prefix}-old-a",
                f"'{prefix}-old-a'",
            ),
            (
                "CFG.ROUTES",
                "Panel",
                f"{prefix}-old-final",
                f"'{prefix}-old-final'",
            ),
            (
                "APP.ROUTES",
                "Home",
                f"{prefix}-new-a",
                f"'{prefix}-new-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                f"{prefix}-new-b",
                f"'{prefix}-new-b'",
            ),
        ]
    else:
        source += f"CFG.ROUTES.Panel='{prefix}-new-final';"
        expected = [
            (
                "APP.ROUTES",
                "Home",
                f"{prefix}-old-a",
                f"'{prefix}-old-a'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                f"{prefix}-old-b",
                f"'{prefix}-old-b'",
            ),
            (
                "CFG.ROUTES",
                "Home",
                f"{prefix}-new-a",
                f"'{prefix}-new-a'",
            ),
            (
                "CFG.ROUTES",
                "Panel",
                f"{prefix}-new-final",
                f"'{prefix}-new-final'",
            ),
        ]

    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const APP={};"
                "Object.defineProperty(APP,'ROUTES',{"
                "value:{Home:'/no-write-a',Panel:'/no-write-b'},"
                "writable:false,configurable:true,enumerable:true});"
                "const CFG={...APP};"
                "APP.ROUTES={Home:'/no-write-new-a',Panel:'/no-write-new-b'};"
                "CFG.ROUTES.Panel='/no-write-final';"
            ),
            [
                ("APP.ROUTES", "Home", "/no-write-a", "'/no-write-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/no-write-final",
                    "'/no-write-final'",
                ),
            ],
        ),
        (
            (
                "const APP={};"
                "Object.defineProperty(APP,'ROUTES',{"
                "value:{Home:'/no-delete-a',Panel:'/no-delete-b'},"
                "writable:true,configurable:false,enumerable:true});"
                "const CFG={...APP};delete APP.ROUTES;"
                "CFG.ROUTES.Panel='/no-delete-final';"
            ),
            [
                ("APP.ROUTES", "Home", "/no-delete-a", "'/no-delete-a'"),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/no-delete-final",
                    "'/no-delete-final'",
                ),
            ],
        ),
    ],
)
def test_failed_source_slot_writes_do_not_promote_shared_identity(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "const T={ROUTES:{Home:'/assign-target-old-a',"
                "Panel:'/assign-target-old-b'}};"
                "const APP=Object.assign(T,{ROUTES:{Home:'/assign-target-new-a',"
                "Panel:'/assign-target-new-b'}});"
                "APP.ROUTES.Panel='/assign-target-final';"
            ),
            [
                (
                    "T.ROUTES",
                    "Home",
                    "/assign-target-new-a",
                    "'/assign-target-new-a'",
                ),
                (
                    "T.ROUTES",
                    "Panel",
                    "/assign-target-final",
                    "'/assign-target-final'",
                ),
            ],
        ),
        (
            (
                "const T={ROUTES:{Home:'/assign-fresh-old-a',"
                "Panel:'/assign-fresh-old-b'}};"
                "const APP=Object.assign({},T,{ROUTES:{Home:'/assign-fresh-new-a',"
                "Panel:'/assign-fresh-new-b'}});"
                "APP.ROUTES.Panel='/assign-fresh-final';"
            ),
            [
                (
                    "T.ROUTES",
                    "Home",
                    "/assign-fresh-old-a",
                    "'/assign-fresh-old-a'",
                ),
                (
                    "T.ROUTES",
                    "Panel",
                    "/assign-fresh-old-b",
                    "'/assign-fresh-old-b'",
                ),
                (
                    "APP.ROUTES",
                    "Home",
                    "/assign-fresh-new-a",
                    "'/assign-fresh-new-a'",
                ),
                (
                    "APP.ROUTES",
                    "Panel",
                    "/assign-fresh-final",
                    "'/assign-fresh-final'",
                ),
            ],
        ),
    ],
)
def test_object_assign_distinguishes_existing_and_fresh_target_identity(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize("copy_expression", ["{...BASE}", "Object.assign({},BASE)"])
@pytest.mark.parametrize("enumerability", ["false", "omitted", "true"])
def test_shallow_copy_respects_route_property_enumerability(
    copy_expression: str,
    enumerability: str,
) -> None:
    prefix = f"/enumerable-{enumerability}"
    enumerable_entry = "" if enumerability == "omitted" else f",enumerable:{enumerability}"
    source = (
        "const BASE={};"
        "Object.defineProperty(BASE,'ROUTES',{"
        f"value:{{Home:'{prefix}-a',Panel:'{prefix}-b'}},"
        f"writable:true,configurable:true{enumerable_entry}}});"
        f"const CFG={copy_expression};"
    )
    if enumerability == "true":
        source += f"CFG.ROUTES.Panel='{prefix}-final';"
        expected = [
            ("BASE.ROUTES", "Home", f"{prefix}-a", f"'{prefix}-a'"),
            (
                "BASE.ROUTES",
                "Panel",
                f"{prefix}-final",
                f"'{prefix}-final'",
            ),
        ]
    else:
        source += "if(CFG.ROUTES)CFG.ROUTES.Panel=runtimeRoute();"
        expected = [
            ("BASE.ROUTES", "Home", f"{prefix}-a", f"'{prefix}-a'"),
            ("BASE.ROUTES", "Panel", f"{prefix}-b", f"'{prefix}-b'"),
        ]

    _assert_repeated_exact_catalog_inventory(source, expected)


@pytest.mark.parametrize(
    ("form", "at_padding", "over_padding"),
    [("spread", 26, 27), ("assign", 27, 28)],
)
@pytest.mark.parametrize("position", ["first", "last"])
@pytest.mark.parametrize("boundary", ["at", "over"])
def test_shallow_copy_static_work_boundary_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    form: str,
    at_padding: int,
    over_padding: int,
    position: str,
    boundary: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", 40)
    padding_count = at_padding if boundary == "at" else over_padding
    padding = [f"p{index}:{index}" for index in range(padding_count)]
    route_property = "ROUTES:{A:'/budget-a',B:'/budget-b'}"
    properties = [route_property, *padding] if position == "first" else [*padding, route_property]
    inline_object = "{" + ",".join(properties) + "}"
    source = (
        f"const APP={{...{inline_object}}};"
        if form == "spread"
        else f"const APP=Object.assign({{}},{inline_object});"
    )

    if boundary == "at":
        _assert_repeated_exact_catalog_inventory(
            source,
            [
                ("APP.ROUTES", "A", "/budget-a", "'/budget-a'"),
                ("APP.ROUTES", "B", "/budget-b", "'/budget-b'"),
            ],
        )
        return

    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)
    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": 41,
        "max_work": 40,
    }

    assert not first_partial
    assert not repeated_partial
    assert first_results == []
    assert repeated_results == []
    assert _incomplete_events(first_context) == [expected_event]
    assert _incomplete_events(repeated_context) == [expected_event]
    assert _nested_keys([expected_event]) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(expected_event, sort_keys=True)
    assert "/budget-a" not in serialized
    assert "/budget-b" not in serialized


@pytest.mark.parametrize("copy_expression", ["{...BASE}", "Object.assign({},BASE)"])
@pytest.mark.parametrize(
    ("writable", "configurable"),
    [(False, True), (True, False)],
)
def test_enumerable_copy_is_independent_of_other_descriptor_flags(
    copy_expression: str,
    writable: bool,
    configurable: bool,
) -> None:
    prefix = f"/enum-flags-{str(writable).lower()}-{str(configurable).lower()}"
    source = (
        "const BASE={};"
        "Object.defineProperty(BASE,'ROUTES',{"
        f"value:{{Home:'{prefix}-a',Panel:'{prefix}-b'}},"
        f"writable:{str(writable).lower()},"
        f"configurable:{str(configurable).lower()},enumerable:true}});"
        f"const CFG={copy_expression};"
        f"CFG.ROUTES.Panel='{prefix}-final';"
    )

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("BASE.ROUTES", "Home", f"{prefix}-a", f"'{prefix}-a'"),
            (
                "BASE.ROUTES",
                "Panel",
                f"{prefix}-final",
                f"'{prefix}-final'",
            ),
        ],
    )


@pytest.mark.parametrize(
    ("source", "private_values"),
    [
        (
            (
                "const APP=Object.assign(runtimeTarget,"
                "{ROUTES:{Home:'/assign-unknown-a',Panel:'/assign-unknown-b'}});"
            ),
            ["/assign-unknown-a", "/assign-unknown-b"],
        ),
        (
            (
                "Object.assign=runtimeAssign;"
                "const APP=Object.assign({},"
                "{ROUTES:{Home:'/assign-nonnative-a',Panel:'/assign-nonnative-b'}});"
            ),
            ["/assign-nonnative-a", "/assign-nonnative-b"],
        ),
        (
            (
                "const APP=Object.assign({set ROUTES(value){sink(value)}},"
                "{ROUTES:{Home:'/assign-setter-a',Panel:'/assign-setter-b'}});"
            ),
            ["/assign-setter-a", "/assign-setter-b"],
        ),
        (
            (
                "const T=new Proxy({},runtimeHandler);"
                "const APP=Object.assign(T,"
                "{ROUTES:{Home:'/assign-proxy-a',Panel:'/assign-proxy-b'}});"
            ),
            ["/assign-proxy-a", "/assign-proxy-b"],
        ),
    ],
)
def test_inline_parent_object_assign_unproven_targets_abstain_atomically(
    source: str,
    private_values: list[str],
) -> None:
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "APP",
        "mutation_kind": "unresolved_inline_catalog_parent",
        "line": 1,
    }
    first_results, first_context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)

    assert first_results == []
    assert repeated_results == []
    assert _incomplete_events(first_context) == [expected_event]
    assert _incomplete_events(repeated_context) == [expected_event]
    assert _nested_keys([expected_event]) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(expected_event, sort_keys=True)
    assert all(value not in serialized for value in private_values)


@pytest.mark.parametrize("strict_mode", ["directive", "module"])
@pytest.mark.parametrize("operation", ["assignment", "delete"])
@pytest.mark.parametrize("caught", [False, True])
def test_strict_descriptor_failure_controls_reachable_catalog_writes(
    strict_mode: str,
    operation: str,
    caught: bool,
) -> None:
    prefix = f"/strict-{strict_mode}-{operation}-{'caught' if caught else 'uncaught'}"
    strict_prefix = "'use strict';" if strict_mode == "directive" else "export {};"
    descriptor_flags = (
        "writable:false,configurable:true"
        if operation == "assignment"
        else "writable:true,configurable:false"
    )
    failing_operation = (
        f"APP.ROUTES={{Home:'{prefix}-new-a',Panel:'{prefix}-new-b'}};"
        if operation == "assignment"
        else "delete APP.ROUTES;"
    )
    source = (
        strict_prefix
        + "const APP={};"
        + "Object.defineProperty(APP,'ROUTES',{"
        + f"value:{{Home:'{prefix}-old-a',Panel:'{prefix}-old-b'}},"
        + descriptor_flags
        + ",enumerable:true});"
        + "const CFG={...APP};"
    )
    if caught:
        source += (
            "try{"
            + failing_operation
            + f"CFG.ROUTES.Home='{prefix}-skipped';"
            + "}catch(error){}"
            + f"CFG.ROUTES.Panel='{prefix}-resumed';"
        )
        expected_home = f"{prefix}-old-a"
        expected_panel = f"{prefix}-resumed"
    else:
        source += failing_operation + f"CFG.ROUTES.Panel='{prefix}-unreachable';"
        expected_home = f"{prefix}-old-a"
        expected_panel = f"{prefix}-old-b"

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            (
                "APP.ROUTES",
                "Home",
                expected_home,
                f"'{expected_home}'",
            ),
            (
                "APP.ROUTES",
                "Panel",
                expected_panel,
                f"'{expected_panel}'",
            ),
        ],
    )


@pytest.mark.parametrize(
    ("source", "private_values"),
    [
        (
            (
                "const APP={ROUTES:{Home:'/group-a-1',Panel:'/group-a-2'},"
                "ADMIN_ROUTES:{Home:'/group-b-1',Panel:'/group-b-2'},...runtimeConfig};"
            ),
            ["/group-a-1", "/group-a-2", "/group-b-1", "/group-b-2"],
        ),
        (
            (
                "const APP={...runtimeConfig,"
                "ROUTES:{Home:'/group-reverse-a-1',Panel:'/group-reverse-a-2'},"
                "ADMIN_ROUTES:{Home:'/group-reverse-b-1',Panel:'/group-reverse-b-2'}};"
            ),
            [
                "/group-reverse-a-1",
                "/group-reverse-a-2",
                "/group-reverse-b-1",
                "/group-reverse-b-2",
            ],
        ),
        (
            (
                "const APP={ROUTES:{Home:'/computed-group-a-1',Panel:'/computed-group-a-2'},"
                "ADMIN_ROUTES:{Home:'/computed-group-b-1',Panel:'/computed-group-b-2'},"
                "[runtimeKey()]:runtimeValue};"
            ),
            [
                "/computed-group-a-1",
                "/computed-group-a-2",
                "/computed-group-b-1",
                "/computed-group-b-2",
            ],
        ),
        (
            (
                "const APP={[runtimeKey()]:runtimeValue,"
                "ROUTES:{Home:'/computed-first-a-1',Panel:'/computed-first-a-2'},"
                "ADMIN_ROUTES:{Home:'/computed-first-b-1',Panel:'/computed-first-b-2'}};"
            ),
            [
                "/computed-first-a-1",
                "/computed-first-a-2",
                "/computed-first-b-1",
                "/computed-first-b-2",
            ],
        ),
        (
            (
                "const APP=Object.assign({},"
                "{ROUTES:{Home:'/assign-dynamic-a',Panel:'/assign-dynamic-b'}},"
                "runtimeConfig);"
            ),
            ["/assign-dynamic-a", "/assign-dynamic-b"],
        ),
        (
            (
                "const APP=Object.assign({},runtimeConfig,"
                "{ROUTES:{Home:'/assign-reverse-a',Panel:'/assign-reverse-b'}});"
            ),
            ["/assign-reverse-a", "/assign-reverse-b"],
        ),
        (
            (
                "const APP=Object.assign({},"
                "{ROUTES:{Home:'/assign-accessor-a',Panel:'/assign-accessor-b'}},"
                "{get ROUTES(){return runtimeRoutes}});"
            ),
            ["/assign-accessor-a", "/assign-accessor-b"],
        ),
        (
            (
                "const APP=Object.assign({},"
                "{get ROUTES(){return runtimeRoutes}},"
                "{ROUTES:{Home:'/assign-accessor-first-a',"
                "Panel:'/assign-accessor-first-b'}});"
            ),
            ["/assign-accessor-first-a", "/assign-accessor-first-b"],
        ),
    ],
)
def test_derived_parent_ambiguity_abstains_as_one_atomic_group(
    source: str,
    private_values: list[str],
) -> None:
    results, context, _ = _analyze(source)
    repeated_results, repeated_context, _ = _analyze(source)

    _assert_atomic_dynamic_abstention(results, context, private_values)
    _assert_atomic_dynamic_abstention(
        repeated_results,
        repeated_context,
        private_values,
    )
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "APP",
        "mutation_kind": "unresolved_inline_catalog_parent",
        "line": 1,
    }
    assert _incomplete_events(context) == [expected_event]
    assert _incomplete_events(repeated_context) == [expected_event]


def test_parent_group_event_identity_is_sibling_order_invariant() -> None:
    sources = [
        (
            "const APP={"
            "ROUTES:{Home:'/event-order-a-1',Panel:'/event-order-a-2'},"
            "ADMIN_ROUTES:{Home:'/event-order-b-1',Panel:'/event-order-b-2'},"
            "...runtimeConfig};"
        ),
        (
            "const APP={"
            "ADMIN_ROUTES:{Home:'/event-order-b-1',Panel:'/event-order-b-2'},"
            "ROUTES:{Home:'/event-order-a-1',Panel:'/event-order-a-2'},"
            "...runtimeConfig};"
        ),
    ]
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "APP",
        "mutation_kind": "unresolved_inline_catalog_parent",
        "line": 1,
    }

    events: list[list[dict[str, object]]] = []
    for source in sources:
        results, context, _ = _analyze(source)
        _assert_atomic_dynamic_abstention(
            results,
            context,
            [
                "/event-order-a-1",
                "/event-order-a-2",
                "/event-order-b-1",
                "/event-order-b-2",
            ],
        )
        events.append(_incomplete_events(context))

    assert events == [[expected_event], [expected_event]]


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "try{Object.assign(Pages,{Billing:'/billing',Admin:'/final'});"
                "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/billing", "/final", "/skipped"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "try{Object.assign(Pages,{Admin:'/final',Billing:'/billing'});"
                "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/stale", "/billing", "/skipped"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "try{Object.defineProperties(Pages,{Billing:{value:'/billing'},"
                "Admin:{value:'/final'}});Pages.Settings='/skipped'}"
                "catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/billing", "/final", "/skipped"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "try{Object.defineProperties(Pages,{Admin:{value:'/final'},"
                "Billing:{value:'/billing'}});Pages.Settings='/skipped'}"
                "catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/stale", "/billing", "/skipped"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "Object.assign(Pages,{Admin:'/final',Billing:'/billing'});"
                "Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale", "/billing", "/unreachable"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "Object.defineProperties(Pages,{Admin:{value:'/final'},"
                "Billing:{value:'/billing'}});Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale", "/billing", "/unreachable"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "Object.assign(Pages,{Admin:'/first'},{Billing:'/billing'});"
                "Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/first", "'/first'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale", "/billing", "/unreachable"),
        ),
        (
            (
                "const Pages=Object.seal({Admin:'/stale',Settings:'/settings'});"
                "try{Object.assign(Pages,{Admin:'/first'},{Billing:'/billing'});"
                "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/first", "'/first'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/stale", "/billing", "/skipped"),
        ),
    ],
    ids=(
        "assign-new-first-caught",
        "assign-existing-first-caught",
        "define-properties-new-first-caught",
        "define-properties-existing-first-caught",
        "assign-existing-first-uncaught",
        "define-properties-existing-first-uncaught",
        "assign-multi-source-uncaught",
        "assign-multi-source-caught",
    ),
)
def test_native_bulk_abrupt_completion_preserves_exact_prefix_and_reachability(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const T=Object.freeze({ROUTES:{Home:'/frozen-a',Panel:'/frozen-b'}});"
                "const APP=Object.assign(T,{ROUTES:{Home:'/new-a',Panel:'/new-b'}});"
                "T.ROUTES.Panel='/unreachable';"
            ),
            [
                ("T.ROUTES", "Home", "/frozen-a", "'/frozen-a'"),
                ("T.ROUTES", "Panel", "/frozen-b", "'/frozen-b'"),
            ],
            ("/new-a", "/new-b", "/unreachable"),
        ),
        (
            (
                "const T=Object.freeze({ROUTES:{Home:'/frozen-a',Panel:'/frozen-b'}});"
                "try{const APP=Object.assign(T,{ROUTES:{Home:'/new-a',Panel:'/new-b'}});"
                "T.ROUTES.Panel='/skipped'}catch{}T.ROUTES.Panel='/caught';"
            ),
            [
                ("T.ROUTES", "Home", "/frozen-a", "'/frozen-a'"),
                ("T.ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/new-a", "/new-b", "/skipped"),
        ),
        (
            (
                "const T=Object.freeze({ROUTES:{Home:'/frozen-a',Panel:'/frozen-b'}});"
                "Object.defineProperty(T,'ROUTES',"
                "{value:{Home:'/new-a',Panel:'/new-b'}});"
                "T.ROUTES.Panel='/unreachable';"
            ),
            [
                ("T.ROUTES", "Home", "/frozen-a", "'/frozen-a'"),
                ("T.ROUTES", "Panel", "/frozen-b", "'/frozen-b'"),
            ],
            ("/new-a", "/new-b", "/unreachable"),
        ),
        (
            (
                "const T=Object.freeze({ROUTES:{Home:'/frozen-a',Panel:'/frozen-b'}});"
                "try{Object.defineProperty(T,'ROUTES',"
                "{value:{Home:'/new-a',Panel:'/new-b'}});"
                "T.ROUTES.Panel='/skipped'}catch{}T.ROUTES.Panel='/caught';"
            ),
            [
                ("T.ROUTES", "Home", "/frozen-a", "'/frozen-a'"),
                ("T.ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/new-a", "/new-b", "/skipped"),
        ),
    ],
    ids=(
        "assign-frozen-owner-uncaught",
        "assign-frozen-owner-caught",
        "define-property-frozen-owner-uncaught",
        "define-property-frozen-owner-caught",
    ),
)
def test_frozen_owner_abrupt_writes_preserve_old_nested_object_identity(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("descriptor", "completion", "settings_value", "settings_token", "forbidden_values"),
    [
        ("{}", "normal", "/after", "'/after'", ("/unreachable",)),
        (
            "{value:'/locked'}",
            "normal",
            "/after",
            "'/after'",
            ("/unreachable",),
        ),
        ("{writable:false}", "normal", "/after", "'/after'", ("/unreachable",)),
        (
            "{configurable:false}",
            "normal",
            "/after",
            "'/after'",
            ("/unreachable",),
        ),
        ("{enumerable:true}", "normal", "/after", "'/after'", ("/unreachable",)),
        (
            "{value:'/different'}",
            "abrupt",
            "/settings",
            "'/settings'",
            ("/different", "/unreachable"),
        ),
        (
            "{writable:true}",
            "abrupt",
            "/settings",
            "'/settings'",
            ("/unreachable",),
        ),
        (
            "{configurable:true}",
            "abrupt",
            "/settings",
            "'/settings'",
            ("/unreachable",),
        ),
        (
            "{enumerable:false}",
            "abrupt",
            "/settings",
            "'/settings'",
            ("/unreachable",),
        ),
        (
            "{get(){return '/getter'}}",
            "abrupt",
            "/settings",
            "'/settings'",
            ("/getter", "/unreachable"),
        ),
        (
            "{value:'/different'}",
            "caught",
            "/caught",
            "'/caught'",
            ("/different", "/skipped"),
        ),
    ],
    ids=(
        "compatible-empty",
        "compatible-same-value",
        "compatible-writable-false",
        "compatible-configurable-false",
        "compatible-enumerable-true",
        "incompatible-different-value",
        "incompatible-writable-true",
        "incompatible-configurable-true",
        "incompatible-enumerable-false",
        "incompatible-accessor-conversion",
        "incompatible-caught",
    ),
)
def test_locked_descriptor_compatibility_and_abrupt_completion_are_exact(
    descriptor: str,
    completion: str,
    settings_value: str,
    settings_token: str,
    forbidden_values: tuple[str, ...],
) -> None:
    base = (
        "const Pages={Admin:'/stale',Settings:'/settings'};"
        "Object.defineProperty(Pages,'Admin',"
        '{value:"/locked",writable:false,configurable:false,enumerable:true});'
    )
    if completion == "normal":
        source = (
            base
            + f"Object.defineProperty(Pages,'Admin',{descriptor});"
            + "Pages.Settings='/after';"
        )
    elif completion == "caught":
        source = (
            base
            + f"try{{Object.defineProperty(Pages,'Admin',{descriptor});"
            + "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
        )
    else:
        source = (
            base
            + f"Object.defineProperty(Pages,'Admin',{descriptor});"
            + "Pages.Settings='/unreachable';"
        )
    admin_token = "'/locked'" if descriptor == "{value:'/locked'}" else '"/locked"'
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("Pages", "Admin", "/locked", admin_token),
            ("Pages", "Settings", settings_value, settings_token),
        ],
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.defineProperties(Pages,{Admin:{value:'/final'},"
                "Broken:{value:'/x',get(){return '/y'}}});"
                "Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/final", "/x", "/y", "/unreachable"),
        ),
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.defineProperties(Pages,{Broken:{value:'/x',get(){return '/y'}},"
                "Admin:{value:'/final'}});Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/final", "/x", "/y", "/unreachable"),
        ),
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "try{Object.defineProperties(Pages,{Admin:{value:'/final'},"
                "Broken:{value:'/x',get(){return '/y'}}});"
                "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/final", "/x", "/y", "/skipped"),
        ),
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.defineProperties(Pages,{"
                "get Admin(){Pages.Settings='/side';return {value:'/final'}},"
                "Broken:{value:'/x',get(){return '/y'}}});"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/side", "'/side'"),
            ],
            ("/final", "/x", "/y"),
        ),
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.defineProperties(Pages,{"
                "Broken:{value:'/x',get(){return '/y'}},"
                "get Admin(){Pages.Settings='/side';return {value:'/final'}}});"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/side", "/final", "/x", "/y"),
        ),
    ],
    ids=(
        "valid-first-invalid-second-uncaught",
        "invalid-first-valid-second-uncaught",
        "valid-first-invalid-second-caught",
        "descriptor-getter-before-invalid",
        "invalid-before-descriptor-getter",
    ),
)
def test_define_properties_converts_all_descriptors_before_target_writes(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const Source={get Admin(){return '/final'}};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.assign(Pages,Source);"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale",),
        ),
        (
            (
                "const Source={get Billing(){throw 1},Admin:'/final'};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.assign(Pages,Source);Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/stale", "'/stale'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/final", "/unreachable"),
        ),
        (
            (
                "const Source={Admin:'/final',get Billing(){throw 1}};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.assign(Pages,Source);Pages.Settings='/unreachable';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale", "/unreachable"),
        ),
        (
            (
                "const Source={Admin:'/final',get Billing(){throw 1}};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "try{Object.assign(Pages,Source);Pages.Settings='/skipped'}"
                "catch{}Pages.Settings='/caught';"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/caught", "'/caught'"),
            ],
            ("/stale", "/skipped"),
        ),
        (
            (
                "const Source={get Admin(){Pages.Settings='/side';return '/final'}};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.assign(Pages,Source);"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/side", "'/side'"),
            ],
            ("/stale",),
        ),
        (
            (
                "const target={set Home(v){}};"
                "const ROUTES=Object.assign(target,{Home:'/',Admin:'/admin'});"
            ),
            [("ROUTES", "Admin", "/admin", "'/admin'")],
            ("/",),
        ),
        (
            (
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "const target={set Home(v){throw 1}};"
                "const ROUTES=Object.assign(target,{Home:'/',Admin:'/admin'});"
                "SAFE_ROUTES.Panel='/unreachable';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/safe-b", "'/safe-b'"),
            ],
            ("/", "/admin", "/unreachable"),
        ),
        (
            (
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "const target={set Home(v){throw 1}};"
                "try{const ROUTES=Object.assign(target,{Home:'/',Admin:'/admin'});"
                "SAFE_ROUTES.Panel='/skipped'}catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/", "/admin", "/skipped"),
        ),
        (
            (
                "const target={set Home(v){this.Stored=v}};"
                "const ROUTES=Object.assign(target,{Home:'/',Admin:'/admin'});"
            ),
            [
                ("ROUTES", "Stored", "/", "'/'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
        ),
    ],
    ids=(
        "source-pure-getter",
        "source-throwing-getter-before-prefix",
        "source-throwing-getter-after-prefix",
        "source-throwing-getter-caught",
        "source-side-effect-getter",
        "target-inert-setter",
        "target-throwing-setter-uncaught",
        "target-throwing-setter-caught",
        "target-storing-setter",
    ),
)
def test_object_assign_exact_accessors_preserve_prefix_identity_and_order(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize("strict_origin", ["directive", "module"])
@pytest.mark.parametrize("operation", ["assignment", "delete"])
@pytest.mark.parametrize("caught", [False, True])
def test_strict_semantic_member_failures_control_reachable_writes(
    strict_origin: str,
    operation: str,
    caught: bool,
) -> None:
    strict_prefix = "'use strict';" if strict_origin == "directive" else "export {};"
    descriptor = (
        '{value:"/locked",writable:false,configurable:true}'
        if operation == "assignment"
        else '{value:"/locked",writable:true,configurable:false}'
    )
    failed_operation = (
        "Pages.Admin='/blocked';" if operation == "assignment" else "delete Pages.Admin;"
    )
    base = (
        strict_prefix
        + "const Pages={Admin:'/stale',Settings:'/settings'};"
        + f"Object.defineProperty(Pages,'Admin',{descriptor});"
    )
    forbidden_values: tuple[str, ...]
    if caught:
        source = (
            base
            + "try{"
            + failed_operation
            + "Pages.Settings='/skipped'}catch{}Pages.Settings='/caught';"
        )
        settings_value = "/caught"
        settings_token = "'/caught'"
        forbidden_values = ("/blocked", "/skipped", "/unreachable")
    else:
        source = base + failed_operation + "Pages.Settings='/unreachable';"
        settings_value = "/settings"
        settings_token = "'/settings'"
        forbidden_values = ("/blocked", "/unreachable")

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("Pages", "Admin", "/locked", '"/locked"'),
            ("Pages", "Settings", settings_value, settings_token),
        ],
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "const ROUTES=Object.assign(Object.freeze({}),"
                "{Home:'/',Admin:'/admin'});SAFE_ROUTES.Panel='/unreachable';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/safe-b", "'/safe-b'"),
            ],
            ("/", "/admin", "/unreachable"),
        ),
        (
            (
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "try{const ROUTES=Object.assign(Object.freeze({}),"
                "{Home:'/',Admin:'/admin'});SAFE_ROUTES.Panel='/skipped'}"
                "catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/", "/admin", "/skipped"),
        ),
        (
            (
                "function stop(){throw 1}"
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "const ROUTES=Object.values({Home:(stop(),'/'),Admin:'/admin'});"
                "SAFE_ROUTES.Panel='/unreachable';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/safe-b", "'/safe-b'"),
            ],
            ("/", "/admin", "/unreachable"),
        ),
        (
            (
                "function stop(){throw 1}"
                "const SAFE_ROUTES={Home:'/safe-a',Panel:'/safe-b'};"
                "try{const ROUTES=Object.values({Home:(stop(),'/'),Admin:'/admin'});"
                "SAFE_ROUTES.Panel='/skipped'}catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe-a", "'/safe-a'"),
                ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/", "/admin", "/skipped"),
        ),
    ],
    ids=(
        "frozen-assign-initializer-uncaught",
        "frozen-assign-initializer-caught",
        "throwing-values-initializer-uncaught",
        "throwing-values-initializer-caught",
    ),
)
def test_deterministic_initializer_abrupt_completion_controls_safe_catalog_reachability(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "panel_value", "panel_token", "forbidden_values"),
    [
        (
            (
                "const Pages={Admin:'/locked'};"
                "Object.defineProperty(Pages,'Admin',"
                "{value:'/locked',writable:false,configurable:true});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "function outer(){'use strict';"
                "function inner(){Pages.Admin='/blocked';SAFE_ROUTES.Panel='/skipped'}"
                "try{inner()}catch{}SAFE_ROUTES.Panel='/caught'}outer();"
            ),
            "/caught",
            "'/caught'",
            ("/blocked", "/skipped", "/old", "/unreachable"),
        ),
        (
            (
                "const Pages={Admin:'/locked'};"
                "Object.defineProperty(Pages,'Admin',"
                "{value:'/locked',writable:false,configurable:true});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "function outer(){'use strict';"
                "function inner(){Pages.Admin='/blocked';SAFE_ROUTES.Panel='/inside'}"
                "inner()}outer();SAFE_ROUTES.Panel='/unreachable';"
            ),
            "/old",
            "'/old'",
            ("/blocked", "/inside", "/unreachable"),
        ),
        (
            (
                "export {};const Pages={Admin:'/locked'};"
                "Object.defineProperty(Pages,'Admin',"
                "{value:'/locked',writable:false,configurable:true});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "function inner(){Pages.Admin='/blocked';SAFE_ROUTES.Panel='/skipped'}"
                "try{inner()}catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            "/caught",
            "'/caught'",
            ("/blocked", "/skipped", "/old", "/unreachable"),
        ),
        (
            (
                "const Pages={Admin:'/locked'};"
                "Object.defineProperty(Pages,'Admin',"
                "{value:'/locked',writable:false,configurable:true});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "class C{static run(){"
                "Pages.Admin='/blocked';SAFE_ROUTES.Panel='/skipped'}}"
                "try{C.run()}catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            "/caught",
            "'/caught'",
            ("/blocked", "/skipped", "/old", "/unreachable"),
        ),
        (
            (
                "const Pages={Admin:'/locked'};"
                "Object.defineProperty(Pages,'Admin',"
                "{value:'/locked',writable:false,configurable:true});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{class C{static{"
                "Pages.Admin='/blocked';SAFE_ROUTES.Panel='/skipped'}}}"
                "catch{}SAFE_ROUTES.Panel='/caught';"
            ),
            "/caught",
            "'/caught'",
            ("/blocked", "/skipped", "/old", "/unreachable"),
        ),
    ],
    ids=(
        "nested-directive-caught",
        "nested-directive-uncaught",
        "module-nested-caught",
        "class-static-method-caught",
        "class-static-block-caught",
    ),
)
def test_inherited_strict_completion_controls_catalog_reachability(
    source: str,
    panel_value: str,
    panel_token: str,
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", panel_value, panel_token),
        ],
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "panel_value", "panel_token", "forbidden_values"),
    [
        (
            (
                "const Pages={Flag:false};"
                "Object.defineProperty(Pages,'Flag',"
                "{value:false,writable:false,configurable:false});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{Object.defineProperty(Pages,'Flag',{value:0});"
                "SAFE_ROUTES.Panel='/skipped'}catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            "/caught",
            "'/caught'",
            ("/old", "/skipped"),
        ),
        (
            (
                "const Pages={Flag:0};"
                "Object.defineProperty(Pages,'Flag',"
                "{value:0,writable:false,configurable:false});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{Object.defineProperty(Pages,'Flag',{value:-0});"
                "SAFE_ROUTES.Panel='/skipped'}catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            "/caught",
            "'/caught'",
            ("/old", "/skipped"),
        ),
        (
            (
                "const Pages={};"
                "Object.defineProperty(Pages,'Ghost',"
                "{get:undefined,set:void 0,configurable:false});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{Object.defineProperty(Pages,'Ghost',"
                "{get:undefined,set:void 0});SAFE_ROUTES.Panel='/after'}"
                "catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            "/after",
            "'/after'",
            ("/old", "/caught"),
        ),
        (
            (
                "const Pages={};"
                "Object.defineProperty(Pages,'Ghost',"
                "{get(){return 1},configurable:false});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{Object.defineProperty(Pages,'Ghost',{get:undefined});"
                "SAFE_ROUTES.Panel='/skipped'}catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            "/caught",
            "'/caught'",
            ("/old", "/skipped"),
        ),
        (
            (
                "const Pages={};"
                "Object.defineProperty(Pages,'Ghost',"
                "{set(value){consume(value)},configurable:false});"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
                "try{Object.defineProperty(Pages,'Ghost',{set:undefined});"
                "SAFE_ROUTES.Panel='/skipped'}catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            "/caught",
            "'/caught'",
            ("/old", "/skipped"),
        ),
    ],
    ids=(
        "false-vs-positive-zero",
        "positive-vs-negative-zero",
        "undefined-accessors-compatible",
        "getter-to-undefined-incompatible",
        "setter-to-undefined-incompatible",
    ),
)
def test_descriptor_same_value_and_explicit_undefined_are_exact(
    source: str,
    panel_value: str,
    panel_token: str,
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", panel_value, panel_token),
        ],
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "Object.prototype.ownKeys=function(){return ['Admin']};"
                "const ROUTES=Object.values("
                "new Proxy({Home:'/',Admin:'/admin'},{}));"
            ),
            None,
        ),
        (
            (
                "Object.prototype.get=function(){return '/evil'};"
                "const ROUTES=Object.values("
                "new Proxy({Home:'/',Admin:'/admin'},{}));"
            ),
            None,
        ),
        (
            (
                "Object.prototype.set=function(){return true};"
                "const ROUTES=Object.values(Object.assign("
                "new Proxy({},{}),{Home:'/',Admin:'/admin'}));"
            ),
            None,
        ),
        (
            (
                "const handler=Object.create(null);"
                "const ROUTES=Object.values("
                "new Proxy({Home:'/',Admin:'/admin'},handler));"
            ),
            [
                ("ROUTES", "Home", "/", "'/'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
        ),
    ],
    ids=(
        "inherited-own-keys",
        "inherited-get",
        "inherited-set",
        "null-prototype-empty-control",
    ),
)
def test_proxy_empty_handler_requires_prototype_trap_authority(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)
    assert not first_partial
    assert not repeated_partial
    _assert_atomic_dynamic_abstention(
        first_results,
        first_context,
        ["/admin", "/evil"],
    )
    _assert_atomic_dynamic_abstention(
        repeated_results,
        repeated_context,
        ["/admin", "/evil"],
    )
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "ROUTES",
        "mutation_kind": "declaration_initializer",
        "line": 1,
    }
    assert _incomplete_events(first_context) == [expected_event]
    assert _incomplete_events(repeated_context) == [expected_event]


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            "const ROUTES=Object.values({['__proto__']:'/proto-own',Admin:'/admin'});",
            [
                ("ROUTES", "__proto__", "/proto-own", "'/proto-own'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
        ),
        (
            (
                "const target={['__proto__']:'/old',Admin:'/admin'};"
                "const ROUTES=Object.values(Object.assign("
                "target,{['__proto__']:'/final'}));"
            ),
            [
                ("ROUTES", "__proto__", "/final", "'/final'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            ("/old",),
        ),
    ],
    ids=("direct-object-values", "object-assign-overwrite"),
)
def test_computed_proto_is_an_own_enumerable_data_property(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.defineProperty(Pages,'Admin',{"
                "get(){Pages.Settings='/side';return '/final'},"
                "enumerable:true,configurable:true});"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/settings", "'/settings'"),
            ],
            ("/stale", "/side"),
        ),
        (
            (
                "const Source={get Admin(){"
                "Pages.Settings='/side';return '/final'}};"
                "const Pages={Admin:'/stale',Settings:'/settings'};"
                "Object.assign(Pages,Source);"
            ),
            [
                ("Pages", "Admin", "/final", "'/final'"),
                ("Pages", "Settings", "/side", "'/side'"),
            ],
            ("/stale", "/settings"),
        ),
    ],
    ids=("install-only-getter-projection", "object-assign-committed-getter"),
)
def test_accessor_install_and_committed_read_phases_are_distinct(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


def test_accessor_read_occurrence_commits_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "const Source={get Admin(){return '/final'}};"
        "const Pages={Admin:'/stale'};"
        "Object.assign(Pages,Source);"
    )
    original = RouteDetector._catalog_accessor_result
    counts: dict[RouteDetector, int] = {}

    def counted_accessor_result(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        if (
            isinstance(source_range, list)
            and len(source_range) == 2
            and all(isinstance(value, int) for value in source_range)
            and source[int(source_range[0]) : int(source_range[1])].startswith("get Admin")
        ):
            counts[self] = counts.get(self, 0) + 1
        return original(self, accessor, *args, **kwargs)

    monkeypatch.setattr(
        RouteDetector,
        "_catalog_accessor_result",
        counted_accessor_result,
    )
    first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
    repeated_results, repeated_context, repeated_partial, repeated_detector = (
        _analyze_with_detector(source)
    )
    expected = [("Pages", "Admin", "/final", "'/final'")]
    _assert_exact_catalog_inventory(
        source,
        first_results,
        first_context,
        first_partial,
        expected,
        ("/stale",),
    )
    _assert_exact_catalog_inventory(
        source,
        repeated_results,
        repeated_context,
        repeated_partial,
        expected,
        ("/stale",),
    )
    assert counts[first_detector] == 1
    assert counts[repeated_detector] == 1
    assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
        repeated_results
    )


@pytest.mark.parametrize(
    "value_expression",
    ["undefined", "void 0"],
    ids=("identifier", "void-expression"),
)
def test_omitted_descriptor_value_is_exact_undefined(
    value_expression: str,
) -> None:
    source = (
        "const Pages={};"
        "Object.defineProperty(Pages,'Ghost',"
        "{writable:false,configurable:false});"
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "Object.defineProperty(Pages,'Ghost',"
        f"{{value:{value_expression}}});"
        "SAFE_ROUTES.Panel='/after';"
    )

    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/after", "'/after'"),
        ],
        forbidden_values=("/old",),
    )


def _composite_native_route_source(count: int, safe_position: str) -> str:
    safe = "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
    assign_properties = ",".join(f"A{index}:'/a{index}'" for index in range(count))
    descriptors = ",".join(
        f"D{index}:{{value:'/d{index}',enumerable:true}}" for index in range(count)
    )
    group = (
        "const ROUTES={Seed:'/seed'};"
        f"const Source={{{assign_properties},"
        "get Accessor(){return '/accessor'}};"
        "Object.assign(ROUTES,Source);"
        f"Object.defineProperties(ROUTES,{{{descriptors}}});"
    )
    return safe + group if safe_position == "first" else group + safe


def _composite_native_route_expected(
    count: int,
    safe_position: str,
) -> list[tuple[str, str, str, str]]:
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    routes = [("ROUTES", "Seed", "/seed", "'/seed'")]
    routes.extend(("ROUTES", f"A{index}", f"/a{index}", f"'/a{index}'") for index in range(count))
    routes.append(("ROUTES", "Accessor", "/accessor", "'/accessor'"))
    routes.extend(("ROUTES", f"D{index}", f"/d{index}", f"'/d{index}'") for index in range(count))
    return [*safe, *routes] if safe_position == "first" else [*routes, *safe]


def _semantic_catalog_signature(results: list[RuleResult]) -> list[tuple[object, ...]]:
    return sorted(
        (
            result.metadata.get("declaration_name"),
            result.metadata.get("member_name"),
            result.extracted_value,
            result.rule_id,
            result.category,
            result.confidence,
            result.value_type,
            tuple(result.tags),
        )
        for result in _catalog_results(results)
    )


@pytest.mark.parametrize("boundary", ["exact", "over"])
def test_composite_native_route_work_boundary_is_atomic_and_order_invariant(
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    sources = {
        position: _composite_native_route_source(4, position) for position in ("first", "last")
    }
    generous: dict[str, tuple[list[RuleResult], AnalysisContext, bool, RouteDetector]] = {
        position: _analyze_with_detector(source) for position, source in sources.items()
    }
    exact_work = generous["first"][3]._static_work
    assert exact_work == generous["last"][3]._static_work
    assert exact_work > 1
    for position, (results, context, partial, _detector) in generous.items():
        _assert_exact_catalog_inventory(
            sources[position],
            results,
            context,
            partial,
            _composite_native_route_expected(4, position),
        )

    cap = exact_work if boundary == "exact" else exact_work - 1
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", cap)
    bounded = {position: _analyze_with_detector(source) for position, source in sources.items()}
    if boundary == "exact":
        for position, (results, context, partial, detector) in bounded.items():
            assert detector._static_work == exact_work
            _assert_exact_catalog_inventory(
                sources[position],
                results,
                context,
                partial,
                _composite_native_route_expected(4, position),
            )
        return

    safe_signature: list[tuple[object, ...]] | None = None
    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": exact_work,
        "max_work": exact_work - 1,
    }
    private_values = [
        "/seed",
        "/accessor",
        *(f"/a{index}" for index in range(4)),
        *(f"/d{index}" for index in range(4)),
    ]
    for results, context, partial, detector in bounded.values():
        assert not partial
        assert detector._static_work == exact_work
        assert [
            (
                result.metadata.get("declaration_name"),
                result.metadata.get("member_name"),
                result.extracted_value,
            )
            for result in _catalog_results(results)
        ] == [
            ("SAFE_ROUTES", "Home", "/safe"),
            ("SAFE_ROUTES", "Panel", "/panel"),
        ]
        current_signature = _semantic_catalog_signature(results)
        if safe_signature is None:
            safe_signature = current_signature
        else:
            assert current_signature == safe_signature
        assert _incomplete_events(context) == [expected_event]
        assert _nested_keys([expected_event]) & _PRIVATE_EVENT_KEYS == set()
        serialized = json.dumps(expected_event, sort_keys=True)
        assert all(value not in serialized for value in private_values)


def test_composite_native_route_work_is_linear_and_repeatable() -> None:
    work_by_count: dict[int, int] = {}
    for count in (2, 4, 8):
        work_by_position: dict[str, int] = {}
        semantic_by_position: dict[str, list[tuple[object, ...]]] = {}
        for position in ("first", "last"):
            source = _composite_native_route_source(count, position)
            first_results, first_context, first_partial, first_detector = _analyze_with_detector(
                source
            )
            repeated_results, repeated_context, repeated_partial, repeated_detector = (
                _analyze_with_detector(source)
            )
            _assert_exact_catalog_inventory(
                source,
                first_results,
                first_context,
                first_partial,
                _composite_native_route_expected(count, position),
            )
            _assert_exact_catalog_inventory(
                source,
                repeated_results,
                repeated_context,
                repeated_partial,
                _composite_native_route_expected(count, position),
            )
            assert first_detector._static_work == repeated_detector._static_work
            assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
                repeated_results
            )
            assert _incomplete_events(first_context) == _incomplete_events(repeated_context)
            work_by_position[position] = first_detector._static_work
            semantic_by_position[position] = _semantic_catalog_signature(first_results)
        assert work_by_position["first"] == work_by_position["last"]
        assert semantic_by_position["first"] == semantic_by_position["last"]
        work_by_count[count] = work_by_position["first"]

    first_delta = work_by_count[4] - work_by_count[2]
    second_delta = work_by_count[8] - work_by_count[4]
    assert first_delta > 0
    assert second_delta == 2 * first_delta
    assert first_delta >= 2 * (4 - 2)


def _d1k_raw_directive_source(directive: str) -> str:
    return (
        "const Pages={Admin:'/locked'};"
        "Object.defineProperty(Pages,'Admin',"
        "{value:'/locked',writable:false,configurable:true});"
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        f"function write(){{{directive}"
        "Pages.Admin='/blocked';SAFE_ROUTES.Panel='/after'}"
        "try{write()}catch{SAFE_ROUTES.Panel='/caught'}"
    )


def _d1k_throw_prefix_source(count: int) -> str:
    directives = "".join(f"'prefix-{index}';" for index in range(count))
    return (
        f"function stop(){{{directives}throw 1}}"
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "try{const receipt=stop();SAFE_ROUTES.Panel='/skipped'}"
        "catch{SAFE_ROUTES.Panel='/caught'}"
    )


def test_d1k_directive_raw_semantics_and_prefix_work_is_linear() -> None:
    raw_rows = (
        ("'use strict';", "/caught", "'/caught'", ("/old", "/blocked", "/after")),
        (
            "'use\\x20strict';",
            "/after",
            "'/after'",
            ("/old", "/blocked", "/caught"),
        ),
        (
            "'use\\u0020strict';",
            "/after",
            "'/after'",
            ("/old", "/blocked", "/caught"),
        ),
    )
    for directive, panel_value, panel_token, forbidden in raw_rows:
        source = _d1k_raw_directive_source(directive)
        _assert_repeated_exact_catalog_inventory(
            source,
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "Panel", panel_value, panel_token),
            ],
            forbidden_values=forbidden,
        )

    work_by_count: dict[int, int] = {}
    for count in (8, 16, 32):
        source = _d1k_throw_prefix_source(count)
        expected = [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ]
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
            ("/old", "/skipped"),
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
            ("/old", "/skipped"),
        )
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work

    first_delta = work_by_count[16] - work_by_count[8]
    second_delta = work_by_count[32] - work_by_count[16]
    assert first_delta > 0
    assert second_delta == 2 * first_delta


def _d1k_setter_matrix_source(count: int) -> str:
    setters = ",".join(f"set K{index}(value){{this.Stored{index}=value}}" for index in range(count))
    source_entries = ",".join(f"K{index}:'/r{index}'" for index in range(count))
    return f"const target={{{setters}}};const ROUTES=Object.assign(target,{{{source_entries}}});"


def _d1k_setter_matrix_expected(count: int) -> list[tuple[str, str, str, str]]:
    return [("ROUTES", f"Stored{index}", f"/r{index}", f"'/r{index}'") for index in range(count)]


def test_d1k_object_assign_setter_matrix_is_indexed_and_exact_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_accessor = RouteDetector._catalog_accessor_result
    original_property_name = RouteDetector._static_property_name
    active_source = [""]
    accessor_counts: dict[RouteDetector, int] = {}
    property_counts: dict[RouteDetector, int] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        if (
            isinstance(source_range, list)
            and len(source_range) == 2
            and all(isinstance(value, int) for value in source_range)
            and active_source[0][int(source_range[0]) : int(source_range[1])].startswith("set K")
        ):
            accessor_counts[self] = accessor_counts.get(self, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    def counted_property_name(
        self: RouteDetector,
        prop: dict[str, Any],
        evaluation_order: int | None = None,
    ) -> str:
        source_range = prop.get("range")
        if (
            isinstance(source_range, list)
            and len(source_range) == 2
            and all(isinstance(value, int) for value in source_range)
            and active_source[0][int(source_range[0]) : int(source_range[1])].startswith("set K")
        ):
            property_counts[self] = property_counts.get(self, 0) + 1
        return original_property_name(self, prop, evaluation_order)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    monkeypatch.setattr(RouteDetector, "_static_property_name", counted_property_name)

    work_by_count: dict[int, int] = {}
    property_visits_by_count: dict[int, int] = {}
    for count in (4, 8, 16):
        source = _d1k_setter_matrix_source(count)
        active_source[0] = source
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        expected = _d1k_setter_matrix_expected(count)
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
        )
        assert accessor_counts[first_detector] == count
        assert accessor_counts[repeated_detector] == count
        assert property_counts[first_detector] == property_counts[repeated_detector]
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work
        property_visits_by_count[count] = property_counts[first_detector]

    assert property_visits_by_count[16] <= 3 * property_visits_by_count[8]
    first_delta = work_by_count[8] - work_by_count[4]
    second_delta = work_by_count[16] - work_by_count[8]
    assert first_delta > 0
    assert second_delta == 2 * first_delta


def _d1k_container_version_source(count: int) -> str:
    unrelated = "".join(f"const J{index}={{}};J{index}.x{index}={index};" for index in range(count))
    snapshots = "".join(f"const ROUTE_{index}=Object.values(BASE);" for index in range(count))
    return unrelated + "const BASE={Home:'/',Admin:'/admin'};" + snapshots


def test_d1k_container_snapshot_version_lookup_is_indexed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_stable = RouteDetector._catalog_container_binding_stable
    examined: dict[RouteDetector, int] = {}

    class CountingMemberVersions(MutableMapping[Any, Any]):
        def __init__(self, values: MutableMapping[Any, Any], owner: RouteDetector) -> None:
            self._values = dict(values)
            self._owner = owner

        def __getitem__(self, key: Any) -> Any:
            return self._values[key]

        def __setitem__(self, key: Any, value: Any) -> None:
            self._values[key] = value

        def __delitem__(self, key: Any) -> None:
            del self._values[key]

        def __iter__(self) -> Iterator[Any]:
            for key in self._values:
                examined[self._owner] = examined.get(self._owner, 0) + 1
                yield key

        def __len__(self) -> int:
            return len(self._values)

    def counted_stable(
        self: RouteDetector,
        node: Any,
        evaluation_order: int,
        *,
        allow_replayable_members: bool = True,
    ) -> bool:
        if not isinstance(self._member_versions, CountingMemberVersions):
            self._member_versions = cast(
                Any,
                CountingMemberVersions(self._member_versions, self),
            )
        return original_stable(
            self,
            node,
            evaluation_order,
            allow_replayable_members=allow_replayable_members,
        )

    monkeypatch.setattr(
        RouteDetector,
        "_catalog_container_binding_stable",
        counted_stable,
    )

    work_by_count: dict[int, int] = {}
    examined_by_count: dict[int, int] = {}
    expected = [
        ("ROUTE_0", "Home", "/", "'/'"),
        ("ROUTE_0", "Admin", "/admin", "'/admin'"),
    ]
    for count in (4, 8, 16):
        source = _d1k_container_version_source(count)
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
        )
        assert examined[first_detector] == examined[repeated_detector]
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work
        examined_by_count[count] = examined[first_detector]

    assert examined_by_count[16] <= 3 * examined_by_count[8]
    first_delta = work_by_count[8] - work_by_count[4]
    second_delta = work_by_count[16] - work_by_count[8]
    assert first_delta > 0
    assert second_delta == 2 * first_delta


def _d1k_owner_alias_source(count: int) -> str:
    groups = ",".join(
        (f"G{index}:{{ROUTE_{index}:{{Home:'/oldh{index}',Panel:'/old{index}'}}}}")
        for index in range(count)
    )
    aliases = "".join(f"const Alias{index}=APP.G{index}.ROUTE_{index};" for index in range(count))
    replacements = "".join(
        (f"APP.G{index}={{ROUTE_{index}:{{Home:'/h{index}',Panel:'/final{index}'}}}};")
        for index in range(count)
    )
    return f"const APP={{{groups}}};" + aliases + replacements


def _d1k_owner_alias_expected(count: int) -> list[tuple[str, str, str, str]]:
    expected: list[tuple[str, str, str, str]] = []
    for index in range(count):
        expected.extend(
            (
                (
                    f"APP.G{index}.ROUTE_{index}",
                    "Home",
                    f"/h{index}",
                    f"'/h{index}'",
                ),
                (
                    f"APP.G{index}.ROUTE_{index}",
                    "Panel",
                    f"/final{index}",
                    f"'/final{index}'",
                ),
            )
        )
    return expected


def test_d1k_owner_state_alias_mutations_are_indexed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_prefix = RouteDetector._catalog_binding_has_prefix
    active_count = [0]

    def counted_prefix(
        binding: tuple[int, str],
        prefix: tuple[int, str],
    ) -> bool:
        active_count[0] += 1
        return original_prefix(binding, prefix)

    monkeypatch.setattr(
        RouteDetector,
        "_catalog_binding_has_prefix",
        staticmethod(counted_prefix),
    )

    work_by_count: dict[int, int] = {}
    prefix_visits_by_count: dict[int, int] = {}
    for count in (4, 8, 16):
        source = _d1k_owner_alias_source(count)
        active_count[0] = 0
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        first_prefix_visits = active_count[0]
        active_count[0] = 0
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        assert active_count[0] == first_prefix_visits
        expected = _d1k_owner_alias_expected(count)
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
            (
                *(f"/oldh{index}" for index in range(count)),
                *(f"/old{index}" for index in range(count)),
            ),
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
            (
                *(f"/oldh{index}" for index in range(count)),
                *(f"/old{index}" for index in range(count)),
            ),
        )
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work
        prefix_visits_by_count[count] = first_prefix_visits

    assert prefix_visits_by_count[16] <= 3 * prefix_visits_by_count[8]
    first_delta = work_by_count[8] - work_by_count[4]
    second_delta = work_by_count[16] - work_by_count[8]
    assert first_delta > 0
    assert second_delta == 2 * first_delta


def _d1k_abrupt_suffix_source(count: int) -> str:
    private_members = ",".join(f"K{index}:'/private{index}'" for index in range(count))
    return (
        "const Pages={Admin:'/locked'};"
        "Object.defineProperty(Pages,'Admin',"
        "{value:'/locked',writable:false,configurable:true});"
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "function stop(){'use strict';Pages.Admin='/blocked';"
        f"const PRIVATE_ROUTES={{{private_members}}};"
        "}"
        "try{stop()}catch{SAFE_ROUTES.Panel='/caught'}"
    )


def _d1k_count_repeated_abrupt_visits(
    source: str,
    repetitions: int,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[int, set[int]]:
    parsed = parse_js(source, language_hint="typescript")
    assert parsed.success
    assert parsed.ast is not None
    detector = RouteDetector()
    nodes = detector._build_route_scopes(parsed.ast)
    anchor = next(
        node
        for node in nodes
        if node.get("type") == "AssignmentExpression"
        and isinstance(node.get("range"), list)
        and source[int(node["range"][0]) : int(node["range"][1])] == "Pages.Admin='/blocked'"
    )
    original_iter_nodes = detector._iter_nodes
    visits = [0]

    def counted_iter_nodes(node: Any) -> Iterator[dict[str, Any]]:
        for child in original_iter_nodes(node):
            visits[0] += 1
            yield child

    monkeypatch.setattr(detector, "_iter_nodes", counted_iter_nodes)
    detector._mark_catalog_abrupt(anchor)
    first_unreachable = set(detector._catalog_unreachable_nodes)
    for _index in range(repetitions - 1):
        detector._mark_catalog_abrupt(anchor)
        assert detector._catalog_unreachable_nodes == first_unreachable
    return visits[0], first_unreachable


def test_d1k_abrupt_suffix_marking_is_idempotent_and_linear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    semantic_source = _d1k_abrupt_suffix_source(16)
    _assert_repeated_exact_catalog_inventory(
        semantic_source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        forbidden_values=(
            "/old",
            "/blocked",
            *(f"/private{index}" for index in range(16)),
        ),
    )

    visits_by_count: dict[int, int] = {}
    for count in (8, 16):
        visits, unreachable = _d1k_count_repeated_abrupt_visits(
            _d1k_abrupt_suffix_source(count),
            count,
            monkeypatch,
        )
        assert unreachable
        visits_by_count[count] = visits
    assert visits_by_count[16] <= 3 * visits_by_count[8]

    runtime_source = _d1k_abrupt_suffix_source(512)
    parsed = parse_js(runtime_source, language_hint="typescript")
    assert parsed.success
    assert parsed.ast is not None
    detector = RouteDetector()
    nodes = detector._build_route_scopes(parsed.ast)
    anchor = next(
        node
        for node in nodes
        if node.get("type") == "AssignmentExpression"
        and isinstance(node.get("range"), list)
        and runtime_source[int(node["range"][0]) : int(node["range"][1])]
        == "Pages.Admin='/blocked'"
    )
    started = time.perf_counter()
    for _index in range(512):
        detector._mark_catalog_abrupt(anchor)
    assert time.perf_counter() - started < 2.0


def _d1k_descriptor_loop_source(count: int) -> str:
    descriptors = ",".join(
        (f"get K{index}(){{return {{value:'/d{index}',enumerable:true}}}}")
        for index in range(count)
    )
    return f"const ROUTES={{Seed:'/seed'}};Object.defineProperties(ROUTES,{{{descriptors}}});"


def _d1k_descriptor_loop_expected(count: int) -> list[tuple[str, str, str, str]]:
    return [
        ("ROUTES", "Seed", "/seed", "'/seed'"),
        *[("ROUTES", f"K{index}", f"/d{index}", f"'/d{index}'") for index in range(count)],
    ]


def test_d1k_define_properties_descriptor_work_is_charged_linear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_accessor = RouteDetector._catalog_accessor_result
    active_source = [""]
    accessor_counts: dict[RouteDetector, int] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        if (
            isinstance(source_range, list)
            and len(source_range) == 2
            and all(isinstance(value, int) for value in source_range)
            and active_source[0][int(source_range[0]) : int(source_range[1])].startswith("get K")
        ):
            accessor_counts[self] = accessor_counts.get(self, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)

    work_by_count: dict[int, int] = {}
    for count in (0, 4, 8, 16):
        source = _d1k_descriptor_loop_source(count)
        active_source[0] = source
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        expected = _d1k_descriptor_loop_expected(count)
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
        )
        assert accessor_counts.get(first_detector, 0) == count
        assert accessor_counts.get(repeated_detector, 0) == count
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work

    first_delta = work_by_count[8] - work_by_count[4]
    second_delta = work_by_count[16] - work_by_count[8]
    assert first_delta > 0
    assert second_delta == 2 * first_delta
    for count in (4, 8, 16):
        assert work_by_count[count] - work_by_count[0] >= count


def _d1k_proxy_preflight_source(count: int) -> str:
    getters = ",".join(
        (f"get P{index}(){{SAFE_ROUTES.Panel='/side{index}';return '/p{index}'}}")
        for index in range(count)
    )
    return (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "const ROUTES={Seed:'/seed'};"
        "const receipt=Object.assign("
        f"ROUTES,new Proxy({{{getters}}},Object.create(null)));"
    )


def _d1k_proxy_preflight_expected(
    count: int,
) -> list[tuple[str, str, str, str]]:
    return [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        (
            "SAFE_ROUTES",
            "Panel",
            f"/side{count - 1}",
            f"'/side{count - 1}'",
        ),
        ("ROUTES", "Seed", "/seed", "'/seed'"),
        *[("ROUTES", f"P{index}", f"/p{index}", f"'/p{index}'") for index in range(count)],
    ]


def test_d1k_proxy_preflight_accessors_commit_once_linear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_accessor = RouteDetector._catalog_accessor_result
    original_proxy = RouteDetector._catalog_transparent_proxy_target
    active_source = [""]
    accessor_counts: dict[RouteDetector, int] = {}
    proxy_counts: dict[RouteDetector, int] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        if (
            isinstance(source_range, list)
            and len(source_range) == 2
            and all(isinstance(value, int) for value in source_range)
            and active_source[0][int(source_range[0]) : int(source_range[1])].startswith("get P")
        ):
            accessor_counts[self] = accessor_counts.get(self, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    def counted_proxy(
        self: RouteDetector,
        node: Any,
        evaluation_order: int,
    ) -> dict[str, Any] | None:
        proxy_counts[self] = proxy_counts.get(self, 0) + 1
        return original_proxy(self, node, evaluation_order)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    monkeypatch.setattr(
        RouteDetector,
        "_catalog_transparent_proxy_target",
        counted_proxy,
    )

    work_by_count: dict[int, int] = {}
    proxy_calls_by_count: dict[int, int] = {}
    for count in (4, 8, 16):
        source = _d1k_proxy_preflight_source(count)
        active_source[0] = source
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        expected = _d1k_proxy_preflight_expected(count)
        forbidden = (
            "/old",
            *(f"/side{index}" for index in range(count - 1)),
        )
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
            forbidden,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
            forbidden,
        )
        assert accessor_counts[first_detector] == count
        assert accessor_counts[repeated_detector] == count
        assert proxy_counts[first_detector] == proxy_counts[repeated_detector]
        assert first_detector._static_work == repeated_detector._static_work
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )
        work_by_count[count] = first_detector._static_work
        proxy_calls_by_count[count] = proxy_counts[first_detector]

    assert proxy_calls_by_count[4] == proxy_calls_by_count[8]
    assert proxy_calls_by_count[8] == proxy_calls_by_count[16]
    first_delta = work_by_count[8] - work_by_count[4]
    second_delta = work_by_count[16] - work_by_count[8]
    assert first_delta > 0
    assert second_delta == 2 * first_delta


def _d1k_composite_boundary_source(count: int, safe_position: str) -> str:
    safe = "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
    proxy_entries = ",".join(f"A{index}:'/a{index}'" for index in range(count))
    descriptors = ",".join(
        f"D{index}:{{value:'/d{index}',enumerable:true}}" for index in range(count)
    )
    group = (
        "const ROUTES={Seed:'/seed'};"
        "Object.assign(ROUTES,new Proxy("
        f"{{{proxy_entries},get Accessor(){{return '/accessor'}}}},"
        "Object.create(null)));"
        f"Object.defineProperties(ROUTES,{{{descriptors}}});"
    )
    return safe + group if safe_position == "first" else group + safe


def _d1k_composite_boundary_expected(
    count: int,
    safe_position: str,
) -> list[tuple[str, str, str, str]]:
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    routes = [("ROUTES", "Seed", "/seed", "'/seed'")]
    routes.extend(("ROUTES", f"A{index}", f"/a{index}", f"'/a{index}'") for index in range(count))
    routes.append(("ROUTES", "Accessor", "/accessor", "'/accessor'"))
    routes.extend(("ROUTES", f"D{index}", f"/d{index}", f"'/d{index}'") for index in range(count))
    return [*safe, *routes] if safe_position == "first" else [*routes, *safe]


def test_d1k_composite_work_n_n_plus_one_is_atomic_order_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sizes = (8, 9)
    positions = ("first", "last")
    sources = {
        (count, position): _d1k_composite_boundary_source(count, position)
        for count in sizes
        for position in positions
    }
    generous = {key: _analyze_with_detector(source) for key, source in sources.items()}
    work_by_count: dict[int, int] = {}
    for count in sizes:
        first_work = generous[(count, "first")][3]._static_work
        last_work = generous[(count, "last")][3]._static_work
        assert first_work == last_work
        work_by_count[count] = first_work
        first_signature: list[tuple[object, ...]] | None = None
        for position in positions:
            results, context, partial, _detector = generous[(count, position)]
            _assert_exact_catalog_inventory(
                sources[(count, position)],
                results,
                context,
                partial,
                _d1k_composite_boundary_expected(count, position),
            )
            signature = _semantic_catalog_signature(results)
            if first_signature is None:
                first_signature = signature
            else:
                assert signature == first_signature
    assert work_by_count[9] > work_by_count[8]

    cap = work_by_count[8]
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", cap)
    for position in positions:
        source = sources[(8, position)]
        expected = _d1k_composite_boundary_expected(8, position)
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        assert first_detector._static_work == cap
        assert repeated_detector._static_work == cap
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
        )
        assert _canonical_catalog_signature(first_results) == (
            _canonical_catalog_signature(repeated_results)
        )

    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": cap + 1,
        "max_work": cap,
    }
    private_values = [
        "/seed",
        "/accessor",
        *(f"/a{index}" for index in range(9)),
        *(f"/d{index}" for index in range(9)),
    ]
    safe_signature: list[tuple[object, ...]] | None = None
    for position in positions:
        source = sources[(9, position)]
        for _repeat in range(2):
            results, context, partial, detector = _analyze_with_detector(source)
            assert not partial
            assert detector._static_work == cap + 1
            assert [
                (
                    result.metadata.get("declaration_name"),
                    result.metadata.get("member_name"),
                    result.extracted_value,
                )
                for result in _catalog_results(results)
            ] == [
                ("SAFE_ROUTES", "Home", "/safe"),
                ("SAFE_ROUTES", "Panel", "/panel"),
            ]
            signature = _semantic_catalog_signature(results)
            if safe_signature is None:
                safe_signature = signature
            else:
                assert signature == safe_signature
            assert _incomplete_events(context) == [expected_event]
            assert _nested_keys([expected_event]) & _PRIVATE_EVENT_KEYS == set()
            serialized = json.dumps(expected_event, sort_keys=True)
            assert all(value not in serialized for value in private_values)


def test_d1l_object_assign_setter_only_source_reads_exact_undefined(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "const target={set Admin(value){"
        "SAFE_ROUTES.Panel='/side';throw 1}};"
        "const Source={set Admin(value){}};"
        "try{const ROUTES=Object.assign(target,Source);"
        "SAFE_ROUTES.Panel='/skipped'}"
        "catch{SAFE_ROUTES.Panel='/caught'}"
    )
    original_accessor = RouteDetector._catalog_accessor_result
    target_setter_counts: dict[RouteDetector, int] = {}
    source_setter_counts: dict[RouteDetector, int] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        accessor_source = (
            source[int(source_range[0]) : int(source_range[1])]
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(isinstance(value, int) for value in source_range)
            )
            else ""
        )
        if accessor_source == ("set Admin(value){SAFE_ROUTES.Panel='/side';throw 1}"):
            target_setter_counts[self] = target_setter_counts.get(self, 0) + 1
        elif accessor_source == "set Admin(value){}":
            source_setter_counts[self] = source_setter_counts.get(self, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        forbidden_values=("/old", "/side", "/skipped"),
    )
    assert len(target_setter_counts) == 2
    assert set(target_setter_counts.values()) == {1}
    assert source_setter_counts == {}


def test_d1l_object_assign_bare_return_getter_reads_exact_undefined(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "const target={set Admin(value){"
        "SAFE_ROUTES.Panel='/side';throw 1}};"
        "const Source={get Admin(){return}};"
        "try{const ROUTES=Object.assign(target,Source);"
        "SAFE_ROUTES.Panel='/skipped'}"
        "catch{SAFE_ROUTES.Panel='/caught'}"
    )
    original_accessor = RouteDetector._catalog_accessor_result
    source_getter_counts: dict[RouteDetector, int] = {}
    target_setter_counts: dict[RouteDetector, int] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        accessor_source = (
            source[int(source_range[0]) : int(source_range[1])]
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(isinstance(value, int) for value in source_range)
            )
            else ""
        )
        if accessor_source == "get Admin(){return}":
            source_getter_counts[self] = source_getter_counts.get(self, 0) + 1
        elif accessor_source == ("set Admin(value){SAFE_ROUTES.Panel='/side';throw 1}"):
            target_setter_counts[self] = target_setter_counts.get(self, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        forbidden_values=("/old", "/side", "/skipped"),
    )
    assert len(source_getter_counts) == 2
    assert set(source_getter_counts.values()) == {1}
    assert len(target_setter_counts) == 2
    assert set(target_setter_counts.values()) == {1}


def test_d1l_define_properties_uses_integer_own_property_key_order() -> None:
    source = (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "const Pages={};"
        "try{Object.defineProperties(Pages,{"
        "get 2(){SAFE_ROUTES.Panel='/side';"
        "return {value:'/two'}},"
        "1:{value:'/bad',get(){return '/also'}}"
        "});SAFE_ROUTES.Panel='/skipped'}"
        "catch{SAFE_ROUTES.Panel='/caught'}"
    )
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        forbidden_values=(
            "/old",
            "/side",
            "/two",
            "/bad",
            "/also",
            "/skipped",
        ),
    )


def test_d1l_define_properties_setter_only_map_entry_throws() -> None:
    source = (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/old'};"
        "const Pages={};"
        "try{Object.defineProperties(Pages,{set Admin(value){}});"
        "SAFE_ROUTES.Panel='/skipped'}"
        "catch{SAFE_ROUTES.Panel='/caught'}"
    )
    _assert_repeated_exact_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        forbidden_values=("/old", "/skipped"),
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        (
            (
                "const ROUTES={Home:'/initial'};"
                "Object.defineProperty(ROUTES,'Slot',"
                "{set(value){this.Home=value},enumerable:true});"
                "Object.assign(ROUTES,{Slot:'/one'},{Slot:'/two'});"
            ),
            [("ROUTES", "Home", "/two", "'/two'")],
            ("/initial", "/one"),
        ),
        (
            (
                "const ROUTES={Home:'/initial'};"
                "const target={set Slot(value){ROUTES.Home=value}};"
                "const receipt=Object.assign("
                "target,{Slot:'/one'},{Slot:'/two'});"
            ),
            [("ROUTES", "Home", "/two", "'/two'")],
            ("/initial", "/one"),
        ),
        (
            (
                "const ROUTES={Home:'/initial'};"
                "Object.defineProperties(ROUTES,{"
                "Slot:{set(value){this.Home=value},enumerable:true},"
                "Stop:{set(value){throw 1},enumerable:true}});"
                "try{Object.assign("
                "ROUTES,{Slot:'/one',Stop:'/stop'},{Slot:'/two'});"
                "ROUTES.Home='/skipped'}catch{}"
            ),
            [("ROUTES", "Home", "/one", "'/one'")],
            ("/initial", "/stop", "/two", "/skipped"),
        ),
    ],
    ids=(
        "catalog-state-target-last-source-wins",
        "object-literal-target-last-source-wins",
        "abrupt-first-source-stops-before-second",
    ),
)
def test_d1o_object_assign_target_setter_occurrences_follow_source_order(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    (
        "source",
        "expected",
        "forbidden_values",
        "accessor_expectations",
    ),
    [
        (
            (
                "const H=Object.create(null);H.get={};"
                "const P=new Proxy({Admin:'/admin'},H);"
                "const SAFE_ROUTES={Home:'/safe',Panel:'/initial'};"
                "try{Object.assign(SAFE_ROUTES,P);"
                "SAFE_ROUTES.Panel='/skipped'}"
                "catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/initial", "/skipped", "/admin"),
            (),
        ),
        (
            (
                "const H=Object.create(null);H.get=()=>'/trap';delete H.get;"
                "const P=new Proxy({Admin:'/admin'},H);"
                "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            ("/trap",),
            (("()=>'/trap'", 0),),
        ),
        (
            (
                "const ROUTES={Home:'/home'};"
                "const P=new Proxy(ROUTES,Object.create(null));"
                "Object.assign(P,{Admin:'/admin'});"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
            (),
        ),
        (
            (
                "const T={Admin:'/old'};"
                "const P=new Proxy(T,Object.create(null));T.Admin='/final';"
                "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/final", "'/final'"),
            ],
            ("/old",),
            (),
        ),
        (
            (
                "const SAFE_ROUTES={Home:'/safe',Panel:'/initial'};"
                "const ROUTES={};"
                "const D={get value(){SAFE_ROUTES.Panel='/side';throw 1}};"
                "try{Object.defineProperty(ROUTES,'Admin',D);"
                "SAFE_ROUTES.Panel='/skipped'}"
                "catch{SAFE_ROUTES.Panel='/caught'}"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
            ],
            ("/initial", "/side", "/skipped"),
            (("get value(){SAFE_ROUTES.Panel='/side';throw 1}", 1),),
        ),
        (
            (
                "const ROUTES={Home:'/home',Seen:'/initial'};"
                "const D={get value(){ROUTES.Seen='/side';return '/admin'}};"
                "Object.defineProperty(ROUTES,'Admin',D);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Seen", "/side", "'/side'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            ("/initial",),
            (("get value(){ROUTES.Seen='/side';return '/admin'}", 1),),
        ),
        (
            (
                "const D={value:'/old',writable:true};D.value='/final';"
                "const ROUTES={Home:'/home'};"
                "Object.defineProperty(ROUTES,'Admin',D);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/final", "'/final'"),
            ],
            ("/old",),
            (),
        ),
        (
            (
                "const D={Admin:{value:'/hidden'}};delete D.Admin;"
                "const ROUTES={Home:'/home'};Object.defineProperties(ROUTES,D);"
            ),
            [("ROUTES", "Home", "/home", "'/home'")],
            ("/hidden",),
            (),
        ),
        (
            (
                "const D={Admin:{value:'/hidden'}};"
                "Object.defineProperty(D,'Admin',{enumerable:false});"
                "const ROUTES={Home:'/home'};Object.defineProperties(ROUTES,D);"
            ),
            [("ROUTES", "Home", "/home", "'/home'")],
            ("/hidden",),
            (),
        ),
        (
            (
                "const APP={};Object.defineProperties(APP,{"
                "ROUTES:{value:{Home:'/home',Admin:'/admin'},"
                "enumerable:true,writable:true,configurable:true}});"
            ),
            [
                ("APP.ROUTES", "Home", "/home", "'/home'"),
                ("APP.ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
            (),
        ),
        (
            (
                "const Source={Admin:'/hidden'};"
                "Object.defineProperty(Source,'Admin',{enumerable:false});"
                "const ROUTES={Home:'/home'};Object.assign(ROUTES,Source);"
            ),
            [("ROUTES", "Home", "/home", "'/home'")],
            ("/hidden",),
            (),
        ),
        (
            (
                "const Source={Admin:'/admin'};"
                "Object.defineProperty(Source,'Admin',{enumerable:false});"
                "Object.defineProperty(Source,'Admin',{enumerable:true});"
                "const ROUTES={Home:'/home'};Object.assign(ROUTES,Source);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
            (),
        ),
        (
            (
                "const target={set Alias(v){this.Seen='/old'}};"
                "delete target.Alias;"
                "const ROUTES=Object.assign(target,{Alias:'/final'});"
            ),
            [("ROUTES", "Alias", "/final", "'/final'")],
            ("/old",),
            (("set Alias(v){this.Seen='/old'}", 0),),
        ),
        (
            (
                "const ROUTES={Seen:'/initial'};"
                "Object.defineProperty(ROUTES,'Alias',{"
                "set:(v)=>{this.Seen=v},configurable:true});"
                "Object.assign(ROUTES,{Alias:'/lexical'});"
            ),
            [("ROUTES", "Seen", "/initial", "'/initial'")],
            ("/lexical",),
            (("(v)=>{this.Seen=v}", 1),),
        ),
        (
            (
                "const ROUTES={Seen:'/initial'};"
                "Object.defineProperty(ROUTES,'Alias',{"
                "set:function(v){this.Seen=v},configurable:true});"
                "Object.assign(ROUTES,{Alias:'/final'});"
            ),
            [("ROUTES", "Seen", "/final", "'/final'")],
            ("/initial",),
            (("function(v){this.Seen=v}", 1),),
        ),
        (
            (
                "const ROUTES={Home:'/home'};"
                "Object.assign(ROUTES,null,undefined,1,true,{Admin:'/admin'});"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/admin", "'/admin'"),
            ],
            (),
            (),
        ),
    ],
    ids=(
        "proxy-final-noncallable-handler-abrupt",
        "proxy-mutated-then-deleted-handler-transparent",
        "proxy-direct-target-assign",
        "proxy-source-target-final-write",
        "descriptor-getter-throw",
        "descriptor-getter-normal-side-effect-value",
        "descriptor-value-final-write",
        "descriptor-map-final-delete",
        "descriptor-map-final-nonenumerable",
        "parent-slot-define-properties",
        "assign-source-final-nonenumerable",
        "assign-source-false-then-true-enumerable",
        "deleted-initial-setter-becomes-data",
        "arrow-setter-lexical-this",
        "ordinary-function-setter-dynamic-this",
        "assign-nullish-keyless-primitive-sources",
    ),
)
def test_d1p_proxy_descriptor_semantic_matrix(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
    accessor_expectations: tuple[tuple[str, int], ...],
) -> None:
    original_accessor = RouteDetector._catalog_accessor_result
    accessor_counts: dict[RouteDetector, dict[str, int]] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        accessor_source = (
            source[int(source_range[0]) : int(source_range[1])]
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(isinstance(value, int) for value in source_range)
            )
            else ""
        )
        for marker, _expected_count in accessor_expectations:
            if accessor_source == marker:
                detector_counts = accessor_counts.setdefault(self, {})
                detector_counts[marker] = detector_counts.get(marker, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
    repeated_results, repeated_context, repeated_partial, repeated_detector = (
        _analyze_with_detector(source)
    )
    _assert_exact_catalog_inventory(
        source,
        first_results,
        first_context,
        first_partial,
        expected,
        forbidden_values,
    )
    _assert_exact_catalog_inventory(
        source,
        repeated_results,
        repeated_context,
        repeated_partial,
        expected,
        forbidden_values,
    )
    assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
        repeated_results
    )
    assert first_detector._static_work == repeated_detector._static_work
    for marker, expected_count in accessor_expectations:
        assert accessor_counts.get(first_detector, {}).get(marker, 0) == expected_count
        assert accessor_counts.get(repeated_detector, {}).get(marker, 0) == expected_count


def _d1p_descriptor_field_source(
    extra_fields: int,
    *,
    safe_position: str | None = None,
) -> str:
    fields = ",".join(
        [
            *(["configurable:true"] * (extra_fields + 1)),
            "value:'/admin'",
            "enumerable:true",
        ]
    )
    candidate = f"const ROUTES={{Seed:'/seed'}};Object.defineProperty(ROUTES,'Admin',{{{fields}}});"
    if safe_position is None:
        return candidate
    safe = "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
    return safe + candidate if safe_position == "first" else candidate + safe


def _d1p_descriptor_expected(
    safe_position: str | None = None,
) -> list[tuple[str, str, str, str]]:
    candidate = [
        ("ROUTES", "Seed", "/seed", "'/seed'"),
        ("ROUTES", "Admin", "/admin", "'/admin'"),
    ]
    if safe_position is None:
        return candidate
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    return [*safe, *candidate] if safe_position == "first" else [*candidate, *safe]


def test_d1p_descriptor_field_work_charging_is_exact_linear() -> None:
    baseline_source = _d1p_descriptor_field_source(0)
    baseline_first = _analyze_with_detector(baseline_source)
    baseline_repeated = _analyze_with_detector(baseline_source)
    for results, context, partial, _detector in (baseline_first, baseline_repeated):
        _assert_exact_catalog_inventory(
            baseline_source,
            results,
            context,
            partial,
            _d1p_descriptor_expected(),
        )
    baseline_work = baseline_first[3]._static_work
    assert baseline_work == baseline_repeated[3]._static_work

    for count in (4, 8, 16):
        source = _d1p_descriptor_field_source(count)
        first_results, first_context, first_partial, first_detector = _analyze_with_detector(source)
        repeated_results, repeated_context, repeated_partial, repeated_detector = (
            _analyze_with_detector(source)
        )
        expected = _d1p_descriptor_expected()
        _assert_exact_catalog_inventory(
            source,
            first_results,
            first_context,
            first_partial,
            expected,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated_results,
            repeated_context,
            repeated_partial,
            expected,
        )
        assert first_detector._static_work == baseline_work + count
        assert repeated_detector._static_work == baseline_work + count
        assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
            repeated_results
        )


def _assert_d1p_inventory_with_event(
    source: str,
    results: list[RuleResult],
    context: AnalysisContext,
    partial: bool,
    expected: list[tuple[str, str, str, str]],
    expected_event: dict[str, object],
) -> None:
    event_free_context = AnalysisContext(
        file_url="route-unused-inventory.ts",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    _assert_exact_catalog_inventory(
        source,
        results,
        event_free_context,
        partial,
        expected,
    )
    assert _incomplete_events(context) == [expected_event]


def test_d1p_descriptor_field_work_boundary_is_atomic_order_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exact_count = 4
    positions = ("first", "last")
    baseline_sources = {
        position: _d1p_descriptor_field_source(0, safe_position=position) for position in positions
    }
    baseline = {
        position: _analyze_with_detector(source) for position, source in baseline_sources.items()
    }
    baseline_work = baseline["first"][3]._static_work
    assert baseline_work == baseline["last"][3]._static_work
    for position, (results, context, partial, _detector) in baseline.items():
        _assert_exact_catalog_inventory(
            baseline_sources[position],
            results,
            context,
            partial,
            _d1p_descriptor_expected(position),
        )

    cap = baseline_work + exact_count
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", cap)
    exact_signatures: dict[str, list[tuple[object, ...]]] = {}
    for position in positions:
        source = _d1p_descriptor_field_source(exact_count, safe_position=position)
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap
            _assert_exact_catalog_inventory(
                source,
                results,
                context,
                partial,
                _d1p_descriptor_expected(position),
            )
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        exact_signatures[position] = _semantic_catalog_signature(first[0])
    assert exact_signatures["first"] == exact_signatures["last"]

    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": cap + 1,
        "max_work": cap,
    }
    safe_expected = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    over_signatures: dict[str, list[tuple[object, ...]]] = {}
    private_values = ("/safe", "/panel", "/seed", "/admin")
    for position in positions:
        source = _d1p_descriptor_field_source(exact_count + 1, safe_position=position)
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap + 1
            _assert_d1p_inventory_with_event(
                source,
                results,
                context,
                partial,
                safe_expected,
                expected_event,
            )
            events = _incomplete_events(context)
            assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
            serialized = json.dumps(events, sort_keys=True)
            assert all(value not in serialized for value in private_values)
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        over_signatures[position] = _semantic_catalog_signature(first[0])
    assert over_signatures["first"] == over_signatures["last"]


_D1Q_PROXY_SEMANTIC_CASES = [
    pytest.param(
        (
            "const H=Object.create(null);H.get={};"
            "const P=new Proxy({},H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
        ],
        ("/before", "/caught"),
        (),
        id="src-get-noncallable-empty",
    ),
    pytest.param(
        (
            "const T={};Object.defineProperty(T,'Admin',"
            "{value:'/hidden',enumerable:false});"
            "const H=Object.create(null);H.get={};const P=new Proxy(T,H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
        ],
        ("/hidden", "/before", "/caught"),
        (),
        id="src-get-noncallable-nonenum",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.set={};"
            "const P=new Proxy({Admin:'/admin'},H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        ("/before", "/caught"),
        (),
        id="src-set-irrelevant",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get=undefined;"
            "const P=new Proxy({Admin:'/admin'},H);"
            "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="src-get-undefined",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get=null;"
            "const P=new Proxy({Admin:'/admin'},H);"
            "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="src-get-null",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.ownKeys={};const P=new Proxy({},H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/before", "/after"),
        (),
        id="src-ownkeys-noncallable-empty",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.getOwnPropertyDescriptor={};"
            "const P=new Proxy({},H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
        ],
        ("/before", "/caught"),
        (),
        id="src-gopd-noncallable-empty",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.getOwnPropertyDescriptor={};"
            "const P=new Proxy({Admin:'/admin'},H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/admin", "/before", "/after"),
        (),
        id="src-gopd-noncallable-keyed",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.get={};const P=new Proxy(ROUTES,H);"
            "try{Object.assign(P,{Admin:'/admin'});ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        ("/before", "/caught"),
        (),
        id="dst-get-irrelevant",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.assign(P,{Admin:'/new'});ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="dst-gopd-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.defineProperty={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.assign(P,{Admin:'/new'});ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="dst-define-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.set={};const P=new Proxy(ROUTES,H);"
            "try{Object.assign(P,{});ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
        ],
        ("/before", "/caught"),
        (),
        id="dst-set-noncallable-empty-source",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.set=null;H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.assign(P,{Admin:'/new'});ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="dst-downstream-nullish",
    ),
    pytest.param(
        (
            "const H=Object.create(null);const P=new Proxy({Admin:'/admin'},H);"
            "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);H.get={};"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="use-before-handler-mutation",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.get={};"
            "const P=new Proxy({Admin:'/admin'},H);"
            "try{Object.assign(ROUTES,P)}catch{}delete H.get;"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/after", "'/after'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        ("/before", "/caught"),
        (),
        id="throw-before-delete-use-after",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.get={};"
            "const P=new Proxy({Admin:'/admin'},H);"
            "try{throw 1;delete H.get;Object.assign(ROUTES,P);"
            "ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/admin", "/before", "/after"),
        (),
        id="throw-skips-delete-use-suffix",
    ),
    pytest.param(
        (
            "const proto=Object.create(null);const H=Object.create(proto);"
            "const P=new Proxy({Admin:'/admin'},H);proto.get={};"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/admin", "/before", "/after"),
        (),
        id="prototype-trap-after-construction",
    ),
    pytest.param(
        (
            "const proto=Object.create(null);const H=Object.create(proto);"
            "const P=new Proxy({Admin:'/admin'},H);proto.get={};delete proto.get;"
            "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="prototype-add-delete-before-use",
    ),
    pytest.param(
        (
            "let H=Object.create(null);const P=new Proxy({Admin:'/old'},H);"
            "H={get:{}};const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
        ],
        (),
        (),
        id="handler-binding-reassign",
    ),
    pytest.param(
        (
            "let T={Admin:'/old'};const P=new Proxy(T,Object.create(null));"
            "T={Admin:'/new'};const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
        ],
        ("/new",),
        (),
        id="target-binding-reassign",
    ),
    pytest.param(
        (
            "const T={Admin:'/admin'};"
            "const Inner=new Proxy(T,Object.create(null));"
            "const Outer=new Proxy(Inner,Object.create(null));"
            "const ROUTES={Home:'/home'};Object.assign(ROUTES,Outer);"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="nested-empty",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get={};"
            "const Inner=new Proxy({Admin:'/admin'},H);"
            "const Outer=new Proxy(Inner,Object.create(null));"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,Outer);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/admin", "/before", "/after"),
        (),
        id="nested-inner-noncallable",
    ),
    pytest.param(
        (
            "const H={get(target,key){return runtimeRoute(target,key)}};"
            "const P=new Proxy({Admin:'/private-admin'},H);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="callable-trap-dynamic",
    ),
    pytest.param(
        (
            "const T={Admin:'/old'};const P=new Proxy(T,Object.create(null));"
            "const FIRST_ROUTES={Home:'/first-home'};Object.assign(FIRST_ROUTES,P);"
            "T.Admin='/new';"
            "const SECOND_ROUTES={Home:'/second-home'};Object.assign(SECOND_ROUTES,P);"
        ),
        [
            ("FIRST_ROUTES", "Home", "/first-home", "'/first-home'"),
            ("FIRST_ROUTES", "Admin", "/old", "'/old'"),
            ("SECOND_ROUTES", "Home", "/second-home", "'/second-home'"),
            ("SECOND_ROUTES", "Admin", "/new", "'/new'"),
        ],
        (),
        (),
        id="target-mutation-between-uses",
    ),
    pytest.param(
        (
            "const H=Object.create(null);"
            "const T={get First(){H.get={};return '/first'},Second:'/second'};"
            "const P=new Proxy(T,H);"
            "const ROUTES={Home:'/home',State:'/before'};"
            "try{Object.assign(ROUTES,P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
            ("ROUTES", "First", "/first", "'/first'"),
        ],
        ("/second", "/before", "/after"),
        (("get First(){H.get={};return '/first'}", 1),),
        id="cross-key-source-get",
    ),
    pytest.param(
        (
            "const EFFECT_ROUTES={Home:'/safe',Seen:'/initial',Status:'/before'};"
            "const H=Object.create(null);"
            "const T={set First(v){EFFECT_ROUTES.Seen=v;H.set={}}};"
            "const P=new Proxy(T,H);"
            "try{Object.assign(P,{First:'/first',Second:'/second'});"
            "EFFECT_ROUTES.Status='/after'}"
            "catch{EFFECT_ROUTES.Status='/caught'}"
        ),
        [
            ("EFFECT_ROUTES", "Home", "/safe", "'/safe'"),
            ("EFFECT_ROUTES", "Seen", "/first", "'/first'"),
            ("EFFECT_ROUTES", "Status", "/caught", "'/caught'"),
        ],
        ("/initial", "/before", "/second", "/after"),
        (("set First(v){EFFECT_ROUTES.Seen=v;H.set={}}", 1),),
        id="cross-key-destination-set",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.deleteProperty={};"
            "const P=new Proxy(ROUTES,H);"
            "try{delete P.Admin;ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/before", "/after"),
        (),
        id="delete-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.set=null;"
            "const P=new Proxy(ROUTES,H);delete P.Admin;"
        ),
        [("ROUTES", "Home", "/home", "'/home'")],
        ("/old",),
        (),
        id="delete-irrelevant-set-nullish",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.deleteProperty={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Reflect.deleteProperty(P,'Admin');ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/before", "/after"),
        (),
        id="reflect-delete-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.defineProperty={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.defineProperty(P,'Admin',{value:'/new',enumerable:true});"
            "ROUTES.State='/after'}catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="define-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home'};"
            "const H=Object.create(null);H.set={};const P=new Proxy(ROUTES,H);"
            "Object.defineProperty(P,'Admin',{value:'/admin',enumerable:true});"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="define-irrelevant-set",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.defineProperty={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Reflect.defineProperty(P,'Admin',{value:'/new',enumerable:true});"
            "ROUTES.State='/after'}catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="reflect-define-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.preventExtensions={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.preventExtensions(P)}catch{ROUTES.State='/caught'}"
            "Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
            ("ROUTES", "Admin", "/added", "'/added'"),
        ],
        ("/before",),
        (),
        id="prevent-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.preventExtensions=null;"
            "const P=new Proxy(ROUTES,H);Object.preventExtensions(P);"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="prevent-nullish",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.preventExtensions={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Reflect.preventExtensions(P)}catch{ROUTES.State='/caught'}"
            "Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
            ("ROUTES", "Admin", "/added", "'/added'"),
        ],
        ("/before",),
        (),
        id="reflect-prevent-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const P=new Proxy(ROUTES,Object.create(null));"
            "Object.freeze(P);ROUTES.Admin='/new';"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
        ],
        ("/new",),
        (),
        id="freeze-empty",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.ownKeys={};const P=new Proxy(ROUTES,H);"
            "try{Object.freeze(P)}catch{}"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="freeze-ownkeys-prefix",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);try{Object.freeze(P)}catch{}"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="freeze-gopd-prefix",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.defineProperty={};"
            "const P=new Proxy(ROUTES,H);try{Object.freeze(P)}catch{}"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="freeze-define-prefix",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const P=new Proxy(ROUTES,Object.create(null));"
            "Object.seal(P);delete ROUTES.Admin;"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
        ],
        (),
        (),
        id="seal-empty",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.ownKeys={};const P=new Proxy(ROUTES,H);"
            "try{Object.seal(P)}catch{}"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="seal-ownkeys-prefix",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const H=Object.create(null);H.defineProperty={};"
            "const P=new Proxy(ROUTES,H);try{Object.seal(P)}catch{}"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="seal-define-prefix",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Object.seal(P);ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/after", "'/after'"),
        ],
        ("/before", "/caught"),
        (),
        id="seal-gopd-irrelevant",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.get={};const P=new Proxy(ROUTES,H);"
            "const Alias=P;Alias.Admin='/new';"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/new", "'/new'"),
        ],
        ("/old",),
        (),
        id="alias-declarator-irrelevant-get",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.get={};const P=new Proxy(ROUTES,H);"
            "let Alias;Alias=P;Reflect.set(Alias,'Admin','/new');"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/new", "'/new'"),
        ],
        ("/old",),
        (),
        id="alias-assignment-irrelevant-get",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home'};"
            "const P=new Proxy(ROUTES,Object.create(null));"
            "const Sink={set Admin(value){P.Admin=value}};"
            "Object.assign(Sink,{Admin:'/admin'});"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="setter-external-proxy-assignment",
    ),
    pytest.param(
        (
            "const APP={};Object.assign(APP,{ROUTES:new Proxy("
            "{Home:'/home',Admin:'/admin'},Object.create(null))});"
        ),
        [
            ("APP.ROUTES", "Home", "/home", "'/home'"),
            ("APP.ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="inline-parent-proxy-assign",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get=undefined;"
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "const P=new Proxy(ROUTES,H);consume(P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="argument-escape-nonempty-handler",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get=undefined;"
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "const P=new Proxy(ROUTES,H);external.slot=P;"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="store-escape-nonempty-handler",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get=undefined;"
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "Object.defineProperty(ROUTES,'mutate',{value:function(){},enumerable:false});"
            "const P=new Proxy(ROUTES,H);P.mutate();"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="method-call-nonempty-handler",
    ),
    pytest.param(
        (
            "const H={set(target,key,value,receiver){"
            "return runtimeSet(target,key,value,receiver)}};"
            "const ROUTES={Home:'/private-home'};const P=new Proxy(ROUTES,H);"
            "Object.assign(P,{Admin:'/private-admin'});"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="assign-target-callable-set-dynamic",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Status:'/before'};"
            "const H=Object.create(null);const P=new Proxy(ROUTES,H);"
            "const D={get First(){H.defineProperty={};"
            "return {value:'/first',enumerable:true}},"
            "Second:{value:'/second',enumerable:true}};"
            "try{Object.defineProperties(P,D);ROUTES.Status='/after'}"
            "catch{ROUTES.Status='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Status", "/caught", "'/caught'"),
        ],
        ("/before", "/first", "/second", "/after"),
        (),
        id="define-properties-handler-mutation",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.set={};const P=new Proxy(ROUTES,H);"
            "try{Reflect.set(P,'Admin','/new');ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="reflect-set-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.set=null;H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);"
            "try{Reflect.set(P,'Admin','/new');ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="reflect-set-downstream-gopd",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.get={};const P=new Proxy(ROUTES,H);"
            "Reflect.set(P,'Admin','/new');"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/new", "'/new'"),
        ],
        ("/old",),
        (),
        id="reflect-set-irrelevant-get",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old',State:'/before'};"
            "const H=Object.create(null);H.set=undefined;H.getOwnPropertyDescriptor={};"
            "const P=new Proxy(ROUTES,H);"
            "try{P.Admin='/new';ROUTES.State='/after'}"
            "catch{ROUTES.State='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("ROUTES", "State", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="direct-set-downstream-gopd",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.get={};const P=new Proxy(ROUTES,H);"
            "P.Admin='/new';"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/new", "'/new'"),
        ],
        ("/old",),
        (),
        id="direct-set-irrelevant-get",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.set={};const P=new Proxy(ROUTES,H);"
            "Object.freeze(P);ROUTES.Admin='/new';"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
        ],
        ("/new",),
        (),
        id="freeze-irrelevant-set",
    ),
    pytest.param(
        (
            "const H={preventExtensions(target){return runtimeIntegrity(target)}};"
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "const P=new Proxy(ROUTES,H);Object.freeze(P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="integrity-callable-dynamic",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home'};"
            "const P=new Proxy(ROUTES,Object.create(null));"
            "Reflect.defineProperty(P,'Admin',"
            "{value:'/admin',enumerable:true,writable:true,configurable:true});"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="reflect-define-empty",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',State:'/before'};"
            "const P=new Proxy(ROUTES,Object.create(null));Reflect.preventExtensions(P);"
            "try{Object.defineProperty(ROUTES,'Admin',{value:'/added',enumerable:true});"
            "ROUTES.State='/extended'}catch{ROUTES.State='/blocked'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "State", "/blocked", "'/blocked'"),
        ],
        ("/before", "/added", "/extended"),
        (),
        id="reflect-prevent-empty",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.deleteProperty=null;"
            "const P=new Proxy(ROUTES,H);Reflect.deleteProperty(P,'Admin');"
        ),
        [("ROUTES", "Home", "/home", "'/home'")],
        ("/old",),
        (),
        id="reflect-delete-nullish",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const H=Object.create(null);H.set=null;const P=new Proxy(ROUTES,H);"
            "Reflect.set(P,'Admin','/new');"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/new", "'/new'"),
        ],
        ("/old",),
        (),
        id="reflect-set-nullish",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get={};"
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const P=new Proxy(ROUTES,H);"
            "const SAFE_ROUTES={Home:'/safe',Panel:'/old-panel'};"
            "try{P.Admin++;SAFE_ROUTES.Panel='/after'}"
            "catch{SAFE_ROUTES.Panel='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        ("/old-panel", "/after"),
        (),
        id="update-get-noncallable",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.get={};"
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const P=new Proxy(ROUTES,H);"
            "const SAFE_ROUTES={Home:'/safe',Panel:'/old-panel'};"
            "try{P.Admin+='/x';SAFE_ROUTES.Panel='/after'}"
            "catch{SAFE_ROUTES.Panel='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        ("/old-panel", "/after"),
        (),
        id="compound-get-noncallable",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/home',Admin:'/old'};"
            "const P=new Proxy(ROUTES,Object.create(null));P.Admin+='/x';"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old/x", "'/x'"),
        ],
        ("/old",),
        (),
        id="compound-empty-exact",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.set={};"
            "const ROUTES={Home:'/home',Admin:'/old'};const P=new Proxy(ROUTES,H);"
            "const SAFE_ROUTES={Home:'/safe',Panel:'/before'};"
            "try{P.Admin||='/new';SAFE_ROUTES.Panel='/after'}"
            "catch{SAFE_ROUTES.Panel='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/old", "'/old'"),
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/after", "'/after'"),
        ],
        ("/new", "/before", "/caught"),
        (),
        id="logical-skip-set-noncallable",
    ),
    pytest.param(
        (
            "const H=Object.create(null);H.set={};"
            "const ROUTES={Home:'/home'};const P=new Proxy(ROUTES,H);"
            "const SAFE_ROUTES={Home:'/safe',Panel:'/before'};"
            "try{P.Admin||='/new';SAFE_ROUTES.Panel='/after'}"
            "catch{SAFE_ROUTES.Panel='/caught'}"
        ),
        [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/caught", "'/caught'"),
        ],
        ("/new", "/before", "/after"),
        (),
        id="logical-take-set-noncallable",
    ),
    pytest.param(
        (
            "const R=Proxy.revocable("
            "{Admin:'/private-admin'},Object.create(null));"
            "const P=R.proxy;const ROUTES={Home:'/private-home'};"
            "Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="revocable-live",
    ),
    pytest.param(
        (
            "const R=Proxy.revocable("
            "{Admin:'/private-admin'},Object.create(null));"
            "const P=R.proxy;R.revoke();const ROUTES={Home:'/private-home'};"
            "Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="revocable-revoked",
    ),
    pytest.param(
        (
            "const IH=Object.create(null);const HP=new Proxy({},IH);"
            "const P=new Proxy({Admin:'/private-admin'},HP);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="handler-proxy",
    ),
    pytest.param(
        (
            "const H=Object.create(null);"
            "Object.defineProperty(H,'get',{get(){return undefined}});"
            "const P=new Proxy({Admin:'/private-admin'},H);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="handler-accessor",
    ),
    pytest.param(
        (
            "const H=Object.create(null);"
            "Object.defineProperty(H,'get',{get(){throw '/private-throw'}});"
            "const P=new Proxy({Admin:'/private-admin'},H);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin", "/private-throw"),
        (),
        id="handler-accessor-throw",
    ),
    pytest.param(
        (
            "const proto=Object.create(null);const H=Object.create(proto);"
            "const P=new Proxy({Admin:'/private-admin'},H);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="custom-proto-empty",
    ),
    pytest.param(
        (
            "const proto=Object.create(null);proto.get={};"
            "const H=Object.create(proto);"
            "const P=new Proxy({Admin:'/private-admin'},H);"
            "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="custom-proto-noncallable",
    ),
    pytest.param(
        (
            "const K=Symbol('private-key');"
            "const T={Home:'/private-home',Admin:'/private-admin',"
            "[K]:'/private-symbol'};"
            "const P=new Proxy(T,Object.create(null));"
            "const ROUTES=Object.assign({},P);"
        ),
        None,
        ("/private-home", "/private-admin", "/private-symbol"),
        (),
        id="symbol-data",
    ),
    pytest.param(
        (
            "const K=Symbol('private-key');"
            "const T={Home:'/private-home',Admin:'/private-admin',"
            "get [K](){return '/private-symbol'}};"
            "const P=new Proxy(T,Object.create(null));"
            "const ROUTES=Object.assign({},P);"
        ),
        None,
        ("/private-home", "/private-admin", "/private-symbol"),
        (),
        id="symbol-getter",
    ),
    pytest.param(
        ("const ROUTES=Object.values(new Proxy(['/','/admin'],Object.create(null)));"),
        [
            ("ROUTES", "0", "/", "'/'"),
            ("ROUTES", "1", "/admin", "'/admin'"),
        ],
        (),
        (),
        id="array-target",
    ),
    pytest.param(
        (
            "function F(){}F.Home='/private-home';F.Admin='/private-admin';"
            "const ROUTES=Object.values(new Proxy(F,Object.create(null)));"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="function-target",
    ),
    pytest.param(
        (
            "const P=new Proxy("
            "{Home:'/private-home',Admin:'/private-admin'},"
            "{ownKeys(){return ['Home','Home']}});"
            "const ROUTES=Object.assign({},P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="ownkeys-invariant",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "Object.defineProperty(ROUTES,'Admin',"
            "{writable:false,configurable:false});"
            "const P=new Proxy(ROUTES,{set(){return true}});"
            "Object.assign(P,{Admin:'/private-new'});"
        ),
        [
            ("ROUTES", "Home", "/private-home", "'/private-home'"),
            ("ROUTES", "Admin", "/private-admin", "'/private-admin'"),
        ],
        ("/private-new",),
        (),
        id="set-invariant",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "const P=new Proxy(ROUTES,Object.create(null));Object.getPrototypeOf(P);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="object-get-prototype",
    ),
    pytest.param(
        (
            "const ROUTES={Home:'/private-home',Admin:'/private-admin'};"
            "const P=new Proxy(ROUTES,Object.create(null));Reflect.setPrototypeOf(P,null);"
        ),
        None,
        ("/private-home", "/private-admin"),
        (),
        id="reflect-set-prototype",
    ),
]


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values", "accessor_expectations"),
    _D1Q_PROXY_SEMANTIC_CASES,
)
def test_d1q_proxy_operation_semantic_and_privacy_matrix(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
    forbidden_values: tuple[str, ...],
    accessor_expectations: tuple[tuple[str, int], ...],
) -> None:
    original_accessor = RouteDetector._catalog_accessor_result
    accessor_counts: dict[RouteDetector, dict[str, int]] = {}

    def counted_accessor(
        self: RouteDetector,
        accessor: dict[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        source_range = accessor.get("range")
        accessor_source = (
            source[int(source_range[0]) : int(source_range[1])]
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(isinstance(value, int) for value in source_range)
            )
            else ""
        )
        for marker, _expected_count in accessor_expectations:
            if accessor_source == marker:
                detector_counts = accessor_counts.setdefault(self, {})
                detector_counts[marker] = detector_counts.get(marker, 0) + 1
        return original_accessor(self, accessor, *args, **kwargs)

    monkeypatch.setattr(RouteDetector, "_catalog_accessor_result", counted_accessor)
    first = _analyze_with_detector(source)
    repeated = _analyze_with_detector(source)
    assert not first[2]
    assert not repeated[2]
    assert first[3]._static_work == repeated[3]._static_work

    if expected is None:
        _assert_atomic_dynamic_abstention(first[0], first[1], list(forbidden_values))
        _assert_atomic_dynamic_abstention(repeated[0], repeated[1], list(forbidden_values))
    else:
        _assert_exact_catalog_inventory(
            source,
            first[0],
            first[1],
            first[2],
            expected,
            forbidden_values,
        )
        _assert_exact_catalog_inventory(
            source,
            repeated[0],
            repeated[1],
            repeated[2],
            expected,
            forbidden_values,
        )

    assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
    assert _incomplete_events(first[1]) == _incomplete_events(repeated[1])
    for marker, expected_count in accessor_expectations:
        assert accessor_counts.get(first[3], {}).get(marker, 0) == expected_count
        assert accessor_counts.get(repeated[3], {}).get(marker, 0) == expected_count


def _d1q_proxy_version_scan_source(count: int) -> str:
    handler_versions = "".join("H.get={};delete H.get;" for _index in range(count))
    repeated_uses = "".join("Object.assign(ROUTES,P);" for _index in range(count))
    return (
        "const H=Object.create(null);"
        f"{handler_versions}"
        "const P=new Proxy({Admin:'/admin'},H);"
        "const ROUTES={Home:'/home'};"
        f"{repeated_uses}"
    )


def test_d1q_proxy_handler_version_queries_are_cached_or_fully_charged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_visible_versions = RouteDetector._catalog_visible_member_versions
    version_visits: dict[RouteDetector, int] = {}

    def counted_visible_versions(
        self: RouteDetector,
        binding: tuple[int, str],
        *,
        after_order: int,
        read_order: int,
    ) -> list[tuple[str, Any]]:
        versions = original_visible_versions(
            self,
            binding,
            after_order=after_order,
            read_order=read_order,
        )
        version_visits[self] = version_visits.get(self, 0) + len(versions)
        return versions

    monkeypatch.setattr(
        RouteDetector,
        "_catalog_visible_member_versions",
        counted_visible_versions,
    )
    profiles: dict[int, tuple[int, int]] = {}
    for count in (4, 8, 16):
        source = _d1q_proxy_version_scan_source(count)
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        expected = [
            ("ROUTES", "Home", "/home", "'/home'"),
            ("ROUTES", "Admin", "/admin", "'/admin'"),
        ]
        for results, context, partial, _detector in (first, repeated):
            _assert_exact_catalog_inventory(
                source,
                results,
                context,
                partial,
                expected,
            )
        first_visits = version_visits.get(first[3], 0)
        repeated_visits = version_visits.get(repeated[3], 0)
        assert first[3]._static_work == repeated[3]._static_work
        assert first_visits == repeated_visits
        assert first_visits > 0
        profiles[count] = (first[3]._static_work, first_visits)

    affine_or_cached = (
        profiles[8][1] <= 2 * profiles[4][1] and profiles[16][1] <= 2 * profiles[8][1]
    )
    fully_charged = all(work >= visits for work, visits in profiles.values())
    assert affine_or_cached or fully_charged


def _d1q_proxy_cap_source(
    count: int,
    *,
    safe_position: str,
) -> str:
    handler_versions = "".join("H.get={};delete H.get;" for _index in range(count))
    proxy_sources = ",".join("P" for _index in range(count))
    candidate = (
        "const H=Object.create(null);"
        f"{handler_versions}"
        "const P=new Proxy({Admin:'/private-admin'},H);"
        "const ROUTES={Home:'/private-home'};"
        f"Object.assign(ROUTES,{proxy_sources});"
    )
    safe = "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
    return safe + candidate if safe_position == "first" else candidate + safe


def _d1q_proxy_cap_expected(
    safe_position: str,
) -> list[tuple[str, str, str, str]]:
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    candidate = [
        ("ROUTES", "Home", "/private-home", "'/private-home'"),
        ("ROUTES", "Admin", "/private-admin", "'/private-admin'"),
    ]
    return [*safe, *candidate] if safe_position == "first" else [*candidate, *safe]


def test_d1q_proxy_work_boundary_is_atomic_order_invariant_and_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exact_count = 4
    positions = ("first", "last")
    baseline_sources = {
        position: _d1q_proxy_cap_source(exact_count, safe_position=position)
        for position in positions
    }
    baseline = {
        position: _analyze_with_detector(source) for position, source in baseline_sources.items()
    }
    cap = baseline["first"][3]._static_work
    assert cap == baseline["last"][3]._static_work
    for position, (results, context, partial, _detector) in baseline.items():
        _assert_exact_catalog_inventory(
            baseline_sources[position],
            results,
            context,
            partial,
            _d1q_proxy_cap_expected(position),
        )

    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", cap)
    exact_signatures: dict[str, list[tuple[object, ...]]] = {}
    for position in positions:
        source = _d1q_proxy_cap_source(exact_count, safe_position=position)
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap
            _assert_exact_catalog_inventory(
                source,
                results,
                context,
                partial,
                _d1q_proxy_cap_expected(position),
            )
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        exact_signatures[position] = _semantic_catalog_signature(first[0])
    assert exact_signatures["first"] == exact_signatures["last"]

    safe_expected = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": cap + 1,
        "max_work": cap,
    }
    over_signatures: dict[str, list[tuple[object, ...]]] = {}
    private_values = ("/safe", "/panel", "/private-home", "/private-admin")
    for position in positions:
        source = _d1q_proxy_cap_source(exact_count + 1, safe_position=position)
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap + 1
            _assert_d1p_inventory_with_event(
                source,
                results,
                context,
                partial,
                safe_expected,
                expected_event,
            )
            events = _incomplete_events(context)
            assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
            serialized = json.dumps(events, sort_keys=True)
            assert all(value not in serialized for value in private_values)
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        over_signatures[position] = _semantic_catalog_signature(first[0])
    assert over_signatures["first"] == over_signatures["last"]


def _d1q_proxy_journal_rollback_source(
    count: int,
    *,
    safe_position: str,
) -> str:
    fields = ",".join(
        [
            (
                "get Trigger(){"
                "BOX.Panel=(STORE={Rebound:'/binding-rebound'},'/dependent-panel');"
                "return '/trigger'}"
            ),
            *(f"A{index}:'/a{index}'" for index in range(count)),
        ]
    )
    candidate = (
        "let STORE={Initial:'/binding-initial'};"
        "const BOX={Home:'/dependent-home'};"
        f"const P=new Proxy({{{fields}}},Object.create(null));"
        "const ROUTES={Seed:'/private-seed'};Object.assign(ROUTES,P);"
        "const DEPENDENT_ROUTES=BOX;"
        "const REBOUND_ROUTES=STORE;"
    )
    safe = "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
    return safe + candidate if safe_position == "first" else candidate + safe


def _d1q_proxy_journal_exact_expected(
    count: int,
    safe_position: str,
) -> list[tuple[str, str, str, str]]:
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    candidate = [
        ("ROUTES", "Seed", "/private-seed", "'/private-seed'"),
        ("ROUTES", "Trigger", "/trigger", "'/trigger'"),
        *[("ROUTES", f"A{index}", f"/a{index}", f"'/a{index}'") for index in range(count)],
        (
            "DEPENDENT_ROUTES",
            "Home",
            "/dependent-home",
            "'/dependent-home'",
        ),
        (
            "DEPENDENT_ROUTES",
            "Panel",
            "/dependent-panel",
            "BOX.Panel",
        ),
        (
            "REBOUND_ROUTES",
            "Rebound",
            "/binding-rebound",
            "'/binding-rebound'",
        ),
    ]
    return [*safe, *candidate] if safe_position == "first" else [*candidate, *safe]


def _d1q_proxy_journal_over_expected(
    safe_position: str,
) -> list[tuple[str, str, str, str]]:
    safe = [
        ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
        ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
    ]
    dependent = [
        (
            "DEPENDENT_ROUTES",
            "Home",
            "/dependent-home",
            "'/dependent-home'",
        ),
        (
            "REBOUND_ROUTES",
            "Initial",
            "/binding-initial",
            "'/binding-initial'",
        ),
    ]
    return [*safe, *dependent] if safe_position == "first" else [*dependent, *safe]


def test_d1q_proxy_budget_rolls_back_cross_owner_journal_atomically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exact_count = 4
    positions = ("first", "last")
    baseline_sources = {
        position: _d1q_proxy_journal_rollback_source(
            exact_count,
            safe_position=position,
        )
        for position in positions
    }
    baseline = {
        position: _analyze_with_detector(source) for position, source in baseline_sources.items()
    }
    cap = baseline["first"][3]._static_work
    assert cap == baseline["last"][3]._static_work
    for position, (results, context, partial, detector) in baseline.items():
        _assert_exact_catalog_inventory(
            baseline_sources[position],
            results,
            context,
            partial,
            _d1q_proxy_journal_exact_expected(exact_count, position),
        )
        panel_versions = [
            version
            for (binding, member), versions in detector._member_versions.items()
            if binding[1] == "BOX" and member == "Panel"
            for version in versions
        ]
        assert len(panel_versions) == 1
        assert panel_versions[0].kind == "invoked_member_assignment"
        store_versions = [
            version
            for binding, versions in detector._binding_versions.items()
            if binding[1] == "STORE"
            for version in versions
        ]
        assert [version.kind for version in store_versions] == [
            "declaration_initializer",
            "invoked_scalar_assignment",
        ]

    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", cap)
    exact_signatures: dict[str, list[tuple[object, ...]]] = {}
    for position in positions:
        source = _d1q_proxy_journal_rollback_source(
            exact_count,
            safe_position=position,
        )
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap
            _assert_exact_catalog_inventory(
                source,
                results,
                context,
                partial,
                _d1q_proxy_journal_exact_expected(exact_count, position),
            )
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        exact_signatures[position] = _semantic_catalog_signature(first[0])
    assert exact_signatures["first"] == exact_signatures["last"]

    expected_event = {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": cap + 1,
        "max_work": cap,
    }
    private_values = (
        "/private-seed",
        "/trigger",
        "/dependent-panel",
        "/binding-initial",
        "/binding-rebound",
        *(f"/a{index}" for index in range(exact_count + 1)),
    )
    over_signatures: dict[str, list[tuple[object, ...]]] = {}
    for position in positions:
        source = _d1q_proxy_journal_rollback_source(
            exact_count + 1,
            safe_position=position,
        )
        first = _analyze_with_detector(source)
        repeated = _analyze_with_detector(source)
        for results, context, partial, detector in (first, repeated):
            assert detector._static_work == cap + 1
            _assert_d1p_inventory_with_event(
                source,
                results,
                context,
                partial,
                _d1q_proxy_journal_over_expected(position),
                expected_event,
            )
            assert all(
                binding[1] != "BOX" or member != "Panel"
                for binding, member in detector._member_versions
            )
            assert all(
                binding[1] != "BOX" or "Panel" not in names
                for binding, names in detector._member_version_names.items()
            )
            assert all(
                binding[1] != "BOX" or all(member != "Panel" for member, _version in versions)
                for binding, versions in detector._member_version_flat.items()
            )
            assert all(binding[1] != "BOX" for binding in detector._member_version_source_ids)
            assert detector._member_version_epoch == 0
            assert detector._member_version_index_epoch == 0
            store_versions = [
                version
                for binding, versions in detector._binding_versions.items()
                if binding[1] == "STORE"
                for version in versions
            ]
            assert [version.kind for version in store_versions] == ["declaration_initializer"]
            assert all(
                not version.kind.startswith("invoked_")
                for versions in detector._binding_versions.values()
                for version in versions
            )
            events = _incomplete_events(context)
            assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
            serialized = json.dumps(events, sort_keys=True)
            assert all(value not in serialized for value in private_values)
        assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
        over_signatures[position] = _semantic_catalog_signature(first[0])
    assert over_signatures["first"] == over_signatures["last"]


def _assert_d1r_partial_catalog_inventory(
    source: str,
    expected: list[tuple[str, str, str, str]],
    *,
    forbidden_values: tuple[str, ...],
    expected_reason: str | tuple[str, ...] = "route_catalog_dynamic_mutation",
) -> None:
    first = _analyze_with_detector(source)
    repeated = _analyze_with_detector(source)
    for results, context, partial, _detector in (first, repeated):
        event_free_context = AnalysisContext(
            file_url="route-unused-inventory.ts",
            file_hash=_FILE_HASH,
            source_content=source,
        )
        _assert_exact_catalog_inventory(
            source,
            results,
            event_free_context,
            partial,
            expected,
            forbidden_values,
        )
        events = _incomplete_events(context)
        assert events
        expected_reasons = (
            {expected_reason} if isinstance(expected_reason, str) else set(expected_reason)
        )
        assert {str(event.get("reason")) for event in events} == expected_reasons
        assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
        serialized = json.dumps(events, sort_keys=True)
        assert all(value not in serialized for value in forbidden_values)
    assert _canonical_catalog_signature(first[0]) == _canonical_catalog_signature(repeated[0])
    assert _incomplete_events(first[1]) == _incomplete_events(repeated[1])


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const H=Object.create(null);const P=new Proxy(ROUTES,H);"
                "if(globalThis.flag)H.set={};P.Admin='/new';"
            ),
            [],
            ("/home", "/old", "/new"),
            id="unsupported-conditional-handler-set-abstains",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const H=Object.create(null);const P=new Proxy(ROUTES,H);"
                "Object.setPrototypeOf(H,{set(){return true}});P.Admin='/new';"
            ),
            [],
            ("/home", "/old", "/new"),
            id="handler-prototype-mutation-abstains",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const H=Object.create(null);const P=new Proxy(ROUTES,H);"
                "Object.assign(H,{set(){return true}});P.Admin='/new';"
            ),
            [],
            ("/home", "/old", "/new"),
            id="handler-bulk-mutation-abstains",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const P=new Proxy(ROUTES,Object.create(null));"
                "external(P);P.Admin='/new';"
            ),
            [],
            ("/home", "/old", "/new"),
            id="unknown-proxy-escape-never-resurrects",
        ),
    ],
)
def test_d1r_uncertain_proxy_state_is_atomically_suppressed(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_d1r_partial_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected", "forbidden_values"),
    [
        pytest.param(
            (
                "const P=new Proxy({Admin:'/old'},Object.create(null));"
                "P.Admin='/new';const ROUTES=Object.assign({},P);"
            ),
            [("ROUTES", "Admin", "/new", "'/new'")],
            ("/old",),
            id="inline-target-set",
        ),
        pytest.param(
            (
                "const T={Admin:'/old'};const P=new Proxy(T,Object.create(null));"
                "delete P.Admin;const ROUTES=Object.assign({Home:'/home'},P);"
            ),
            [("ROUTES", "Home", "/home", "'/home'")],
            ("/old",),
            id="nonroute-target-delete",
        ),
        pytest.param(
            (
                "const P=new Proxy(['/old','/keep'],Object.create(null));"
                "P[0]='/new';delete P[1];const ROUTES=Object.assign({},P);"
            ),
            [("ROUTES", "0", "/new", "'/new'")],
            ("/old", "/keep"),
            id="inline-array-target-set-delete",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const P=new Proxy(ROUTES,Object.create(null));const OTHER={};"
                "Reflect.set(P,'Admin','/new',OTHER);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/old", "'/old'"),
            ],
            ("/new",),
            id="reflect-set-distinct-receiver",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const P=new Proxy(ROUTES,Object.create(null));"
                "const OTHER_ROUTES={Home:'/safe'};"
                "P.Admin||=(OTHER_ROUTES.Home='/evil','/new');"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/old", "'/old'"),
                ("OTHER_ROUTES", "Home", "/safe", "'/safe'"),
            ],
            ("/evil", "/new"),
            id="logical-skip-does-not-run-rhs",
        ),
        pytest.param(
            (
                "const T={get First(){T.Second='/changed';return '/first'},"
                "Second:'/second'};const P=new Proxy(T,Object.create(null));"
                "const ROUTES={Home:'/home'};Object.assign(ROUTES,P);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "First", "/first", "'/first'"),
                ("ROUTES", "Second", "/changed", "'/changed'"),
            ],
            ("/second",),
            id="source-getter-refreshes-later-key",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home'};"
                "const T={First:'/first',Second:'/old'};"
                "const P=new Proxy(T,Object.create(null));"
                "const target={set First(value){ROUTES.First=value;T.Second='/changed'},"
                "set Second(value){ROUTES.Second=value}};Object.assign(target,P);"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "First", "/first", "'/first'"),
                ("ROUTES", "Second", "/changed", "'/changed'"),
            ],
            ("/old",),
            id="proxy-source-get-interleaves-target-setter",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home'};"
                "const P=new Proxy(ROUTES,Object.create(null));"
                "const SAFE_ROUTES={Home:'/safe',State:'/before'};"
                "try{Object.defineProperty(P,'Admin',{get:null});"
                "SAFE_ROUTES.State='/after'}catch{SAFE_ROUTES.State='/caught'}"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "State", "/caught", "'/caught'"),
            ],
            ("/before", "/after"),
            id="invalid-descriptor-enters-catch",
        ),
        pytest.param(
            (
                "const SAFE_ROUTES={Home:'/safe',State:'/before'};"
                "try{new Proxy({},null);SAFE_ROUTES.State='/after'}"
                "catch{SAFE_ROUTES.State='/caught'}"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "State", "/caught", "'/caught'"),
            ],
            ("/before", "/after"),
            id="invalid-proxy-construction-enters-catch",
        ),
        pytest.param(
            (
                "const H=Object.create(null);H.set={};"
                "const ROUTES=Object.values(new Proxy(['/','/admin'],H));"
            ),
            [
                ("ROUTES", "0", "/", "'/'"),
                ("ROUTES", "1", "/admin", "'/admin'"),
            ],
            (),
            id="object-values-ignores-set-trap",
        ),
        pytest.param(
            (
                "const H=Object.create(null);H.get=null;"
                "const ROUTES=Object.values(new Proxy(['/','/admin'],H));"
            ),
            [
                ("ROUTES", "0", "/", "'/'"),
                ("ROUTES", "1", "/admin", "'/admin'"),
            ],
            (),
            id="object-values-null-get-trap-is-transparent",
        ),
        pytest.param(
            (
                "const SAFE_ROUTES={Home:'/safe',State:'/before'};"
                "try{Object.values(new Proxy(['/private'],{get:{}}));"
                "SAFE_ROUTES.State='/after'}catch{SAFE_ROUTES.State='/caught'}"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "State", "/caught", "'/caught'"),
            ],
            ("/private", "/before", "/after"),
            id="object-values-noncallable-get-enters-catch",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',State:'/before'};"
                "const R=Proxy.revocable(ROUTES,Object.create(null));R.revoke();"
                "try{R.proxy.Admin='/new';ROUTES.State='/after'}"
                "catch{ROUTES.State='/caught'}"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "State", "/caught", "'/caught'"),
            ],
            ("/before", "/new", "/after"),
            id="revoked-proxy-operation-enters-catch",
        ),
    ],
)
def test_d1r_proxy_runtime_semantics_are_exact(
    source: str,
    expected: list[tuple[str, str, str, str]],
    forbidden_values: tuple[str, ...],
) -> None:
    _assert_repeated_exact_catalog_inventory(
        source,
        expected,
        forbidden_values=forbidden_values,
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const H=Object.create(null);H.set=undefined;"
                "const P=new Proxy(ROUTES,H);P.Admin='/new';"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/new", "'/new'"),
            ],
            id="transparent-set-control",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const P=new Proxy(ROUTES,Object.create(null));"
                "Reflect.set(P,'Admin','/new');"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/new", "'/new'"),
            ],
            id="default-receiver-control",
        ),
        pytest.param(
            "const ROUTES=Object.values(new Proxy(['/','/admin'],Object.create(null)));",
            [
                ("ROUTES", "0", "/", "'/'"),
                ("ROUTES", "1", "/admin", "'/admin'"),
            ],
            id="object-values-empty-handler-control",
        ),
        pytest.param(
            (
                "const ROUTES={Home:'/home',Admin:'/old'};"
                "const H={get set(){return undefined}};"
                "const P=new Proxy(ROUTES,H);P.Admin='/new';"
            ),
            [
                ("ROUTES", "Home", "/home", "'/home'"),
                ("ROUTES", "Admin", "/new", "'/new'"),
            ],
            id="handler-accessor-undefined-set-control",
        ),
        pytest.param(
            (
                "const H={get get(){return undefined}};"
                "const ROUTES=Object.values(new Proxy(['/','/admin'],H));"
            ),
            [
                ("ROUTES", "0", "/", "'/'"),
                ("ROUTES", "1", "/admin", "'/admin'"),
            ],
            id="object-values-accessor-undefined-get-control",
        ),
        pytest.param(
            (
                "const SAFE_ROUTES={Home:'/safe',State:'/before'};"
                "try{new Proxy(...[{},Object.create(null)]);"
                "SAFE_ROUTES.State='/after'}catch{SAFE_ROUTES.State='/caught'}"
            ),
            [
                ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
                ("SAFE_ROUTES", "State", "/after", "'/after'"),
            ],
            id="proxy-spread-arguments-nonthrow-control",
        ),
    ],
)
def test_d1r_proxy_controls_remain_exact(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_catalog_inventory(source, expected)


def _d1r_handler_prototype_chain_source(count: int) -> str:
    declarations = ["const H0=Object.create(null);"]
    declarations.extend(f"const H{index}=Object.create(H{index - 1});" for index in range(1, count))
    mutations = [f"H{index}.marker={index};" for index in range(count)]
    return (
        "const SAFE_ROUTES={Home:'/safe',Panel:'/panel'};"
        + "".join(declarations)
        + "".join(mutations)
        + f"const P=new Proxy({{Admin:'/private-admin'}},H{count - 1});"
        + "const ROUTES={Home:'/private-home'};Object.assign(ROUTES,P);"
    )


def test_d1r_inherited_handler_walk_is_depth_bounded_and_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_DEPTH", 8)
    source = _d1r_handler_prototype_chain_source(96)
    _assert_d1r_partial_catalog_inventory(
        source,
        [
            ("SAFE_ROUTES", "Home", "/safe", "'/safe'"),
            ("SAFE_ROUTES", "Panel", "/panel", "'/panel'"),
        ],
        forbidden_values=("/private-home", "/private-admin"),
        expected_reason=(
            "route_static_resolution_depth_exhausted",
            "route_catalog_dynamic_mutation",
        ),
    )
