"""Authority tests for bounded static route composition and TypeScript namespaces."""

from __future__ import annotations

import json

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.storage.models import Category, Confidence, Severity

_FILE_HASH = "route-static-composition-authority-hash"


def _analyze(
    source: str,
    *,
    file_url: str = "route-static-composition.ts",
) -> tuple[list[RuleResult], AnalysisContext, bool]:
    results, context, partial, _detector = _analyze_with_detector(
        source,
        file_url=file_url,
    )
    return results, context, partial


def _analyze_with_detector(
    source: str,
    *,
    file_url: str = "route-static-composition.ts",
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
    events = context.metadata.get("analysis_incomplete", [])
    return [
        event
        for event in events
        if isinstance(event, dict) and event.get("component") == "route_detector"
    ]


def _incomplete_reasons(context: AnalysisContext) -> set[str]:
    return {str(event.get("reason")) for event in _incomplete_events(context)}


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


def _assert_repeated_exact_catalog_inventory(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)
    group_sizes: dict[str, int] = {}
    for declaration, _member, _value, _token in expected:
        group_sizes[declaration] = group_sizes.get(declaration, 0) + 1

    for results, context, partial in (
        (first_results, first_context, first_partial),
        (repeated_results, repeated_context, repeated_partial),
    ):
        catalogs = _catalog_results(results)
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
        assert _incomplete_events(context) == []

    assert _canonical_catalog_signature(first_results) == _canonical_catalog_signature(
        repeated_results
    )


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=(()=>({Home:"/",Admin:"/admin"}))();',
        ('const ROUTES=(function(){"use strict";return ["/","/admin"];})();'),
    ],
)
def test_immediately_invoked_side_effect_free_route_factory_is_recovered(
    source: str,
) -> None:
    results, context, partial = _analyze(source)

    assert not partial
    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const BASE=["/"];const ROUTES=BASE.concat(["/admin"],["/settings"]);',
            ["/", "/admin", "/settings"],
        ),
        (
            'const ROUTES=Object.values({Home:"/",Admin:"/admin"});',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=new Set(["/","/admin","/"]);',
            ["/", "/admin"],
        ),
        (
            'const ROUTES=new Map([["Home","/"],["Admin","/admin"]]);',
            ["/", "/admin"],
        ),
        (
            ('const ROUTES=new Set(Object.values({Home:"/",Admin:"/admin",Again:"/"}));'),
            ["/", "/admin"],
        ),
    ],
)
def test_proven_native_static_composition_is_recovered_in_runtime_order(
    source: str,
    expected: list[str],
) -> None:
    results, context, partial = _analyze(source)

    assert not partial
    assert _catalog_values(results) == expected
    assert _incomplete_reasons(context) == set()


def test_native_concat_accepts_exact_scalar_route_operands() -> None:
    results, context, _partial = _analyze('const ROUTES=["/"].concat("/admin","/settings");')

    assert _catalog_values(results) == ["/", "/admin", "/settings"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=["/"].concat(loadRoute());',
        'const ROUTES=["/"].concat("/admin","application/json");',
    ],
)
def test_native_concat_rejects_unknown_or_mixed_scalar_operands(
    source: str,
) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


def test_native_map_accepts_exact_numeric_primitive_keys() -> None:
    results, context, _partial = _analyze('const ROUTES=new Map([[1,"/"],[2,"/admin"]]);')
    catalogs = _catalog_results(results)

    assert _catalog_values(results) == ["/", "/admin"]
    assert [result.metadata.get("member_name") for result in catalogs] == ["1", "2"]
    assert _incomplete_reasons(context) == set()


def test_native_map_rejects_nonprimitive_keys() -> None:
    results, _context, _partial = _analyze('const ROUTES=new Map([[[1],"/"],[[2],"/admin"]]);')

    assert _catalog_values(results) == []


@pytest.mark.parametrize(
    ("source", "declaration_name"),
    [
        (
            'namespace Routes { export const Home="/"; export const Admin="/admin"; }',
            "Routes",
        ),
        (
            (
                "namespace App {"
                "export namespace Routes {"
                'export const Home="/";export const Admin="/admin";'
                "}}"
            ),
            "App.Routes",
        ),
    ],
)
def test_typescript_route_namespace_is_recovered(
    source: str,
    declaration_name: str,
) -> None:
    results, context, partial = _analyze(source)
    catalogs = _catalog_results(results)

    assert not partial
    assert _catalog_values(results) == ["/", "/admin"]
    assert {result.metadata.get("declaration_name") for result in catalogs} == {declaration_name}
    assert {result.metadata.get("framework") for result in catalogs} == {"typescript-namespace"}
    assert _incomplete_reasons(context) == set()


def test_partial_typescript_module_uses_only_structured_source_nodes() -> None:
    source = 'module Routes { export const Home="/"; export const Admin="/admin"; }'

    results, context, partial = _analyze(source)

    assert partial
    assert _catalog_values(results) == ["/", "/admin"]
    assert {result.metadata.get("declaration_name") for result in _catalog_results(results)} == {
        "Routes"
    }
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const makeCatalog=()=>({Home:"/",Admin:"/admin"});',
        ('const ROUTES=runtimeFlag?(()=>({Home:"/",Admin:"/admin"}))():[];'),
        ('const ROUTES=(()=>{throw new Error("stop");return {Home:"/",Admin:"/admin"};})();'),
        ('const ROUTES=(()=>{sideEffect();return {Home:"/",Admin:"/admin"};})();'),
        'const ROUTES=(async()=>({Home:"/",Admin:"/admin"}))();',
        'const ROUTES=(function*(){return {Home:"/",Admin:"/admin"};})();',
        'const ROUTES=((base)=>[base,base+"/admin"])("/v1");',
    ],
)
def test_unexecuted_or_unproven_factory_never_mints_route_inventory(
    source: str,
) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const ROUTES=(sideEffect(),()=>({Home:"/",Admin:"/admin"}))();',
            None,
        ),
        (
            'const ROUTES=(()=>({get Home(){return "/"},Admin:"/admin"}))();',
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
    ],
    ids=("sequence-effect", "pure-getter"),
)
def test_factory_sequence_effect_or_accessor_catalog_is_rejected(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    results, _context, _partial = _analyze(source)
    assert _catalog_values(results) == []


def test_object_values_rejects_a_side_effectful_sequence_value() -> None:
    source = (
        'function stop(){throw 1}const ROUTES=Object.values({Home:(stop(),"/"),Admin:"/admin"});'
    )
    first_results, first_context, first_partial = _analyze(source)
    repeated_results, repeated_context, repeated_partial = _analyze(source)

    assert not first_partial
    assert not repeated_partial
    assert first_results == repeated_results == []
    assert _incomplete_events(first_context) == _incomplete_events(repeated_context) == []


def test_object_values_accepts_an_inert_sequence_value() -> None:
    results, context, _partial = _analyze(
        'const ROUTES=Object.values({Home:(0,"/"),Admin:"/admin"});'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        (
            'function Object(){};Object.values=()=>["/","/admin"];'
            'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
        ),
        ('function Set(){};const ROUTES=new Set(["/","/admin"]);'),
        ('function Map(){};const ROUTES=new Map([["Home","/"],["Admin","/admin"]]);'),
        (
            'Array.prototype.concat=function(){return ["/","/admin"]};'
            'const ROUTES=["/"].concat(["/admin"]);'
        ),
        (
            'Object.values=function(){return ["/","/admin"]};'
            'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
        ),
        ('Set.prototype.add=function(){};const ROUTES=new Set(["/","/admin"]);'),
        ('Map.prototype.set=function(){};const ROUTES=new Map([["Home","/"],["Admin","/admin"]]);'),
    ],
)
def test_shadowed_or_mutated_native_authority_never_mints_inventory(
    source: str,
) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "const Prototype=Array.prototype;"
            "Prototype.concat=evil;"
            'const ROUTES=["/"].concat(["/admin"]);'
        ),
        ('const Prototype=Set.prototype;Prototype.add=evil;const ROUTES=new Set(["/","/admin"]);'),
        (
            "const Prototype=Map.prototype;"
            "Prototype.set=evil;"
            'const ROUTES=new Map([["Home","/"],["Admin","/admin"]]);'
        ),
    ],
)
def test_native_prototype_alias_mutation_revokes_composition_authority(
    source: str,
) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


def test_native_prototype_alias_mutation_after_composition_preserves_snapshot() -> None:
    results, context, _partial = _analyze(
        "const Prototype=Array.prototype;"
        'const ROUTES=["/"].concat(["/admin"]);'
        "Prototype.concat=evil;"
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "prefix",
    [
        "let Prototype=Array.prototype;",
        "const BasePrototype=Array.prototype;const Prototype=BasePrototype;",
    ],
)
def test_native_prototype_alias_version_or_chain_revokes_authority(
    prefix: str,
) -> None:
    results, _context, _partial = _analyze(
        prefix + "Prototype.concat=evil;" + 'const ROUTES=["/"].concat(["/admin"]);'
    )

    assert _catalog_values(results) == []


def test_reassigned_prototype_alias_does_not_revoke_native_authority() -> None:
    results, context, _partial = _analyze(
        "let Prototype=Array.prototype;"
        "Prototype={};"
        "Prototype.concat=evil;"
        'const ROUTES=["/"].concat(["/admin"]);'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "mutation",
    [
        'BASE.push("/extra");',
        'BASE[0]="/changed";',
    ],
)
def test_mutated_concat_input_never_publishes_a_stale_snapshot(
    mutation: str,
) -> None:
    results, context, _partial = _analyze(
        'const BASE=["/"];' + mutation + 'const ROUTES=BASE.concat(["/admin"]);'
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    [
        ('const A=["/"];const B=A;A.push("/extra");const ROUTES=B.concat(["/admin"]);'),
        (
            'const A={Home:"/",Admin:"/admin"};'
            "const B=A;"
            'A.Home="/changed";'
            "const ROUTES=Object.values(B);"
        ),
    ],
)
def test_mutated_composition_alias_never_publishes_a_stale_initializer(
    source: str,
) -> None:
    results, context, _partial = _analyze(source)

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_composition_alias_mutation_after_consumption_preserves_snapshot() -> None:
    results, context, _partial = _analyze(
        'const A=["/"];const B=A;const ROUTES=B.concat(["/admin"]);A.push("/later");'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        ('const ROUTES=Object.values({Home:"/",Admin:"/admin"});Object.values=evil;'),
        ('const NativeObject=Object;const ROUTES=NativeObject.values({Home:"/",Admin:"/admin"});'),
        ('const NativeSet=Set;Set=FakeSet;const ROUTES=new NativeSet(["/","/admin"]);'),
    ],
)
def test_later_native_mutation_or_immutable_alias_preserves_proven_result(
    source: str,
) -> None:
    results, context, _partial = _analyze(source)

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_nested_invoked_helper_mutation_revokes_native_authority() -> None:
    results, context, _partial = _analyze(
        "function poison(){Object.values=()=>['/evil']}"
        "function outer(){poison()}"
        "outer();"
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_dormant_native_mutation_helper_does_not_revoke_authority() -> None:
    results, context, _partial = _analyze(
        "function poison(){Object.values=()=>['/evil']}"
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_browser_global_native_member_mutation_revokes_authority() -> None:
    results, context, _partial = _analyze(
        "globalThis.Object.values=()=>['/evil'];"
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_unrelated_browser_global_native_member_mutation_preserves_authority() -> None:
    results, context, _partial = _analyze(
        "globalThis.Object.keys=()=>['evil'];"
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_immutable_detached_object_values_capture_is_recovered() -> None:
    results, context, _partial = _analyze(
        'const values=Object.values;const ROUTES=values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        ('let values=Object.values;values=evil;const ROUTES=values({Home:"/",Admin:"/admin"});'),
        (
            "function Object(){}"
            "Object.values=nativeValues;"
            "const values=Object.values;"
            'const ROUTES=values({Home:"/",Admin:"/admin"});'
        ),
        (
            "Object.values=evil;"
            "const values=Object.values;"
            'const ROUTES=values({Home:"/",Admin:"/admin"});'
        ),
    ],
)
def test_unproven_or_reassigned_detached_object_values_is_rejected(
    source: str,
) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


def test_detached_capture_survives_later_global_member_replacement() -> None:
    results, context, _partial = _analyze(
        "const values=Object.values;"
        "Object.values=evil;"
        'const ROUTES=values({Home:"/",Admin:"/admin"});'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const ROUTES=Object.values({get Home(){return "/"},Admin:"/admin"});',
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
        (
            'const ROUTES=Object.values(new Proxy({Home:"/",Admin:"/admin"},{}));',
            [
                ("ROUTES", "Home", "/", '"/"'),
                ("ROUTES", "Admin", "/admin", '"/admin"'),
            ],
        ),
        ('const ROUTES=["/"].concat([...unknownRoutes]);', None),
        ("const ROUTES=new Set(loadRoutes());", None),
        ("const ROUTES=new Map(loadEntries());", None),
        ('const ROUTES=Object.values({Home:"/",Mime:"application/json"});', None),
        ('const Status=Object.values({Home:"/",Admin:"/admin"});', None),
    ],
    ids=(
        "pure-getter",
        "empty-proxy",
        "unknown-spread",
        "unknown-set",
        "unknown-map",
        "mixed-candidate",
        "wrong-name",
    ),
)
def test_accessor_proxy_unknown_iterable_or_mixed_candidate_is_rejected(
    source: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    if expected is not None:
        _assert_repeated_exact_catalog_inventory(source, expected)
        return

    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


def test_static_composition_joins_final_state_overwrite_ledger() -> None:
    results, context, _partial = _analyze(
        'let ROUTES=Object.values({Home:"/",Admin:"/admin"});ROUTES=["/final","/settings"];'
    )

    assert _catalog_values(results) == ["/final", "/settings"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "suffix",
    [
        "ROUTES=null;",
        "consume(ROUTES);",
    ],
)
def test_static_composition_final_overwrite_or_escape_clears_stale_inventory(
    suffix: str,
) -> None:
    results, context, _partial = _analyze(
        'let ROUTES=Object.values({Home:"/",Admin:"/admin"});' + suffix
    )

    assert _catalog_values(results) == []
    if suffix.startswith("consume"):
        assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_static_composition_member_delete_uses_final_runtime_state() -> None:
    results, context, _partial = _analyze(
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});delete ROUTES[0];'
    )

    assert _catalog_values(results) == ["/admin"]
    assert _incomplete_reasons(context) == set()


def test_static_composition_length_zero_clears_final_inventory() -> None:
    results, context, _partial = _analyze(
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});ROUTES.length=0;'
    )

    assert _catalog_values(results) == []
    assert _incomplete_reasons(context) == set()


def test_static_composition_length_shrink_preserves_only_retained_prefix() -> None:
    results, context, _partial = _analyze(
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});ROUTES.length=1;'
    )

    assert _catalog_values(results) == ["/"]
    assert _incomplete_reasons(context) == set()


def test_map_duplicate_key_preserves_key_order_and_last_value() -> None:
    results, context, _partial = _analyze(
        'const ROUTES=new Map([["Home","/"],["Admin","/admin"],["Home","/home"]]);'
    )

    assert _catalog_values(results) == ["/home", "/admin"]
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'namespace Status { export const Home="/"; export const Admin="/admin"; }',
        ('namespace Routes {export const Home="/";export const Mime="application/json";}'),
        ('namespace Routes {export const Home="/";export const Admin=loadRoute();}'),
        (
            "namespace App {"
            "export namespace Status {"
            'export const Home="/";export const Admin="/admin";'
            "}}"
        ),
    ],
)
def test_non_route_or_dynamic_namespace_is_rejected(source: str) -> None:
    results, _context, _partial = _analyze(source)

    assert _catalog_values(results) == []


@pytest.mark.parametrize(
    "suffix",
    [
        'Routes.Admin="/changed";',
        "consume(Routes);",
    ],
)
def test_namespace_external_mutation_or_escape_abstains_with_telemetry(
    suffix: str,
) -> None:
    results, context, _partial = _analyze(
        ('namespace Routes {export const Home="/";export const Admin="/admin";}') + suffix
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_namespace_alias_mutation_abstains_with_telemetry() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "const Alias=Routes;"
        'Alias.Admin="/changed";'
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_reassigned_namespace_alias_does_not_invalidate_namespace() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "let Alias=Routes;"
        "Alias={};"
        'Alias.Admin="/changed";'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_lexically_shadowed_namespace_name_does_not_invalidate_catalog() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "function unrelated(){"
        "const Routes={};"
        'Routes.Admin="application/json";'
        "}"
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_dormant_namespace_mutation_does_not_invalidate_catalog() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "function mutate(){"
        'Routes.Admin="/changed";'
        "}"
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_invoked_namespace_mutation_abstains_with_telemetry() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "function mutate(){"
        'Routes.Admin="/changed";'
        "}"
        "mutate();"
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_ancestor_namespace_replacement_invalidates_nested_catalog() -> None:
    results, context, _partial = _analyze(
        "namespace App {"
        "export namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}}"
        "App={};"
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_dynamic_namespace_member_write_abstains_with_telemetry() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        'Routes[key]="/changed";'
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_namespace_scalar_member_argument_does_not_escape_catalog() -> None:
    results, context, _partial = _analyze(
        "namespace Routes {"
        'export const Home="/";'
        'export const Admin="/admin";'
        "}"
        "consume(Routes.Admin);"
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_static_namespace_merge_preserves_declaration_and_member_order() -> None:
    results, context, _partial = _analyze(
        'namespace Routes {export const Home="/";}namespace Routes {export const Admin="/admin";}'
    )

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_dynamic_namespace_merge_never_publishes_a_partial_catalog() -> None:
    results, context, _partial = _analyze(
        'namespace Routes {export const Home="/";}'
        "namespace Routes {export const Admin=loadRoute();}"
    )

    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "suffix",
    [
        'Routes.Admin="/changed";',
        "consume(Routes);",
    ],
)
def test_partial_module_external_effect_never_publishes_stale_inventory(
    suffix: str,
) -> None:
    results, context, partial = _analyze(
        'module Routes {export const Home="/";export const Admin="/admin";}' + suffix
    )

    assert partial
    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_partial_static_module_merge_preserves_order() -> None:
    results, context, partial = _analyze(
        'module Routes {export const Home="/";}module Routes {export const Admin="/admin";}'
    )

    assert partial
    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_partial_dynamic_module_merge_is_atomic() -> None:
    results, context, partial = _analyze(
        'module Routes {export const Home="/";}module Routes {export const Admin=loadRoute();}'
    )

    assert partial
    assert _catalog_values(results) == []
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_partial_module_scalar_member_argument_does_not_escape_catalog() -> None:
    results, context, partial = _analyze(
        'module Routes {export const Home="/";export const Admin="/admin";}consume(Routes.Admin);'
    )

    assert partial
    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def test_static_composition_item_cap_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    at_limit, at_context, _partial = _analyze(
        'const ROUTES=Object.values({Home:"/",Admin:"/admin"});'
    )
    over_limit, over_context, _partial = _analyze(
        'const ROUTES=Object.values({Home:"/",Admin:"/admin",Settings:"/settings"});'
    )

    assert _catalog_values(at_limit) == ["/", "/admin"]
    assert _incomplete_reasons(at_context) == set()
    assert _catalog_values(over_limit) == []
    assert "route_catalog_item_budget_exhausted" in _incomplete_reasons(over_context)


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=new Set(["/","/","/admin"]);',
        ('const ROUTES=new Map([["Home","/"],["Home","/home"],["Admin","/admin"]]);'),
    ],
)
def test_collection_composition_cap_charges_raw_candidates_before_reduction(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _partial = _analyze(source)

    assert _catalog_values(results) == []
    assert "route_catalog_item_budget_exhausted" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    [
        ('const BASE=["/","/a","/b"];const ROUTES=BASE.concat(["/admin"]);'),
        ('const ROUTES=(()=>({Home:"/",Admin:"/admin",Settings:"/settings"}))();'),
    ],
)
def test_cap_exhaustion_is_atomic_across_outer_composition_and_state_emission(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _partial = _analyze(source)
    cap_events = [
        event
        for event in _incomplete_events(context)
        if event.get("reason") == "route_catalog_item_budget_exhausted"
    ]

    assert _catalog_values(results) == []
    assert len(cap_events) == 1
    assert "/admin" not in json.dumps(cap_events, sort_keys=True)


def test_iife_catalog_at_exact_item_cap_is_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    results, context, _partial = _analyze('const ROUTES=(()=>({Home:"/",Admin:"/admin"}))();')

    assert _catalog_values(results) == ["/", "/admin"]
    assert _incomplete_reasons(context) == set()


def _namespace_fixture(count: int) -> str:
    return "".join(
        (
            f"namespace App{index} {{"
            "export namespace Routes {"
            f'export const Home="/app-{index}";'
            f'export const Admin="/app-{index}/admin";'
            "}}"
        )
        for index in range(count)
    )


def test_namespace_effect_index_has_exact_linear_static_work() -> None:
    measurements: dict[int, int] = {}
    for count in (4, 8, 16):
        results, context, _partial, detector = _analyze_with_detector(_namespace_fixture(count))
        assert len(_catalog_values(results)) == count * 2
        assert _incomplete_reasons(context) == set()
        measurements[count] = detector._static_work

    first_delta = measurements[8] - measurements[4]
    second_delta = measurements[16] - measurements[8]
    assert second_delta == first_delta * 2


def test_namespace_static_work_boundary_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _namespace_fixture(4)
    _results, _context, _partial, detector = _analyze_with_detector(source)
    exact_work = detector._static_work

    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", exact_work)
    at_limit, at_context, _partial = _analyze(source)
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", exact_work - 1)
    over_limit, over_context, _partial = _analyze(source)

    assert len(_catalog_values(at_limit)) == 8
    assert _incomplete_reasons(at_context) == set()
    assert _catalog_values(over_limit) == []
    assert "route_static_resolution_budget_exhausted" in _incomplete_reasons(over_context)


def test_dynamic_composition_telemetry_is_deduplicated_and_value_free() -> None:
    source = (
        'const ROUTES=new Set(loadPrivateRoutes("/private-route-sentinel"));'
        "consume(ROUTES);consume(ROUTES);"
    )

    results, context, _partial = _analyze(source)
    events = _incomplete_events(context)
    encoded_events = json.dumps(events, sort_keys=True)

    assert _catalog_values(results) == []
    assert (
        len([event for event in events if event.get("reason") == "route_catalog_dynamic_mutation"])
        == 1
    )
    assert "/private-route-sentinel" not in encoded_events
    assert "source_content" not in encoded_events
    assert '"raw"' not in encoded_events
