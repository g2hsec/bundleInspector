"""Bundle-shaped route inventory authority and source-binding regressions."""

from __future__ import annotations

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.storage.models import ImportDecl, IntermediateRepresentation, StringLiteral

_FILE_HASH = "route-bundle-authority-hash"


def _inputs(
    source: str,
    *,
    file_url: str = "route-bundle.js",
) -> tuple[IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, _FILE_HASH)
    context = AnalysisContext(
        file_url=file_url,
        file_hash=_FILE_HASH,
        source_content=source,
    )
    return ir, context


def _analyze(
    source: str,
    *,
    file_url: str = "route-bundle.js",
) -> tuple[list[RuleResult], AnalysisContext]:
    ir, context = _inputs(source, file_url=file_url)
    return list(RouteDetector().match(ir, context)), context


def _route_values(results: list[RuleResult]) -> set[str]:
    return {result.extracted_value for result in results if result.value_type == "client_route"}


def _catalog_results(results: list[RuleResult]) -> list[RuleResult]:
    return [
        result
        for result in results
        if result.value_type == "client_route"
        and result.metadata.get("kind") in {"route_catalog", "route_enum"}
    ]


def _catalog_values(results: list[RuleResult]) -> set[str]:
    return {result.extracted_value for result in _catalog_results(results)}


def _incomplete_reasons(context: AnalysisContext) -> set[str]:
    return {
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "route_detector"
    }


def _standard_cjs_enum(name: str = "Pages") -> str:
    return (
        f"exports.{name}=void 0;var {name};"
        f"(function({name}){{"
        f'{name}["Home"]="/";{name}["Admin"]="/admin";'
        f"}})({name}||(exports.{name}={name}={{}}));"
    )


def test_next_file_route_pass_rejects_forged_ir_collections() -> None:
    source = "const marker=1;"
    ir, context = _inputs(source)
    ir.string_literals.append(
        StringLiteral(
            value="pages/private-admin.tsx",
            line=99,
            column=0,
        )
    )
    ir.imports.append(
        ImportDecl(
            source="app/private-billing/page.tsx",
            is_dynamic=True,
            line=99,
        )
    )

    results = list(RouteDetector().match(ir, context))

    assert _route_values(results) == set()


def test_next_file_route_pass_retains_authenticated_ir_collections() -> None:
    results, _ = _analyze(
        'import("pages/private-admin.tsx");const chunk="app/private-billing/page.tsx";'
    )

    assert _route_values(results) == {"/private-admin", "/private-billing"}


@pytest.mark.parametrize(
    "source",
    [
        _standard_cjs_enum(),
        (
            "var Pages;"
            '(function(Pages){Pages.Home="/";Pages.Admin="/admin";})'
            "(Pages||(Pages=exports.Pages={}));"
        ),
    ],
)
def test_standard_typescript_commonjs_exported_enum_is_recovered(source: str) -> None:
    results, context = _analyze(source)
    catalogs = _catalog_results(results)

    assert {result.extracted_value for result in catalogs} == {"/", "/admin"}
    assert {result.metadata.get("declaration_name") for result in catalogs} == {"Pages"}
    assert {result.metadata.get("kind") for result in catalogs} == {"route_enum"}
    assert {result.confidence.value for result in catalogs} == {"medium"}
    assert _incomplete_reasons(context) == set()


def test_commonjs_enum_joins_the_final_state_ledger() -> None:
    source = _standard_cjs_enum() + 'Pages.Admin="/admin-v2";delete Pages.Home;'
    results, context = _analyze(source)

    assert _catalog_values(results) == {"/admin-v2"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "suffix",
    [
        'Pages[dynamicKey]="/dynamic";',
        "consume(Pages);",
    ],
)
def test_commonjs_enum_dynamic_mutation_or_escape_never_publishes_stale_state(
    suffix: str,
) -> None:
    results, context = _analyze(_standard_cjs_enum() + suffix)

    assert _catalog_values(results) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_commonjs_enum_finite_noncolliding_dynamic_key_preserves_proven_members() -> None:
    source = (
        _standard_cjs_enum()
        + "const flag=location.hash.length>0;"
        + 'const dynamicKey=flag?"Other":"Extra";'
        + 'Pages[dynamicKey]="/dynamic";'
    )
    results, context = _analyze(source)

    assert _catalog_values(results) == {"/", "/admin"}
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    ("source", "declaration_name"),
    [
        ('exports.ROUTES={Home:"/",Admin:"/admin"};', "exports.ROUTES"),
        ('const App={};App.ROUTES={Home:"/",Admin:"/admin"};', "App.ROUTES"),
        ('class Registry{}Registry.ROUTES={Home:"/",Admin:"/admin"};', "Registry.ROUTES"),
        (
            "class Registry{}"
            'Object.defineProperty(Registry,"ROUTES",'
            '{value:{Home:"/",Admin:"/admin"},writable:true,configurable:true});',
            "Registry.ROUTES",
        ),
    ],
)
def test_static_member_and_descriptor_catalogs_are_recovered(
    source: str,
    declaration_name: str,
) -> None:
    results, context = _analyze(source)
    catalogs = _catalog_results(results)

    assert {result.extracted_value for result in catalogs} == {"/", "/admin"}
    assert {result.metadata.get("declaration_name") for result in catalogs} == {declaration_name}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "suffix",
    [
        "delete App.ROUTES;",
        'App.ROUTES={Home:"/replaced",Billing:"/billing"};',
        "App.ROUTES++;",
    ],
)
def test_nonwritable_nonconfigurable_descriptor_catalog_is_retained(
    suffix: str,
) -> None:
    results, context = _analyze(
        "const App={};"
        'Object.defineProperty(App,"ROUTES",'
        '{value:{Home:"/",Admin:"/admin"}});' + suffix
    )

    assert _catalog_values(results) == {"/", "/admin"}
    assert _incomplete_reasons(context) == set()


def test_writable_descriptor_catalog_accepts_a_later_assignment() -> None:
    results, context = _analyze(
        "const App={};"
        'Object.defineProperty(App,"ROUTES",'
        '{value:{Home:"/old",Admin:"/admin"},writable:true});'
        'App.ROUTES={Home:"/new",Billing:"/billing"};'
    )

    assert _catalog_values(results) == {"/new", "/billing"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'Ghost.ROUTES={Home:"/",Admin:"/admin"};',
        'Ghost.Namespace.ROUTES={Home:"/",Admin:"/admin"};',
    ],
)
def test_unresolved_static_member_owner_cannot_mint_routes(source: str) -> None:
    results, context = _analyze(source)

    assert _catalog_values(results) == set()
    assert _incomplete_reasons(context) == set()


def test_static_member_catalog_uses_only_final_assignment_and_member_state() -> None:
    results, context = _analyze(
        'const App={};App.ROUTES={Home:"/stale",Admin:"/admin"};'
        'const alias=App.ROUTES;alias.Admin="/admin-v2";'
        'App.ROUTES={Home:"/final",Billing:"/billing"};'
    )

    assert _catalog_values(results) == {"/final", "/billing"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "suffix",
    [
        'App.ROUTES[dynamicKey]="/dynamic";',
        "consume(App.ROUTES);",
        "registry.catalog=App.ROUTES;",
    ],
)
def test_static_member_catalog_dynamic_mutation_or_escape_abstains(
    suffix: str,
) -> None:
    results, context = _analyze('const App={};App.ROUTES={Home:"/",Admin:"/admin"};' + suffix)

    assert _catalog_values(results) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_static_member_catalog_finite_dynamic_key_drops_only_possible_collision() -> None:
    source = (
        'const App={};App.ROUTES={Home:"/",Admin:"/admin",Billing:"/billing"};'
        "const flag=location.hash.length>0;"
        'const dynamicKey=flag?"Admin":"Other";'
        'App.ROUTES[dynamicKey]="/dynamic";'
    )
    results, context = _analyze(source)

    assert _catalog_values(results) == {"/", "/billing"}
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize("integrity", ["seal", "preventExtensions"])
def test_nonextensible_catalog_finite_key_drops_possible_existing_collision(
    integrity: str,
) -> None:
    source = (
        f'const Pages=Object.{integrity}({{Admin:"/stale",Settings:"/settings"}});'
        "const flag=location.hash.length>0;"
        'const dynamicKey=flag?"Admin":"Other";'
        'Pages[dynamicKey]="/dynamic";'
    )
    results, context = _analyze(source)

    assert _catalog_values(results) == {"/settings"}
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_numeric_finite_key_abstains_without_python_property_coercion() -> None:
    source = (
        'const Pages={"1e+21":"/stale",Settings:"/settings"};'
        "const flag=location.hash.length>0;"
        "const dynamicKey=flag?1e21:2e21;"
        'Pages[dynamicKey]="/dynamic";'
    )
    results, context = _analyze(source)

    assert _catalog_values(results) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_finite_dynamic_key_helper_consumes_global_static_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'const Pages={Home:"/",Admin:"/admin"};'
        "const flag=location.hash.length>0;"
        'const dynamicKey=flag?"Other":"Extra";'
        'Pages[dynamicKey]="/dynamic";'
    )
    ir, context = _inputs(source)
    detector = RouteDetector()
    list(detector.match(ir, context))
    assignment = ir.raw_ast["body"][-1]["expression"]
    member = assignment["left"]
    work_before = detector._static_work
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", work_before)

    assert (
        detector._finite_static_member_candidates(
            member,
            evaluation_order=detector._read_order(assignment, None),
        )
        is None
    )
    assert detector._static_work == work_before + 1
    assert "route_static_resolution_budget_exhausted" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    ("source", "expects_incomplete"),
    [
        (
            'const App={};App.ROUTES={Home:"/",Admin:"/admin"};delete App.ROUTES;',
            False,
        ),
        (
            'const App={};App.ROUTES={Home:"/",Admin:"/admin"};App.ROUTES++;',
            True,
        ),
        (
            'let App={};App.ROUTES={Home:"/",Admin:"/admin"};App={};',
            False,
        ),
        (
            'const App={};App.ROUTES={Home:"/",Admin:"/admin"};App[dynamicKey]=other;',
            True,
        ),
        (
            'const App={};App.ROUTES={Home:"/",Admin:"/admin"};consume(App);',
            True,
        ),
        (
            'const App={};App.ROUTES={Home:"/",Admin:"/admin"};if(enabled){delete App.ROUTES;}',
            True,
        ),
    ],
)
def test_static_member_catalog_owner_lifecycle_never_leaves_stale_routes(
    source: str,
    expects_incomplete: bool,
) -> None:
    results, context = _analyze(source)

    assert _catalog_values(results) == set()
    assert ("route_catalog_dynamic_mutation" in _incomplete_reasons(context)) is expects_incomplete


@pytest.mark.parametrize(
    "suffix",
    [
        "App.Other=1;",
        "delete App.Other;",
        "const home=App.ROUTES.Home;",
        "Object.keys(App);",
    ],
)
def test_static_member_catalog_unrelated_owner_operations_preserve_routes(
    suffix: str,
) -> None:
    results, context = _analyze('const App={};App.ROUTES={Home:"/",Admin:"/admin"};' + suffix)

    assert _catalog_values(results) == {"/", "/admin"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize("name", ["Screens", "Views"])
def test_semantic_screen_and_view_catalogs_are_recovered(name: str) -> None:
    results, context = _analyze(
        f'const {name}={{Home:"/",Admin:"/admin"}};',
    )

    assert _catalog_values(results) == {"/", "/admin"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize("name", ["Screens", "Views"])
def test_semantic_screen_and_view_typescript_enums_are_recovered(name: str) -> None:
    results, context = _analyze(
        f'enum {name} {{ Home="/", Admin="/admin" }}',
        file_url="route-bundle.ts",
    )

    assert _catalog_values(results) == {"/", "/admin"}
    assert _incomplete_reasons(context) == set()


def test_nested_semantic_pages_catalog_recovers_all_static_route_leaves() -> None:
    results, context = _analyze(
        'const Pages={Admin:{Root:"/admin",Users:"/admin/users"},Public:{Home:"/",About:"/about"}};'
    )

    assert _catalog_values(results) == {
        "/",
        "/about",
        "/admin",
        "/admin/users",
    }
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const API_ROUTES={Users:"/api/users",Login:"/api/login"};',
        'const SERVER_ROUTES={Users:"/api/users",Login:"/api/login"};',
        'const GraphQLRoutes={Query:"/graphql/query",Mutation:"/graphql/mutation"};',
        'const ASSET_ROUTES={Logo:"/assets/logo",Font:"/assets/font"};',
        'const API_V1_ROUTES={Users:"/api/users",Login:"/api/login"};',
        'const SERVER_API_ROUTES={Users:"/api/users",Login:"/api/login"};',
        'const GraphQL_API_ROUTES={Query:"/graphql/query",Mutation:"/graphql/mutation"};',
        'const ASSET_MANIFEST_ROUTES={Logo:"/assets/logo",Font:"/assets/font"};',
        'exports.API_ROUTES={Users:"/api/users",Login:"/api/login"};',
    ],
)
def test_explicit_non_client_catalog_names_remain_silent(source: str) -> None:
    results, context = _analyze(source)

    assert _catalog_values(results) == set()
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const APP_V1_ROUTES={Home:"/",Admin:"/admin"};',
        'const ApplicationRoutes={Home:"/",Admin:"/admin"};',
    ],
)
def test_non_client_prefix_policy_preserves_application_route_names(source: str) -> None:
    results, context = _analyze(source)

    assert _catalog_values(results) == {"/", "/admin"}
    assert _incomplete_reasons(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'const Screens={Only:"/incidental"};',
        'const Views={Admin:"/admin",Ready:"ready"};',
        'const Screens={Logo:"/assets/logo.svg",Font:"/assets/font.woff2"};',
        'enum Views { Admin="/admin", Ready="ready" }',
    ],
)
def test_semantic_screen_and_view_non_route_controls_remain_silent(source: str) -> None:
    results, _ = _analyze(source, file_url="route-bundle.ts")

    assert _catalog_values(results) == set()


def test_provenance_erased_single_character_enum_remains_low_confidence() -> None:
    results, _ = _analyze('var e;(function(e){e.Home="/";e.Admin="/admin";})(e||(e={}));')
    catalogs = _catalog_results(results)

    assert {result.extracted_value for result in catalogs} == {"/", "/admin"}
    assert {result.confidence.value for result in catalogs} == {"low"}


def test_static_member_catalog_finding_cap_is_observable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_FINDINGS", 1)

    results, context = _analyze('exports.ROUTES={Home:"/",Admin:"/admin",Billing:"/billing"};')

    assert len(_catalog_results(results)) == 1
    assert "route_finding_budget_exhausted" in _incomplete_reasons(context)
