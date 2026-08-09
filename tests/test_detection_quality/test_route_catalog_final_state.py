"""Exact scope, compiler-shape, and final-state route-catalog regressions."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding


def _analyze(
    source: str,
    *,
    file_url: str = "fixture.js",
) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "fixture-hash")
    context = AnalysisContext(
        file_url=file_url,
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context


def _catalog_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.value_type == "client_route"
        and finding.metadata.get("kind") in {"route_catalog", "route_enum"}
    ]


def _catalog_values(findings: list[Finding]) -> set[str]:
    return {finding.extracted_value for finding in _catalog_findings(findings)}


def _all_route_values(findings: list[Finding]) -> set[str]:
    return {finding.extracted_value for finding in findings if finding.value_type == "client_route"}


def _incomplete_reasons(context: AnalysisContext) -> set[str]:
    return {
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }


def test_static_blocks_are_independent_var_boundaries_for_route_catalogs() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Outer: "/outer"};
        class Registry {
            static { var ROUTES = {Admin: "/static-admin"}; }
            static { var ROUTES = {Settings: "/static-settings"}; }
        }
        """
    )

    assert _catalog_values(findings) == {
        "/outer",
        "/static-admin",
        "/static-settings",
    }


@pytest.mark.parametrize(
    "initializer",
    [
        """(function(routeTable) {
            routeTable.Admin = "/admin";
            routeTable.Settings = "/settings";
            return routeTable;
        })({})""",
        """(routeTable => (
            routeTable.Admin = "/admin",
            routeTable.Settings = "/settings",
            routeTable
        ))({})""",
        """(0, function(routeTable) {
            routeTable.Admin = "/admin";
            routeTable.Settings = "/settings";
            return routeTable;
        })({})""",
    ],
)
def test_route_named_direct_declarator_compiler_iifes_are_recovered(
    initializer: str,
) -> None:
    findings, _context = _analyze(f"const ROUTES = {initializer};")

    assert _catalog_values(findings) == {"/admin", "/settings"}
    assert all(
        finding.metadata.get("framework") == "transpiled-enum"
        for finding in _catalog_findings(findings)
    )


@pytest.mark.parametrize("operator", ["||=", "??="])
def test_logical_assignment_compiler_arguments_are_recovered(operator: str) -> None:
    findings, _context = _analyze(
        f"""
        var Routes;
        (function(routeTable) {{
            routeTable.Admin = "/admin";
            routeTable.Settings = "/settings";
        }})(Routes {operator} {{}});
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_class_static_route_catalog_is_recovered_but_instance_field_is_not() -> None:
    findings, _context = _analyze(
        """
        class Registry {
            static ROUTES = {Admin: "/admin", Settings: "/settings"};
            ROUTES = {InstanceOnly: "/instance-only"};
            static Status = {Ready: "/not-a-route-catalog"};
        }
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_class_static_direct_compiler_iife_is_recovered() -> None:
    findings, _context = _analyze(
        """
        class Registry {
            static ROUTES = (0, function(routeTable) {
                routeTable.Admin = "/admin";
                routeTable.Settings = "/settings";
                return routeTable;
            })({});
        }
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        (
            """
            static ROUTES = {Old: "/stale"};
            static ROUTES = (routeTable => (
                routeTable.Admin = "/admin",
                routeTable.Settings = "/settings",
                routeTable
            ))({});
            """,
            {"/admin", "/settings"},
        ),
        (
            """
            static ROUTES = (function(routeTable) {
                routeTable.Old = "/stale";
                return routeTable;
            })({});
            static ROUTES = {Admin: "/admin", Settings: "/settings"};
            """,
            {"/admin", "/settings"},
        ),
    ],
)
def test_duplicate_class_static_catalog_field_uses_only_final_definition(
    fields: str,
    expected: set[str],
) -> None:
    findings, _context = _analyze(f"class Registry {{{fields}}}")

    assert _catalog_values(findings) == expected


def test_same_member_overwrite_publishes_only_the_final_value() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Admin: "/stale-admin", Settings: "/settings"};
        ROUTES.Admin = "/admin";
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_compiler_iife_same_member_overwrite_publishes_only_final_value() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = (function(routeTable) {
            routeTable.Admin = "/stale-admin";
            routeTable.Settings = "/settings";
            routeTable.Admin = "/admin";
            return routeTable;
        })({});
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_delete_removes_the_member_from_the_published_catalog() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Admin: "/stale-admin", Settings: "/settings"};
        delete ROUTES.Admin;
        """
    )

    assert _catalog_values(findings) == {"/settings"}


def test_exact_string_compound_assignment_updates_the_final_member() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Admin: "/admin", Settings: "/settings"};
        ROUTES.Admin += "/v2";
        """
    )

    assert _catalog_values(findings) == {"/admin/v2", "/settings"}


def test_whole_catalog_reassignment_replaces_the_previous_state() -> None:
    findings, _context = _analyze(
        """
        let ROUTES = {Old: "/stale"};
        ROUTES = {Admin: "/admin", Settings: "/settings"};
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_whole_reassignment_resets_compiler_inventory_provenance() -> None:
    findings, _context = _analyze(
        """
        let ROUTES = (routeTable => (
            routeTable.Old = "/stale",
            routeTable
        ))({});
        ROUTES = {Admin: "/admin", Settings: "/settings"};
        """
    )

    routes = _catalog_findings(findings)
    assert {finding.extracted_value for finding in routes} == {
        "/admin",
        "/settings",
    }
    assert {
        (
            finding.metadata.get("framework"),
            finding.metadata.get("kind"),
        )
        for finding in routes
    } == {("static-catalog", "route_catalog")}


def test_route_object_array_reassignment_cannot_leak_initial_pass4_state() -> None:
    findings, _context = _analyze(
        """
        let ROUTES = [{path: "/stale", component: OldPage}];
        ROUTES = [
            {path: "/admin", component: AdminPage},
            {path: "/settings", component: SettingsPage},
        ];
        """
    )

    assert _all_route_values(findings) == {"/admin", "/settings"}


def test_const_receiver_alias_updates_the_same_catalog_identity() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {};
        const catalog = ROUTES;
        catalog.Admin = "/admin";
        catalog.Settings = "/settings";
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_whole_reassignment_detaches_previously_captured_receiver_alias() -> None:
    findings, _context = _analyze(
        """
        let ROUTES = {Old: "/stale"};
        const oldCatalog = ROUTES;
        ROUTES = {Admin: "/admin"};
        oldCatalog.Settings = "/old-object-only";
        """
    )

    assert _catalog_values(findings) == {"/admin"}


def test_noop_logical_assignment_preserves_receiver_alias_identity() -> None:
    findings, _context = _analyze(
        """
        let ROUTES = {Admin: "/admin"};
        const catalog = ROUTES;
        ROUTES ||= {};
        catalog.Settings = "/settings";
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_object_assign_bulk_write_obeys_last_write_wins() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Admin: "/stale-admin"};
        Object.assign(
            ROUTES,
            {Admin: "/admin"},
            {Settings: "/settings"}
        );
        """
    )

    assert _catalog_values(findings) == {"/admin", "/settings"}


def test_object_define_properties_bulk_write_recovers_exact_values() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Old: "/old"};
        Object.defineProperties(ROUTES, {
            Admin: {value: "/admin"},
            Settings: {value: "/settings"},
        });
        """
    )

    assert _catalog_values(findings) == {"/old", "/admin", "/settings"}


def test_shadowed_object_bulk_write_lookalikes_abstain_as_unknown_calls() -> None:
    findings, context = _analyze(
        """
        function build(Object) {
            const ROUTES = {Safe: "/safe"};
            Object.assign(ROUTES, {Admin: "/false-admin"});
            Object.defineProperties(ROUTES, {
                Settings: {value: "/false-settings"},
            });
        }
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("ROUTES.Admin = runtimePath();", {"/settings"}),
        ('ROUTES[runtimeKey] = "/dynamic";', set()),
        ("delete ROUTES[runtimeKey];", set()),
        ("ROUTES.Admin += runtimeSuffix;", {"/settings"}),
        ("ROUTES = runtimeCatalog;", set()),
        ("Object.assign(ROUTES, runtimeCatalog);", set()),
        ("Object.defineProperties(ROUTES, runtimeDescriptors);", set()),
        (
            "Object.defineProperties(ROUTES, {Admin: runtimeDescriptor});",
            set(),
        ),
        ('if (runtimeFlag) ROUTES.Admin = "/maybe-admin";', {"/settings"}),
    ],
)
def test_unresolved_mutation_never_publishes_stale_inventory(
    mutation: str,
    expected: set[str],
) -> None:
    findings, context = _analyze(
        f"""
        let ROUTES = {{Admin: "/stale-admin", Settings: "/settings"}};
        {mutation}
        """
    )

    assert _catalog_values(findings) == expected
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "mutation",
    [
        'routeTable[runtimeKey] = "/dynamic";',
        "routeTable.Admin = runtimePath();",
    ],
)
def test_unresolved_compiler_mutation_abstains_with_incomplete_telemetry(
    mutation: str,
) -> None:
    findings, context = _analyze(
        f"""
        const ROUTES = (function(routeTable) {{
            routeTable.Admin = "/stale-admin";
            routeTable.Settings = "/settings";
            {mutation}
            return routeTable;
        }})({{}});
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_mutable_receiver_lookalike_does_not_gain_catalog_authority() -> None:
    findings, _context = _analyze(
        """
        const ROUTES = {Safe: "/safe"};
        let catalog = ROUTES;
        catalog = runtimeCatalog;
        catalog.Admin = "/false-admin";
        """
    )

    assert _catalog_values(findings) == {"/safe"}


@pytest.mark.parametrize(
    "source",
    [
        """
        const Status = (function(value) {
            value.Admin = "/admin";
            value.Settings = "/settings";
            return value;
        })({});
        """,
        """
        const ROUTES = (function(value) {
            value.Admin = "/admin";
            value.Settings = "/settings";
            return {};
        })({});
        """,
        """
        class Registry {
            static Status = {Admin: "/admin", Settings: "/settings"};
        }
        """,
        """
        const ROUTES = (routeTable => (
            routeTable,
            routeTable.Admin = "/not-the-returned-catalog"
        ))({});
        """,
        """
        const ROUTES = (function(routeTable) {
            routeTable.Admin = "/admin";
            return routeTable;
            routeTable.Settings = "/unreachable";
        })({});
        """,
    ],
)
def test_non_route_or_invalid_direct_compiler_shapes_remain_silent(
    source: str,
) -> None:
    findings, _context = _analyze(source)

    assert _catalog_findings(findings) == []


def test_scalar_dependencies_are_snapshotted_at_each_catalog_read() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/declared";
        PREFIX = "/before";
        const EARLY_ROUTES = {Admin: PREFIX + "/admin"};
        PREFIX = "/after";
        const LATE_ROUTES = {Settings: PREFIX + "/settings"};
        """
    )

    assert _catalog_values(findings) == {
        "/before/admin",
        "/after/settings",
    }


def test_scalar_copy_remains_a_value_snapshot_after_source_reassignment() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/before";
        const SNAPSHOT = PREFIX;
        PREFIX = "/after";
        const ROUTES = {Admin: SNAPSHOT + "/admin"};
        """
    )

    assert _catalog_values(findings) == {"/before/admin"}


def test_member_dependencies_are_snapshotted_at_each_catalog_read() -> None:
    findings, _context = _analyze(
        """
        const PATH_SOURCE = {Admin: "/declared"};
        PATH_SOURCE.Admin = "/before";
        const EARLY_ROUTES = {Admin: PATH_SOURCE.Admin + "/admin"};
        PATH_SOURCE.Admin = "/after";
        const LATE_ROUTES = {Settings: PATH_SOURCE.Admin + "/settings"};
        """
    )

    assert _catalog_values(findings) == {
        "/before/admin",
        "/after/settings",
    }


def test_member_dependency_whole_replacement_uses_each_object_snapshot() -> None:
    findings, _context = _analyze(
        """
        let PATH_SOURCE = {Admin: "/old"};
        const EARLY_ROUTES = {Admin: PATH_SOURCE.Admin};
        PATH_SOURCE = {Admin: "/new"};
        const LATE_ROUTES = {Admin: PATH_SOURCE.Admin};
        """
    )

    assert _catalog_values(findings) == {"/old", "/new"}


def test_deleted_member_dependency_cannot_fall_back_to_declaration_state() -> None:
    findings, context = _analyze(
        """
        const PATH_SOURCE = {Admin: "/old"};
        delete PATH_SOURCE.Admin;
        const ROUTES = {Admin: PATH_SOURCE.Admin};
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" not in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "mutation",
    [
        'if (runtimeFlag) PATH_SOURCE.Admin = "/maybe";',
        "PATH_SOURCE.Admin += runtimeSuffix;",
    ],
)
def test_ambiguous_member_dependency_write_cannot_restore_stale_value(
    mutation: str,
) -> None:
    findings, context = _analyze(
        f"""
        const PATH_SOURCE = {{Admin: "/old"}};
        {mutation}
        const ROUTES = {{Admin: PATH_SOURCE.Admin}};
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_exact_member_dependency_string_compound_uses_prior_snapshot() -> None:
    findings, context = _analyze(
        """
        const PATH_SOURCE = {Admin: "/admin"};
        PATH_SOURCE.Admin += "/v2";
        const ROUTES = {Admin: PATH_SOURCE.Admin};
        """
    )

    assert _catalog_values(findings) == {"/admin/v2"}
    assert "route_catalog_dynamic_mutation" not in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    [
        """
        let PREFIX = "/old";
        PREFIX++;
        const ROUTES = {Admin: PREFIX + "/admin"};
        """,
        """
        const PATH_SOURCE = {Admin: "/old"};
        PATH_SOURCE.Admin++;
        const ROUTES = {Admin: PATH_SOURCE.Admin};
        """,
    ],
)
def test_update_expression_cannot_restore_stale_route_dependency(
    source: str,
) -> None:
    findings, context = _analyze(source)

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_dynamic_computed_member_read_cannot_gain_literal_property_authority() -> None:
    findings, context = _analyze(
        """
        const PATH_SOURCE = {
            dynamicKey: "/wrong",
            Admin: "/right",
        };
        const dynamicKey = runtimeKey;
        const ROUTES = {Admin: PATH_SOURCE[dynamicKey]};
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_invoked_catalog_factory_uses_each_exact_call_site_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/before";
        function makeRouteCatalog() {
            return {Admin: PREFIX + "/admin"};
        }
        const factory = makeRouteCatalog;
        const EARLY_ROUTES = factory();
        PREFIX = "/after";
        const LATE_ROUTES = factory();
        """
    )

    assert _catalog_values(findings) == {
        "/before/admin",
        "/after/admin",
    }


def test_nested_catalog_factory_uses_exact_outer_invocation_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function makeRouteCatalog() {
            return {Admin: PREFIX + "/admin"};
        }
        function outer() {
            const ROUTES = makeRouteCatalog();
        }
        PREFIX = "/b";
        outer();
        """
    )

    assert _catalog_values(findings) == {"/b/admin"}


@pytest.mark.parametrize(
    "source",
    [
        """
        let PREFIX = "/a";
        function outer() {
            const ROUTES = {Admin: PREFIX + "/admin"};
        }
        PREFIX = "/b";
        outer();
        """,
        """
        let PREFIX = "/a";
        function outer() {
            PREFIX = "/b";
            const ROUTES = {Admin: PREFIX + "/admin"};
        }
        outer();
        """,
    ],
)
def test_direct_catalog_container_uses_exact_outer_invocation_state(
    source: str,
) -> None:
    findings, _context = _analyze(source)

    assert _catalog_values(findings) == {"/b/admin"}


def test_exact_outer_invocation_applies_captured_write_before_catalog_read() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function makeRouteCatalog() {
            return {Admin: PREFIX + "/admin"};
        }
        function outer() {
            PREFIX = "/b";
            const ROUTES = makeRouteCatalog();
        }
        outer();
        """
    )

    assert _catalog_values(findings) == {"/b/admin"}


def test_conditional_outer_invocation_abstains_with_incomplete_telemetry() -> None:
    findings, context = _analyze(
        """
        let PREFIX = "/a";
        function outer() {
            PREFIX = "/b";
            const ROUTES = {Admin: PREFIX + "/admin"};
        }
        if (runtimeFlag) outer();
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_exact_outer_invocation_does_not_apply_write_after_catalog_read() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function makeRouteCatalog() {
            return {Admin: PREFIX + "/admin"};
        }
        function outer() {
            const ROUTES = makeRouteCatalog();
            PREFIX = "/after";
        }
        outer();
        """
    )

    assert _catalog_values(findings) == {"/a/admin"}


def test_captured_write_after_unconditional_return_is_not_replayed() -> None:
    findings, context = _analyze(
        """
        let PREFIX = "/a";
        function outer() {
            return;
            PREFIX = "/b";
        }
        outer();
        const ROUTES = {Admin: PREFIX + "/admin"};
        """
    )

    assert _catalog_values(findings) == {"/a/admin"}
    assert "route_catalog_dynamic_mutation" not in _incomplete_reasons(context)


def test_exact_outer_invocation_persists_captured_write_after_return() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function outer() {
            PREFIX = "/b";
        }
        outer();
        const ROUTES = {Admin: PREFIX + "/admin"};
        """
    )

    assert _catalog_values(findings) == {"/b/admin"}


def test_uninvoked_catalog_factory_uses_detached_final_program_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/definition";
        const ROUTES = () => ({Admin: PREFIX + "/admin"});
        PREFIX = "/final";
        """
    )

    assert _catalog_values(findings) == {"/final/admin"}
    assert {finding.metadata.get("reachability") for finding in _catalog_findings(findings)} == {
        "unknown"
    }


def test_uninvoked_callable_alias_catalog_uses_detached_final_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        const makeRouteCatalog = () => ({Admin: PREFIX + "/admin"});
        const ROUTES = makeRouteCatalog;
        PREFIX = "/b";
        """
    )

    assert _catalog_values(findings) == {"/b/admin"}


def test_invoked_callable_alias_catalog_uses_exact_invocation_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        const makeRouteCatalog = () => ({Admin: PREFIX + "/admin"});
        const ROUTES = makeRouteCatalog;
        ROUTES();
        PREFIX = "/b";
        """
    )

    assert _catalog_values(findings) == {"/a/admin"}


def test_route_named_function_declaration_uses_detached_final_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function ROUTES() {
            return {Admin: PREFIX + "/admin"};
        }
        PREFIX = "/b";
        """
    )

    assert _catalog_values(findings) == {"/b/admin"}


def test_invoked_route_named_function_uses_exact_invocation_state() -> None:
    findings, _context = _analyze(
        """
        let PREFIX = "/a";
        function ROUTES() {
            return {Admin: PREFIX + "/admin"};
        }
        ROUTES();
        PREFIX = "/b";
        """
    )

    assert _catalog_values(findings) == {"/a/admin"}


def test_conditionally_invoked_callable_catalog_abstains_with_telemetry() -> None:
    findings, context = _analyze(
        """
        let PREFIX = "/a";
        const ROUTES = () => ({Admin: PREFIX + "/admin"});
        if (runtimeFlag) ROUTES();
        PREFIX = "/b";
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_control_dependent_scalar_write_abstains_with_incomplete_telemetry() -> None:
    findings, context = _analyze(
        """
        let PREFIX = "/before";
        if (runtimeFlag) PREFIX = "/conditional";
        const ROUTES = {Admin: PREFIX + "/admin"};
        """
    )

    assert _catalog_values(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_semantic_typescript_route_enum_names_are_recovered() -> None:
    findings, _context = _analyze(
        """
        enum Pages {
            Admin = "/admin",
            Settings = "/settings",
        }
        enum PATHS {
            Billing = "/billing",
            Reports = "/reports",
        }
        enum AppNavigation {
            Home = "/",
            Profile = "/profile",
        }
        """,
        file_url="fixture.ts",
    )

    assert _catalog_values(findings) == {
        "/",
        "/admin",
        "/billing",
        "/profile",
        "/reports",
        "/settings",
    }


def test_semantic_enum_authority_rejects_incidental_non_route_catalogs() -> None:
    findings, _context = _analyze(
        """
        enum Status {
            Admin = "/admin",
            Ready = "ready",
        }
        enum Pages {
            Only = "/single-incidental",
        }
        enum PATHS {
            Logo = "/assets/logo.svg",
            Font = "/assets/app.woff2",
        }
        enum AppNavigation {
            Json = "application/json",
            Html = "text/html",
        }
        enum ClientPages {
            Primary = "#fff",
            Secondary = "rgb(0, 0, 0)",
        }
        enum BaseNavigation {
            Admin = "/mixed-admin",
            Ready = "ready",
        }
        """,
        file_url="fixture.ts",
    )

    assert _catalog_findings(findings) == []
