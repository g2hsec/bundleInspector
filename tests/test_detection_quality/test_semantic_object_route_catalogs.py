"""Optimized semantic route objects and exact final-state semantics."""

from __future__ import annotations

import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Finding, Severity


def _analyze(
    source: str,
    *,
    file_url: str = "semantic-route-object.js",
) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "semantic-route-object-hash")
    context = AnalysisContext(
        file_url=file_url,
        file_hash="semantic-route-object-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context


def _routes(findings: list[Finding]) -> set[str]:
    return {finding.extracted_value for finding in findings if finding.value_type == "client_route"}


def _analyze_route(
    source: str,
    *,
    file_url: str = "semantic-route-object.js",
) -> tuple[list[RuleResult], AnalysisContext, bool]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "semantic-route-object-route-hash")
    context = AnalysisContext(
        file_url=file_url,
        file_hash="semantic-route-object-route-hash",
        source_content=source,
    )
    return list(RouteDetector().match(ir, context)), context, parsed.partial


def _route_events(context: AnalysisContext) -> list[dict[str, object]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "route_detector"
    ]


def _canonical_route_signature(results: list[RuleResult]) -> list[tuple[object, ...]]:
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


def _assert_repeated_exact_route_inventory(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    first_results, first_context, first_partial = _analyze_route(source)
    repeated_results, repeated_context, repeated_partial = _analyze_route(source)
    group_sizes: dict[str, int] = {}
    for declaration, _member, _value, _token in expected:
        group_sizes[declaration] = group_sizes.get(declaration, 0) + 1

    for results, context, partial in (
        (first_results, first_context, first_partial),
        (repeated_results, repeated_context, repeated_partial),
    ):
        catalogs = [
            result
            for result in results
            if result.value_type == "client_route"
            and result.metadata.get("kind") == "route_catalog"
        ]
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
        assert _route_events(context) == []

    assert _canonical_route_signature(first_results) == _canonical_route_signature(repeated_results)


def _assert_repeated_dynamic_route_abstention(
    source: str,
    *,
    declaration_name: str,
    mutation_kind: str,
    private_values: list[str],
) -> None:
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": declaration_name,
        "mutation_kind": mutation_kind,
        "line": 1,
    }
    first_results, first_context, first_partial = _analyze_route(source)
    repeated_results, repeated_context, repeated_partial = _analyze_route(source)

    assert not first_partial
    assert not repeated_partial
    assert first_results == repeated_results == []
    assert _route_events(first_context) == [expected_event]
    assert _route_events(repeated_context) == [expected_event]
    serialized = json.dumps(expected_event, sort_keys=True)
    assert all(value not in serialized for value in private_values)
    assert not {
        "extracted_value",
        "matched_text",
        "payload",
        "raw_path",
        "source",
        "text",
        "value",
    } & set(expected_event)


def _incomplete_reasons(context: AnalysisContext) -> set[str]:
    return {
        str(event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }


@pytest.mark.parametrize(
    ("source", "file_url"),
    (
        (
            'const Pages={Admin:"/admin",Settings:"/settings"};',
            "semantic-route-object.js",
        ),
        (
            ('const PATHS=Object.freeze({Billing:"/billing",Reports:"/reports"});'),
            "semantic-route-object.js",
        ),
        (
            ('const O=Object;const PATHS=O.freeze?.({Billing:"/billing",Reports:"/reports"});'),
            "semantic-route-object.js",
        ),
        (
            ('const AppNavigation=({Home:"/",Profile:"/profile"} as const);'),
            "semantic-route-object.ts",
        ),
    ),
    ids=(
        "plain-object",
        "native-frozen-object",
        "stable-native-alias-optional-freeze",
        "typescript-as-const",
    ),
)
def test_semantic_named_all_route_objects_are_recovered(
    source: str,
    file_url: str,
) -> None:
    findings, _context = _analyze(source, file_url=file_url)

    assert len(_routes(findings)) == 2


@pytest.mark.parametrize(
    "source",
    (
        'const Pages={Only:"/single"};',
        'const Pages={Admin:"/admin",Status:"active"};',
        'const PATHS={Logo:"/assets/logo.svg",Font:"/assets/app.woff2"};',
        'const AppNavigation={Json:"application/json",Html:"text/html"};',
        'const ClientPages={Primary:"#fff",Secondary:"rgb(0, 0, 0)"};',
        'const Status={Admin:"/admin",Settings:"/settings"};',
        'const ROUTES={Admin:"/admin",Status:"active"};',
    ),
)
def test_semantic_object_and_token_catalog_lookalikes_remain_silent(
    source: str,
) -> None:
    findings, _context = _analyze(source)

    assert _routes(findings) == set()


def test_plain_semantic_object_uses_final_member_state() -> None:
    findings, _context = _analyze(
        """
        let Pages={Admin:"/stale",Settings:"/settings"};
        Pages.Admin="/final";
        delete Pages.Settings;
        """
    )

    assert _routes(findings) == {"/final"}


def test_plain_semantic_object_dynamic_write_abstains() -> None:
    findings, context = _analyze(
        """
        const Pages={Admin:"/admin",Settings:"/settings"};
        Pages[dynamicKey]="/dynamic";
        """
    )

    assert _routes(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    ("mutation", "expected"),
    (
        ('ROUTES.Admin="/final";', {"/stale", "/settings"}),
        ("delete ROUTES.Admin;", {"/stale", "/settings"}),
        (
            'Object.defineProperty(ROUTES,"Admin",{value:"/final"});',
            {"/stale", "/settings"},
        ),
        (
            'Reflect.set(ROUTES,"Admin","/final");',
            {"/stale", "/settings"},
        ),
        (
            'Reflect.deleteProperty(ROUTES,"Admin");',
            {"/stale", "/settings"},
        ),
    ),
)
def test_native_frozen_catalog_ignores_member_mutations(
    mutation: str,
    expected: set[str],
) -> None:
    findings, _context = _analyze(
        """
        const ROUTES=Object.freeze({
            Admin:"/stale",
            Settings:"/settings",
        });
        """
        + mutation
    )

    assert _routes(findings) == expected


def test_native_freeze_applied_after_compiled_enum_preserves_members() -> None:
    findings, _context = _analyze(
        """
        var Pages;
        (function(Pages) {
            Pages.Admin="/admin";
            Pages.Settings="/settings";
        })(Pages || (Pages={}));
        Object.freeze(Pages);
        Pages.Admin="/final";
        delete Pages.Settings;
        """
    )

    assert _routes(findings) == {"/admin", "/settings"}


def test_frozen_let_catalog_whole_binding_reassignment_replaces_state() -> None:
    findings, _context = _analyze(
        """
        let PATHS=Object.freeze({Admin:"/stale",Settings:"/stale-settings"});
        PATHS={Billing:"/billing",Reports:"/reports"};
        """
    )

    assert _routes(findings) == {"/billing", "/reports"}


def test_native_sealed_catalog_updates_existing_but_not_shape() -> None:
    findings, _context = _analyze(
        """
        const ROUTES=Object.seal({Admin:"/stale",Settings:"/settings"});
        ROUTES.Admin="/final";
        ROUTES.Billing="/billing";
        delete ROUTES.Settings;
        """
    )

    assert _routes(findings) == {"/final", "/settings"}


def test_frozen_scalar_catalog_remains_exact_after_unknown_escape() -> None:
    findings, _context = _analyze(
        """
        const PATHS=Object.freeze({Admin:"/admin",Settings:"/settings"});
        customize(PATHS);
        """
    )

    assert _routes(findings) == {"/admin", "/settings"}


@pytest.mark.parametrize(
    "source",
    (
        """
        Object.freeze=customFreeze;
        const Pages=Object.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        Reflect.set=customSet;
        const Pages={Admin:"/admin",Settings:"/settings"};
        Reflect.set(Pages,"Admin","/false-final");
        """,
        """
        function mutateFreeze(){Object.freeze=customFreeze}
        mutateFreeze();
        const Pages=Object.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        const Pages={Admin:"/admin",Settings:"/settings"};
        customize(Pages);
        """,
        """
        var Pages;
        (function(Pages) {
            Pages.Admin="/admin";
            Pages.Settings="/settings";
        })(Pages || (Pages={}));
        const alias=Pages;
        customize(alias);
        """,
        """
        const ROUTES={Admin:"/admin",Settings:"/settings"};
        registry.catalog=ROUTES;
        """,
    ),
    ids=(
        "mutated-freeze",
        "mutated-reflect-set",
        "invoked-helper-mutated-freeze",
        "plain-unknown-call",
        "compiled-alias-unknown-call",
        "unknown-store-escape",
    ),
)
def test_unverified_catalog_authority_or_escape_abstains(
    source: str,
) -> None:
    findings, context = _analyze(source)

    assert _routes(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


@pytest.mark.parametrize(
    "source",
    (
        """
        const Pages={Admin:"/admin",Settings:"/settings"};
        let alias=Pages;
        customize(alias);
        """,
        """
        const Pages={Admin:"/admin",Settings:"/settings"};
        let alias;
        alias=Pages;
        customize(alias);
        """,
    ),
    ids=("mutable-declaration-alias", "mutable-assignment-alias"),
)
def test_mutable_catalog_alias_escape_abstains(source: str) -> None:
    findings, context = _analyze(source)

    assert _routes(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_exact_mutator_calls_update_unfrozen_compiled_catalog() -> None:
    findings, _context = _analyze(
        """
        var Pages;
        (function(Pages) {
            Pages.Admin="/stale";
            Pages.Settings="/settings";
            Pages.Removed="/removed";
        })(Pages || (Pages={}));
        Object.defineProperty(Pages,"Admin",{value:"/final"});
        Reflect.set(Pages,"Billing","/billing");
        Reflect.deleteProperty(Pages,"Removed");
        """
    )

    assert _routes(findings) == {"/billing", "/final", "/settings"}


def test_stable_native_alias_applies_exact_catalog_mutation() -> None:
    findings, _context = _analyze(
        """
        const O=Object;
        const Pages={Admin:"/stale",Settings:"/settings"};
        O.defineProperty(Pages,"Admin",{value:"/final"});
        """
    )

    assert _routes(findings) == {"/final", "/settings"}


@pytest.mark.parametrize(
    ("source", "expected"),
    (
        (
            """
            const freeze=Object.freeze;
            Object.freeze=customFreeze;
            const Pages=freeze({Admin:"/admin",Settings:"/settings"});
            Pages.Admin="/false-final";
            delete Pages.Settings;
            """,
            {"/admin", "/settings"},
        ),
        (
            """
            const O=Object;
            const seal=O.seal;
            Object.seal=customSeal;
            const Pages=seal({Admin:"/stale",Settings:"/settings"});
            Pages.Admin="/final";
            Pages.Billing="/blocked";
            delete Pages.Settings;
            """,
            {"/final", "/settings"},
        ),
        (
            """
            const preventExtensions=Object.preventExtensions;
            Object.preventExtensions=customPreventExtensions;
            const Pages=preventExtensions({Admin:"/stale",Settings:"/settings"});
            Pages.Admin="/final";
            Pages.Billing="/blocked";
            delete Pages.Settings;
            """,
            {"/final"},
        ),
    ),
    ids=("captured-freeze", "captured-seal-via-root-alias", "captured-prevent-extensions"),
)
def test_pre_mutation_const_integrity_method_capture_retains_identity(
    source: str,
    expected: set[str],
) -> None:
    findings, _context = _analyze(source)

    assert _routes(findings) == expected


def test_const_native_root_capture_survives_later_global_rebinding() -> None:
    findings, _context = _analyze(
        """
        const O=Object;
        Object=customObject;
        const Pages=O.freeze({Admin:"/stale",Settings:"/settings"});
        Pages.Admin="/false-final";
        delete Pages.Settings;
        """
    )

    assert _routes(findings) == {"/settings", "/stale"}


@pytest.mark.parametrize(
    ("source", "expected"),
    (
        (
            """
            const {freeze}=Object;
            Object.freeze=customFreeze;
            const Pages=freeze({Admin:"/admin",Settings:"/settings"});
            Pages.Admin="/false-final";
            """,
            {"/admin", "/settings"},
        ),
        (
            """
            const {seal:lockShape}=Object;
            Object.seal=customSeal;
            const Pages=lockShape({Admin:"/stale",Settings:"/settings"});
            Pages.Admin="/final";
            Pages.Billing="/blocked";
            """,
            {"/final", "/settings"},
        ),
        (
            """
            const O=Object;
            const {preventExtensions:lockShape}=O;
            Object.preventExtensions=customPreventExtensions;
            const Pages=lockShape({Admin:"/stale",Settings:"/settings"});
            Pages.Admin="/final";
            Pages.Billing="/blocked";
            """,
            {"/final", "/settings"},
        ),
    ),
    ids=("destructured-freeze", "renamed-seal", "root-alias-prevent-extensions"),
)
def test_const_destructured_integrity_method_retains_capture_identity(
    source: str,
    expected: set[str],
) -> None:
    findings, _context = _analyze(source)

    assert _routes(findings) == expected


@pytest.mark.parametrize(
    "source",
    (
        """
        const freeze=Object.freeze;
        const lock=freeze;
        Object.freeze=customFreeze;
        const Pages=lock({Admin:"/admin",Settings:"/settings"});
        Pages.Admin="/false-final";
        """,
        """
        const freeze=Object.freeze;
        const lock=freeze;
        const finalLock=lock;
        Object.freeze=customFreeze;
        const Pages=finalLock({Admin:"/admin",Settings:"/settings"});
        delete Pages.Settings;
        """,
    ),
    ids=("two-hop", "three-hop"),
)
def test_const_integrity_method_alias_chain_retains_capture_identity(
    source: str,
) -> None:
    findings, _context = _analyze(source)

    assert _routes(findings) == {"/admin", "/settings"}


@pytest.mark.parametrize(
    "source",
    (
        """
        Object.freeze=customFreeze;
        const freeze=Object.freeze;
        const Pages=freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        let freeze=Object.freeze;
        const Pages=freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        function build(Object) {
            const freeze=Object.freeze;
            const Pages=freeze({Admin:"/admin",Settings:"/settings"});
            return Pages;
        }
        build(customObject);
        """,
        """
        Object=customObject;
        const O=Object;
        const Pages=O.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        let O=Object;
        const Pages=O.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        let O=Object;
        const P=O;
        const Pages=P.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        let freeze=Object.freeze;
        const lock=freeze;
        const Pages=lock({Admin:"/admin",Settings:"/settings"});
        """,
        """
        const freeze=Object.freeze;
        let lock=freeze;
        const Pages=lock({Admin:"/admin",Settings:"/settings"});
        """,
        """
        const O=Object;
        O.freeze=customFreeze;
        const Pages=O.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        const O=Object;
        customize(O);
        const Pages=O.freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        let {freeze}=Object;
        const Pages=freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        Object.freeze=customFreeze;
        const {freeze}=Object;
        const Pages=freeze({Admin:"/admin",Settings:"/settings"});
        """,
        """
        function build(Object) {
            const {freeze}=Object;
            const Pages=freeze({Admin:"/admin",Settings:"/settings"});
            return Pages;
        }
        build(customObject);
        """,
    ),
    ids=(
        "capture-after-mutation",
        "mutable-capture",
        "shadowed-object-capture",
        "root-capture-after-global-rebind",
        "mutable-root-capture",
        "mutable-root-alias-chain",
        "mutable-method-source-chain",
        "mutable-method-target-chain",
        "captured-root-member-mutation",
        "captured-root-escape",
        "mutable-destructured-capture",
        "destructure-after-member-mutation",
        "shadowed-object-destructure",
    ),
)
def test_unverified_integrity_method_capture_abstains_with_telemetry(
    source: str,
) -> None:
    findings, context = _analyze(source)

    assert _routes(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)


def test_non_extensible_catalog_updates_existing_and_allows_delete() -> None:
    findings, _context = _analyze(
        """
        const Pages=Object.preventExtensions({
            Admin:"/stale",
            Settings:"/settings",
        });
        Pages.Admin="/final";
        Pages.Billing="/blocked";
        Reflect.set(Pages,"Reports","/blocked-reflect");
        delete Pages.Settings;
        """
    )

    assert _routes(findings) == {"/final"}


@pytest.mark.parametrize(
    "mutation",
    (
        'Object.assign(Pages,{Billing:"/billing"});',
        'Object.defineProperty(Pages,"Billing",{value:"/billing"});',
        'Object.defineProperties(Pages,{Billing:{value:"/billing"}});',
    ),
    ids=("object-assign", "define-property", "define-properties"),
)
def test_non_extensible_throwing_addition_abstains(mutation: str) -> None:
    source = (
        'const Pages=Object.preventExtensions({Admin:"/admin",Settings:"/settings"});' + mutation
    )
    _assert_repeated_exact_route_inventory(
        source,
        [
            ("Pages", "Admin", "/admin", '"/admin"'),
            ("Pages", "Settings", "/settings", '"/settings"'),
        ],
    )


def test_direct_prevent_extensions_then_seal_and_freeze_strengthens_state() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/stale",Settings:"/settings"};
        Object.preventExtensions(Pages);
        Pages.Admin="/first";
        delete Pages.Settings;
        Pages.Settings="/blocked";
        Object.seal(Pages);
        Pages.Admin="/sealed";
        delete Pages.Admin;
        Object.freeze(Pages);
        Pages.Admin="/false-final";
        """
    )

    assert _routes(findings) == {"/sealed"}


@pytest.mark.parametrize(
    ("source", "expected"),
    (
        (
            'const Pages=Object.seal({Admin:"/stale",Settings:"/settings"});'
            'Object.assign(Pages,{Billing:"/billing",Admin:"/final"});',
            [
                ("Pages", "Admin", "/stale", '"/stale"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
        (
            'const Pages=Object.seal({Admin:"/stale",Settings:"/settings"});'
            'Object.assign(Pages,{Admin:"/final",Billing:"/billing"});',
            [
                ("Pages", "Admin", "/final", '"/final"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
        (
            'const Pages=Object.seal({Admin:"/stale",Settings:"/settings"});'
            "Object.defineProperties(Pages,"
            '{Billing:{value:"/billing"},Admin:{value:"/final"}});',
            [
                ("Pages", "Admin", "/stale", '"/stale"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
        (
            'const Pages=Object.seal({Admin:"/stale",Settings:"/settings"});'
            "Object.defineProperties(Pages,"
            '{Admin:{value:"/final"},Billing:{value:"/billing"}});',
            [
                ("Pages", "Admin", "/final", '"/final"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
    ),
    ids=(
        "assign-new-first",
        "assign-existing-first",
        "define-properties-new-first",
        "define-properties-existing-first",
    ),
)
def test_sealed_bulk_write_abrupt_completion_abstains(
    source: str,
    expected: list[tuple[str, str, str, str]],
) -> None:
    _assert_repeated_exact_route_inventory(source, expected)


def test_omitted_descriptor_attributes_preserve_existing_property_state() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/stale",Settings:"/settings"};
        Object.defineProperty(Pages,"Admin",{value:"/first"});
        Pages.Admin="/final";
        delete Pages.Admin;
        """
    )

    assert _routes(findings) == {"/settings"}


def test_explicit_locked_descriptor_blocks_later_write_and_delete() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/stale",Settings:"/settings"};
        Object.defineProperty(Pages,"Admin",{
            value:"/first",
            writable:false,
            configurable:false,
        });
        Pages.Admin="/final";
        delete Pages.Admin;
        """
    )

    assert _routes(findings) == {"/first", "/settings"}


def test_locked_descriptor_blocks_reflect_set_and_delete_property() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/stale",Settings:"/settings"};
        Object.defineProperty(Pages,"Admin",{
            value:"/first",
            writable:false,
            configurable:false,
        });
        Reflect.set(Pages,"Admin","/reflect-final");
        Reflect.deleteProperty(Pages,"Admin");
        """
    )

    assert _routes(findings) == {"/first", "/settings"}


def test_object_assign_to_non_writable_member_abstains() -> None:
    source = (
        'const Pages={Admin:"/stale",Settings:"/settings"};'
        'Object.defineProperty(Pages,"Admin",{value:"/first",writable:false});'
        'Object.assign(Pages,{Admin:"/false-final"});'
    )
    _assert_repeated_exact_route_inventory(
        source,
        [
            ("Pages", "Admin", "/first", '"/first"'),
            ("Pages", "Settings", "/settings", '"/settings"'),
        ],
    )


def test_new_data_descriptor_defaults_to_locked_state() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/admin",Settings:"/settings"};
        Object.defineProperty(Pages,"Billing",{value:"/billing"});
        Pages.Billing="/final";
        delete Pages.Billing;
        """
    )

    assert _routes(findings) == {"/admin", "/billing", "/settings"}


def test_explicit_writable_configurable_descriptor_allows_write_and_delete() -> None:
    findings, _context = _analyze(
        """
        const Pages={Admin:"/stale",Settings:"/settings"};
        Object.defineProperty(Pages,"Admin",{
            value:"/first",
            writable:true,
            configurable:true,
        });
        Pages.Admin="/final";
        delete Pages.Admin;
        """
    )

    assert _routes(findings) == {"/settings"}


@pytest.mark.parametrize(
    ("descriptor", "mode", "expected"),
    (
        (
            '{get(){return "/getter"},set(value){consume(value)}}',
            "exact",
            [
                ("Pages", "Admin", "/getter", '"/getter"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
        ('{value:"/first",writable:runtimeWritable}', "dynamic", None),
        ('{value:"/first",configurable:runtimeConfigurable}', "dynamic", None),
        (
            '{value:"/first",get(){return "/getter"}}',
            "abrupt",
            [
                ("Pages", "Admin", "/stale", '"/stale"'),
                ("Pages", "Settings", "/settings", '"/settings"'),
            ],
        ),
    ),
    ids=(
        "accessor",
        "unknown-writable",
        "unknown-configurable",
        "invalid-data-accessor-mix",
    ),
)
def test_accessor_or_unknown_descriptor_abstains(
    descriptor: str,
    mode: str,
    expected: list[tuple[str, str, str, str]] | None,
) -> None:
    source = (
        'const Pages={Admin:"/stale",Settings:"/settings"};'
        f'Object.defineProperty(Pages,"Admin",{descriptor});'
    )
    if mode in {"exact", "abrupt"}:
        assert expected is not None
        _assert_repeated_exact_route_inventory(source, expected)
        return

    _assert_repeated_dynamic_route_abstention(
        source,
        declaration_name="Pages",
        mutation_kind="object_define_property",
        private_values=["/first", "/getter"],
    )


@pytest.mark.parametrize(
    "mutation",
    (
        'Object.defineProperty(Pages,dynamicKey,{value:"/final"});',
        'Object.defineProperty(Pages,"Admin",unknownDescriptor);',
        'Reflect.set(Pages,dynamicKey,"/final");',
        'Reflect.set(Pages,"Admin",unknownValue);',
        "Reflect.deleteProperty(Pages,dynamicKey);",
    ),
)
def test_unresolved_mutator_calls_abstain_with_incompleteness(
    mutation: str,
) -> None:
    findings, context = _analyze(
        """
        var Pages;
        (function(Pages) {
            Pages.Admin="/stale";
            Pages.Settings="/settings";
        })(Pages || (Pages={}));
        """
        + mutation
    )

    assert _routes(findings) == set()
    assert "route_catalog_dynamic_mutation" in _incomplete_reasons(context)
