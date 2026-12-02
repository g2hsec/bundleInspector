"""Cross-rule, occurrence-bound entropy-secret suppression."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Collection

import pytest

import bundleInspector.rules.semantic_evidence as semantic_evidence
from bundleInspector.config import Config
from bundleInspector.core.semantic_sarg import (
    AnalyzerAuthoritySnapshot,
    AnalyzerCompletionState,
    AnalyzerSemanticClass,
    SargMaterialization,
    SargMaterializationStatus,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.parser.tree_sitter_backend import LanguageHint
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.semantic_evidence import semantic_secret_occurrence_decisions
from bundleInspector.storage.models import Category, Confidence, Finding, IntermediateRepresentation
from tests.fixtures.wpa_lane_support import authenticated

_ENDPOINT = "/api/admin-export"
_ENCODED_ENDPOINT = base64.b64encode(_ENDPOINT.encode("ascii")).decode("ascii")
_SECOND_ENDPOINT = "/api/billing-export"
_SECOND_ENCODED_ENDPOINT = base64.b64encode(_SECOND_ENDPOINT.encode("ascii")).decode("ascii")
_FLAG_KEY = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
_ENCODED_AWS_KEY = base64.b64encode(_AWS_KEY.encode("ascii")).decode("ascii")
_CREDENTIAL_QUERY_ENDPOINT = f"/api/export?access_token={_FLAG_KEY}"
_USERINFO_ENDPOINT = f"https://user:{_FLAG_KEY}@api.example.test/admin"
_CREDENTIAL_PATH_ENDPOINT = f"/api/hooks/{_FLAG_KEY}"
_WEBSOCKET_ENDPOINT = "wss://api.example.test/socket"
_ENCODED_WEBSOCKET_ENDPOINT = base64.b64encode(_WEBSOCKET_ENDPOINT.encode("ascii")).decode("ascii")
_CARRIER_A_ENDPOINT = "/api/alpha-export?mode=full"
_CARRIER_B_ENDPOINT = "/api/beta-export?mode=full"
_CARRIER_A_ENCODED = "L2FwaS9hbHBoYS1leHBvcnQ/bW9kZT1mdWxs"
_CARRIER_B_ENCODED = "L2FwaS9iZXRhLWV4cG9ydD9tb2RlPWZ1bGw="
_INVOKED_WRAPPER_RAW_USE = (
    f'const root="{_ENCODED_ENDPOINT}";'
    "function send(value){fetch(atob(value));globalThis.consumeRaw(value)}send(root);"
)
_EXECUTED_GETTER_CAPTURE = (
    f'const root="{_ENCODED_ENDPOINT}";'
    "const obj={get leak(){globalThis.consumeRaw(root);return 1}};"
    "fetch(atob(root));void obj.leak;"
)
_LATER_UNKNOWN_SPREAD_SOURCE = (
    "function decode(box){return atob(box[0])}"
    f'fetch(decode(["{_CARRIER_A_ENCODED}"],...globalThis.args));'
)


def _endpoint_partial_events(
    *reasons: str | tuple[str, int] | None,
) -> list[dict[str, object]]:
    return [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason[0] if isinstance(reason, tuple) else reason,
        "partial_results": True, "limit": reason[1] if isinstance(reason, tuple) else 0,
        "coverage_preserved": True,
    } for reason in reasons if reason is not None]


def _atob_authority_events() -> list[dict[str, object]]:
    return [{
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
        "partial_results": True, "limit": 256,
    }]


def _run(
    source: str,
    *,
    reverse_rule_order: bool = False,
    parsed_ast: dict[str, object] | None = None,
    ir_file_hash: str = "semantic-evidence-hash",
    context_file_hash: str = "semantic-evidence-hash",
) -> tuple[list[Finding], AnalysisContext, IntermediateRepresentation]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(
        parsed_ast if parsed_ast is not None else parsed.ast,
        "semantic-evidence.js",
        ir_file_hash,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    context = AnalysisContext(
        file_url="semantic-evidence.js",
        file_hash=context_file_hash,
        source_content=source,
    )
    return authenticated(engine.analyze(ir, context), context.source_content), context, ir


def _analyze(source: str, *, reverse_rule_order: bool = False) -> list[Finding]:
    return _run(source, reverse_rule_order=reverse_rule_order)[0]


def _raw_run(
    source: str,
) -> tuple[list[Finding], AnalysisContext, IntermediateRepresentation]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine._context_filter = None
    context = AnalysisContext(
        file_url="semantic-evidence.js",
        file_hash="semantic-evidence-hash",
        source_content=source,
    )
    return authenticated(engine.analyze(ir, context), context.source_content), context, ir


def _potential_secrets(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "potential_secret"
    ]


def _values(findings: list[Finding], value_type: str) -> list[str]:
    return [finding.extracted_value for finding in findings if finding.value_type == value_type]


def _endpoint_owner_contract(
    findings: list[Finding],
    *extracted_values: str,
) -> list[tuple[str, Category, str, int, int]]:
    selected_values = frozenset(extracted_values)
    return [
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
        )
        for finding in findings
        if finding.rule_id == "endpoint-detector"
        and (not selected_values or finding.extracted_value in selected_values)
    ]


def _trusted_route_authorities(
    findings: list[Finding],
) -> dict[int, semantic_evidence.TrustedRouteFindingAuthority]:
    authorities: dict[int, semantic_evidence.TrustedRouteFindingAuthority] = {}
    for finding in findings:
        authority = semantic_evidence.capture_trusted_route_finding_authority(finding)
        if authority is not None:
            authorities[id(finding)] = authority
    return authorities


def _ast_node_count(value: object) -> int:
    if isinstance(value, dict):
        current = 1 if isinstance(value.get("type"), str) else 0
        return current + sum(_ast_node_count(child) for child in value.values())
    if isinstance(value, list):
        return sum(_ast_node_count(child) for child in value)
    return 0


def _first_ast_node(value: object, node_type: str) -> dict[str, object]:
    if isinstance(value, dict):
        if value.get("type") == node_type:
            return value
        for child in value.values():
            try:
                return _first_ast_node(child, node_type)
            except LookupError:
                continue
    elif isinstance(value, list):
        for child in value:
            try:
                return _first_ast_node(child, node_type)
            except LookupError:
                continue
    raise LookupError(node_type)


def _semantic_analyzer_for_ast(
    source: str,
    ast: dict[str, object],
) -> tuple[semantic_evidence._SemanticEvidenceAnalyzer, dict[str, object]]:
    ir = build_ir(ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    return (
        semantic_evidence._SemanticEvidenceAnalyzer(
            findings=[],
            ir=ir,
            source_content=source,
            analysis_file_hash="semantic-evidence-hash",
            analysis_metadata=metadata,
        ),
        metadata,
    )


def _semantic_analyzer(
    source: str,
) -> tuple[semantic_evidence._SemanticEvidenceAnalyzer, dict[str, object]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    return (
        semantic_evidence._SemanticEvidenceAnalyzer(
            findings=[],
            ir=ir,
            source_content=source,
            analysis_file_hash="semantic-evidence-hash",
            analysis_metadata=metadata,
        ),
        metadata,
    )


def _utf16_ast(source: str) -> dict[str, object]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ast: dict[str, object] = copy.deepcopy(parsed.ast)
    ast.pop("_bundleinspector_source_coordinates", None)

    def to_utf16(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    def convert_ranges(value: object) -> None:
        if isinstance(value, dict):
            source_range = value.get("range")
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(type(offset) is int for offset in source_range)
            ):
                source_range[:] = [to_utf16(source_range[0]), to_utf16(source_range[1])]
            for key, child in value.items():
                if key != "loc":
                    convert_ranges(child)
        elif isinstance(value, list):
            for child in value:
                convert_ranges(child)

    convert_ranges(ast)
    attach_ast_source_coordinate_metadata(ast, source, "utf16_code_unit")
    return ast


@pytest.mark.parametrize(
    "source",
    [
        f'fetch(atob("{_ENCODED_ENDPOINT}"));',
        (f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'),
        f'const values=["{_ENCODED_ENDPOINT}"];fetch(atob(values[0]));',
        f'const values={{endpoint:"{_ENCODED_ENDPOINT}"}};fetch(atob(values.endpoint));',
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_native_atob_endpoint_transport_has_no_entropy_duplicate(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings = _analyze(source, reverse_rule_order=reverse_rule_order)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


def test_same_decoded_endpoint_elsewhere_does_not_suppress_unconsumed_occurrence() -> None:
    source = f'const unused="{_ENCODED_ENDPOINT}";fetch("{_ENDPOINT}");'
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1
    assert candidates[0].extracted_value == _ENCODED_ENDPOINT


def test_helper_suppresses_only_the_literal_that_actually_reaches_atob() -> None:
    source = (
        f'const actual="{_ENCODED_ENDPOINT}";\n'
        "function decode(unused){return atob(actual)}\n"
        f'fetch(decode("{_FLAG_KEY}"));'
    )
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1
    assert candidates[0].extracted_value == _FLAG_KEY


@pytest.mark.parametrize(
    "source",
    [
        (
            "function decode(value){return atob(value)}"
            f'fetch(decode("{base64.b64encode(_CREDENTIAL_QUERY_ENDPOINT.encode()).decode()}"));'
        ),
        (
            f'const values=["{base64.b64encode(_USERINFO_ENDPOINT.encode()).decode()}"];'
            "fetch(atob(values[0]));"
        ),
        (
            "const values={endpoint:"
            f'"{base64.b64encode(_CREDENTIAL_PATH_ENDPOINT.encode()).decode()}"'
            "};fetch(atob(values.endpoint));"
        ),
        (
            "const endpoint="
            f'"{base64.b64encode(_CREDENTIAL_QUERY_ENDPOINT.encode()).decode()}";'
            "function decode(value){return atob(value)}fetch(decode(endpoint));"
        ),
    ],
)
def test_credential_bearing_decoded_endpoint_retains_secret_signal(source: str) -> None:
    findings = _analyze(source)

    assert _values(findings, "api_endpoint")
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1


def test_benign_decoded_endpoint_query_remains_suppressible() -> None:
    endpoint = "/api/export?mode=full"
    encoded = base64.b64encode(endpoint.encode()).decode()
    source = f"function decode(value){{return atob(value)}}fetch(decode('{encoded}'));"
    findings = _analyze(source)

    assert endpoint in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "query_name",
    [
        "client_secret",
        "refresh_token",
        "id_token",
        "oauth_token",
        "authorization_code",
        "auth_code",
        "oauth_code",
        "jwt",
        "signature",
        "sig",
        "private_key",
        "sessionid",
        "cookie",
        "csrf",
        "xsrf",
    ],
)
def test_shared_credential_query_authority_retains_secret(
    query_name: str,
) -> None:
    endpoint = f"/api/callback?{query_name}={_FLAG_KEY}"
    encoded = base64.b64encode(endpoint.encode("ascii")).decode("ascii")
    source = f'function decode(value){{return atob(value)}}fetch(decode("{encoded}"));'
    findings = _analyze(source)

    # The decoded request keeps its original credential query value (raw-value retention);
    # the shared credential query authority still retains the encoded potential secret.
    assert _values(findings, "api_endpoint") == [endpoint]
    assert len(_potential_secrets(findings)) == 1


@pytest.mark.parametrize(
    "query_name",
    ["mode", "page_token", "paginationToken", "code"],
)
def test_ordinary_query_names_remain_suppressible(query_name: str) -> None:
    endpoint = f"/api/callback?{query_name}=full"
    encoded = base64.b64encode(endpoint.encode("ascii")).decode("ascii")
    source = f'function decode(value){{return atob(value)}}fetch(decode("{encoded}"));'
    findings = _analyze(source)

    assert _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize("name", ["Pages", "ROUTES", "AppNavigation"])
def test_route_enum_settings_value_is_not_a_flag_config_endpoint(name: str) -> None:
    source = (
        f'enum {name} {{Admin="/projection/routes/admin",Settings="/projection/routes/settings"}}'
    )
    findings = _analyze(source)

    assert _values(findings, "config_endpoint") == []


def test_non_route_endpoint_enum_retains_flag_config_classification() -> None:
    source = 'enum ConfigEndpoints {Settings="/api/settings",Flags="/api/flags"}'
    findings = _analyze(source)

    assert _endpoint_owner_contract(findings) == [
        ("endpoint-detector", Category.ENDPOINT, "/api/settings", 1, 31),
        ("endpoint-detector", Category.ENDPOINT, "/api/flags", 1, 53),
    ]
    assert _values(findings, "client_route") == []


def test_route_enum_config_candidate_reaches_context_authority() -> None:
    source = 'enum ROUTES {Admin="/projection/routes/admin",Settings="/settings"}'
    raw_findings, _, _ = _raw_run(source)

    assert [
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
        )
        for finding in raw_findings
        if finding.extracted_value == "/settings"
    ] == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 55),
        ("route-detector", Category.ENDPOINT, "/settings", 1, 55),
    ]
    assert [
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
        )
        for finding in _analyze(source)
        if finding.extracted_value == "/settings"
    ] == [("route-detector", Category.ENDPOINT, "/settings", 1, 55)]


@pytest.mark.parametrize(
    ("name", "invalid_value", "expected_suppressed"),
    [
        ("Pages", "//api/settings", set()),
        ("AppNavigation", "/assets/settings.js", set()),
        ("ROUTES", "//api/settings", {"/admin"}),
        ("app_route_paths", "/assets/settings.js", {"/admin"}),
        ("RouteMap", r"/settings\path", {"/admin"}),
    ],
)
def test_flag_route_enum_value_authority_matches_route_detector(
    name: str,
    invalid_value: str,
    expected_suppressed: set[str],
) -> None:
    source = f'enum {name} {{Admin="/admin",Settings={json.dumps(invalid_value)}}}'
    findings = _analyze(source)

    assert set(_values(findings, "client_route")) == expected_suppressed


def test_single_member_route_catalog_suppresses_only_emitted_route() -> None:
    source = 'enum ROUTES {Settings="/settings"}'

    findings = _analyze(source)
    assert "/settings" in _values(findings, "client_route")
    assert _values(findings, "config_endpoint") == []


@pytest.mark.parametrize("name", ["Pages", "ROUTES"])
def test_protocol_relative_enum_config_is_not_silently_suppressed(name: str) -> None:
    source = f'enum {name} {{Admin="/admin",Settings="//api/settings"}}'
    findings = _analyze(source)

    # Bare protocol-relative enum literals are outside EndpointDetector's emitted contract.
    assert _endpoint_owner_contract(findings, "//api/settings") == []
    assert "//api/settings" not in _values(findings, "client_route")
    if name == "ROUTES":
        assert "/admin" in _values(findings, "client_route")
    else:
        assert _values(findings, "client_route") == []


@pytest.mark.parametrize(
    "name",
    [
        "Pages",
        "AppPages",
        "client_navigation",
        "WebNavRoutes",
        "ROUTES",
        "app_route_paths",
        "RouteMap",
        "ConfigEndpoints",
        "PageConfig",
        "RoutesConfig",
        "NavigationConfig",
        "Router",
    ],
)
def test_flag_route_enum_name_authority_matches_route_detector(name: str) -> None:
    source = f'enum {name} {{Admin="/admin",Settings="/settings"}}'
    findings = _analyze(source)

    if "/settings" in _values(findings, "client_route"):
        assert _endpoint_owner_contract(findings, "/settings") == []
    else:
        assert _endpoint_owner_contract(findings, "/settings") == [
            (
                "endpoint-detector",
                Category.ENDPOINT,
                "/settings",
                1,
                source.index('"/settings"'),
            )
        ]


def test_compiled_route_enum_settings_value_is_not_a_flag_config_endpoint() -> None:
    source = (
        "var Pages;(function(Pages){"
        'Pages["Admin"]="/projection/compiled/admin";'
        'Pages["Settings"]="/projection/compiled/settings";'
        "})(Pages||(Pages={}));"
    )
    findings = _analyze(source)

    assert "/projection/compiled/settings" in _values(findings, "client_route")
    assert _values(findings, "config_endpoint") == []


def test_real_settings_fetch_remains_a_flag_config_endpoint() -> None:
    findings = _analyze('fetch("/api/settings");')

    assert [
        (
            finding.rule_id,
            finding.category,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
        )
        for finding in findings
        if finding.extracted_value == "/api/settings"
    ] == [("endpoint-detector", Category.ENDPOINT, "/api/settings", 1, 0)]


def test_static_composed_config_endpoint_replaces_direct_component() -> None:
    findings = _analyze(
        'const configPrefix="/api";const settingsEndpoint=configPrefix+"/settings";'
    )

    assert _endpoint_owner_contract(findings, "/api/settings", "/settings") == []


@pytest.mark.parametrize(
    "source",
    [
        'const ROUTES=["/catalog"+"/settings"];',
        'const prefix="/catalog";const ROUTES=[prefix+"/settings"];',
        "const ROUTES=[`/catalog/settings`];",
    ],
)
def test_static_composed_route_same_node_has_no_config_duplicate(source: str) -> None:
    findings = _analyze(source)

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _values(findings, "config_endpoint") == []


@pytest.mark.parametrize("catalog_name", ["CORPUS_ROUTES", "FROZEN_ROUTES"])
def test_static_composed_route_catalog_has_no_config_component_duplicate(
    catalog_name: str,
) -> None:
    source = (
        'let routePrefix="/catalog/snapshot/v1";'
        'routePrefix="/catalog/snapshot/v2";'
        f'const {catalog_name}=[routePrefix+"/admin",routePrefix+"/settings"];'
    )
    findings = _analyze(source)

    assert set(_values(findings, "client_route")) == {
        "/catalog/snapshot/v2/admin",
        "/catalog/snapshot/v2/settings",
    }
    assert _values(findings, "config_endpoint") == []


@pytest.mark.parametrize("route_quasi", ["/settings", r"/set\x74ings"])
def test_route_catalog_template_quasi_suppresses_only_route_component(
    route_quasi: str,
) -> None:
    source = (
        'let prefix="/catalog/v1";prefix="/catalog";'
        f"const ROUTES=[`${{prefix}}{route_quasi}`];"
        "fetch(`/settings${other}`);"
    )

    findings = _analyze(source)

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _endpoint_owner_contract(findings, "/settings${...}") == [
        (
            "endpoint-detector",
            Category.ENDPOINT,
            "/settings${...}",
            1,
            source.index("fetch"),
        )
    ]


def test_independent_settings_literal_remains_a_config_endpoint() -> None:
    findings = _analyze('const settingsEndpoint="/settings";')

    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 23)
    ]


def test_unresolved_dynamic_settings_composition_retains_component_signal() -> None:
    findings = _analyze('const prefix=getPrefix();const endpoint=prefix+"/settings";')

    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 47)
    ]


def test_same_line_route_and_independent_settings_literal_do_not_cross_suppress() -> None:
    findings = _analyze('const ROUTES=["/catalog/admin"];fetch("/settings");')

    assert "/catalog/admin" in _values(findings, "client_route")
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 32)
    ]


def test_direct_route_config_suppression_abstains_on_analysis_hash_mismatch() -> None:
    source = 'const ROUTES=["/settings","/admin"];'

    findings, context, _ = _run(
        source,
        context_file_hash="mismatched-analysis-hash",
    )

    assert set(_values(findings, "client_route")) == {"/settings", "/admin"}
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 14)
    ]
    assert (
        sum(
            event.get("reason") == "file_hash_mismatch"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


@pytest.mark.parametrize(
    ("authority", "reason"),
    [
        ("partial", "partial_ast_authority"),
        ("invalid_structure", "coordinate_ast_structure_invalid"),
    ],
)
def test_direct_route_config_suppression_abstains_on_invalid_ast_authority(
    authority: str,
    reason: str,
) -> None:
    source = 'const ROUTES=["/settings","/admin"];'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if authority == "partial":
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            source,
            "unicode_code_point",
        )
    else:
        pending: list[object] = [parsed.ast]
        settings_node: dict[str, object] | None = None
        while pending:
            value = pending.pop()
            if isinstance(value, dict):
                if value.get("type") == "Literal" and value.get("value") == "/settings":
                    settings_node = value
                    break
                pending.extend(value.values())
            elif isinstance(value, list):
                pending.extend(value)
        assert settings_node is not None
        node_range = settings_node.get("range")
        assert isinstance(node_range, list)
        settings_node["range"] = [node_range[0], node_range[0]]

    findings, context, _ = _run(source, parsed_ast=parsed.ast)

    assert set(_values(findings, "client_route")) == {"/settings", "/admin"}
    assert _endpoint_owner_contract(findings, "/settings") == (
        [("endpoint-detector", Category.ENDPOINT, "/settings", 1, 14)]
        if authority == "partial"
        else []
    )
    assert (
        sum(
            event.get("reason") == reason
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


@pytest.mark.parametrize("authority", ["hash_mismatch", "partial"])
def test_typescript_route_enum_config_suppression_requires_semantic_authority(
    authority: str,
) -> None:
    source = 'enum ROUTES {Settings="/settings",Admin="/admin"}'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    context_hash = "semantic-evidence-hash"
    expected_reason = "file_hash_mismatch"
    if authority == "partial":
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            source,
            "unicode_code_point",
        )
        expected_reason = "partial_ast_authority"
    else:
        context_hash = "mismatched-analysis-hash"

    findings, context, _ = _run(
        source,
        parsed_ast=parsed.ast,
        context_file_hash=context_hash,
    )

    assert set(_values(findings, "client_route")) == {"/settings", "/admin"}
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 22)
    ]
    assert (
        sum(
            event.get("reason") == expected_reason
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_tsx_security_projection_retains_route_config_semantic_authority() -> None:
    source = (
        "const input: string = location.hash;"
        "const view=<div dangerouslySetInnerHTML={{__html: input}}/>;"
        'enum Pages {Settings="/catalog/pages/settings",Admin="/catalog/pages/admin"}'
    )
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.success
    assert not parsed.partial
    assert parsed.parser_used == "tree-sitter-tsx"
    assert parsed.ast is not None

    jsx = _first_ast_node(parsed.ast, "JSXElement")
    projections = jsx.get("securityProjections")
    opening_element = jsx.get("openingElement")
    assert isinstance(projections, list)
    assert len(projections) == 1
    assert isinstance(projections[0], dict)
    assert isinstance(opening_element, dict)
    attributes = opening_element.get("attributes")
    assert isinstance(attributes, list)
    assert len(attributes) == 1
    assert isinstance(attributes[0], dict)
    attribute_value = attributes[0].get("value")
    assert isinstance(attribute_value, dict)
    expression = attribute_value.get("expression")
    assert isinstance(expression, dict)
    properties = expression.get("properties")
    assert isinstance(properties, list)
    assert len(properties) == 1
    assert isinstance(properties[0], dict)
    assert projections[0].get("right") is properties[0].get("value")

    ir = build_ir(parsed.ast, "semantic-evidence.tsx", "semantic-evidence-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(
        file_url="semantic-evidence.tsx",
        file_hash="semantic-evidence-hash",
        source_content=source,
    )
    findings = authenticated(engine.analyze(ir, context), context.source_content)

    assert set(_values(findings, "client_route")) == {
        "/catalog/pages/settings",
        "/catalog/pages/admin",
    }
    assert _values(findings, "config_endpoint") == []
    assert not any(
        event.get("reason") == "coordinate_ast_structure_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_forged_same_occurrence_route_finding_cannot_suppress_config() -> None:
    source = 'fetch("/settings");'
    findings, context, ir = _raw_run(source)
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 0)
    ]
    endpoint_owner = next(
        finding
        for finding in findings
        if finding.rule_id == "endpoint-detector"
        and finding.extracted_value == "/settings"
    )
    forged_route = copy.deepcopy(endpoint_owner)
    forged_route.id = "forged-route-finding"
    forged_route.rule_id = "route-detector"
    forged_route.category = Category.ENDPOINT
    forged_route.value_type = "client_route"
    forged_route.metadata = {
        "kind": "route_catalog",
        "resolution_status": "static",
        "raw_path": "/settings",
    }
    findings.append(forged_route)

    filtered = ContextFilter().filter_findings(
        findings,
        ir=ir,
        source_content=source,
        file_url="semantic-evidence.js",
        analysis_metadata=context.metadata,
        analysis_file_hash=context.file_hash,
    )

    assert _endpoint_owner_contract(filtered, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 0)
    ]


def test_mutated_real_route_finding_loses_suppression_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = 'let prefix="/catalog/v1";prefix="/catalog";const ROUTES=[prefix+"/settings"];'
    original_filter = ContextFilter.filter_findings

    def mutate_route_before_filter(
        context_filter: ContextFilter,
        findings: list[Finding],
        *args: object,
        **kwargs: object,
    ) -> list[Finding]:
        route = next(finding for finding in findings if finding.value_type == "client_route")
        route.extracted_value = "/forged/settings"
        route.metadata["raw_path"] = "/forged/settings"
        return original_filter(context_filter, findings, *args, **kwargs)

    monkeypatch.setattr(
        ContextFilter,
        "filter_findings",
        mutate_route_before_filter,
    )

    findings = _analyze(source)

    assert _values(findings, "client_route") == ["/forged/settings"]
    assert _endpoint_owner_contract(findings, "/settings") == []


def test_route_catalog_sequence_side_effect_does_not_authorize_component_suppression() -> None:
    findings = _analyze('const ROUTES=[(fetch("/settings"),"/catalog/settings")];')

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 15)
    ]


def test_route_catalog_conditional_test_does_not_authorize_component_suppression() -> None:
    findings = _analyze(
        'const ROUTES=[("/settings"?true:false)?"/catalog/settings":"/catalog/settings"];'
    )

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 15)
    ]


def test_route_catalog_equal_branch_test_literal_is_not_a_contributor() -> None:
    findings = _analyze('const ROUTES=["/settings"?"/catalog/settings":"/catalog/settings"];')

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 14)
    ]


def test_route_catalog_equal_direct_branches_are_contributors() -> None:
    findings = _analyze('const ROUTES=[condition?"/catalog/settings":"/catalog/settings"];')

    assert _values(findings, "client_route") == ["/catalog/settings"]
    assert _values(findings, "config_endpoint") == []


@pytest.mark.parametrize(
    "conditional",
    [
        'true?"/catalog/settings":"/settings"',
        'false?"/settings":"/catalog/settings"',
    ],
)
def test_route_catalog_literal_condition_suppresses_only_selected_branch(
    conditional: str,
) -> None:
    source = f"const ROUTES=[{conditional}];"
    findings, context, ir = _raw_run(source)
    endpoint_template = next(
        finding
        for finding in _raw_run('const endpoint="/settings";')[0]
        if finding.rule_id == "endpoint-detector"
        and finding.extracted_value == "/settings"
    )
    endpoint_findings: list[Finding] = []
    # ContextFilter needs explicit owner-shaped candidates here: EndpointDetector correctly
    # flow-eliminates these conditional literals before the aggregate filter runs.
    for index, value in enumerate(("/catalog/settings", "/settings")):
        endpoint_finding = copy.deepcopy(endpoint_template)
        endpoint_finding.id = f"synthetic-conditional-endpoint-{index}-{conditional}"
        endpoint_finding.rule_id = "endpoint-detector"
        endpoint_finding.category = Category.ENDPOINT
        endpoint_finding.value_type = "api_path"
        endpoint_finding.extracted_value = value
        endpoint_finding.evidence.line = 1
        endpoint_finding.evidence.column = source.index(json.dumps(value))
        endpoint_finding.evidence.ast_node_type = "Literal"
        endpoint_finding.metadata = {}
        endpoint_findings.append(endpoint_finding)
        findings.append(endpoint_finding)
    assert _endpoint_owner_contract(
        findings,
        "/catalog/settings",
        "/settings",
    ) == [
        (
            "endpoint-detector",
            Category.ENDPOINT,
            "/catalog/settings",
            1,
            source.index('"/catalog/settings"'),
        ),
        (
            "endpoint-detector",
            Category.ENDPOINT,
            "/settings",
            1,
            source.index('"/settings"'),
        ),
    ]
    conditional_node = _first_ast_node(ir.raw_ast, "ConditionalExpression")
    location = (conditional_node.get("loc") or {}).get("start")
    assert isinstance(location, dict)
    route_finding = copy.deepcopy(endpoint_findings[0])
    route_finding.id = f"conditional-route-{conditional}"
    route_finding.rule_id = "route-detector"
    route_finding.category = Category.ENDPOINT
    route_finding.value_type = "client_route"
    route_finding.extracted_value = "/catalog/settings"
    route_finding.evidence.line = location["line"]
    route_finding.evidence.column = location["column"]
    route_finding.evidence.ast_node_type = "ConditionalExpression"
    route_finding.metadata = {
        "kind": "route_catalog",
        "resolution_status": "static",
        "raw_path": "/catalog/settings",
    }
    findings.append(route_finding)

    filtered = ContextFilter().filter_findings(
        findings,
        ir=ir,
        source_content=source,
        file_url="semantic-evidence.js",
        analysis_metadata=context.metadata,
        analysis_file_hash=context.file_hash,
        trusted_route_finding_authorities=_trusted_route_authorities(findings),
    )

    assert _values(filtered, "client_route") == ["/catalog/settings"]
    assert _endpoint_owner_contract(filtered, "/catalog/settings", "/settings") == [
        (
            "endpoint-detector",
            Category.ENDPOINT,
            "/settings",
            1,
            source.index('"/settings"'),
        )
    ]


def test_route_catalog_same_source_key_collision_abstains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'let prefix="/catalog/v1";prefix="/catalog";'
        'const ROUTES=[prefix+"/settings",prefix+"/admin"];'
    )
    endpoint_template = next(
        finding
        for finding in _raw_run('const endpoint="/settings";')[0]
        if finding.rule_id == "endpoint-detector"
        and finding.extracted_value == "/settings"
    )
    original_filter = ContextFilter.filter_findings

    def inject_endpoint_owner(
        context_filter: ContextFilter,
        findings: list[Finding],
        *args: object,
        **kwargs: object,
    ) -> list[Finding]:
        endpoint_finding = copy.deepcopy(endpoint_template)
        endpoint_finding.id = "synthetic-collision-endpoint"
        endpoint_finding.rule_id = "endpoint-detector"
        endpoint_finding.category = Category.ENDPOINT
        endpoint_finding.value_type = "api_path"
        endpoint_finding.extracted_value = "/settings"
        endpoint_finding.evidence.line = 1
        endpoint_finding.evidence.column = source.index('"/settings"')
        endpoint_finding.evidence.ast_node_type = "Literal"
        endpoint_finding.metadata = {}
        findings.append(endpoint_finding)
        return original_filter(context_filter, findings, *args, **kwargs)

    # The real detector excludes this authenticated static suffix before ContextFilter; inject
    # one owner-shaped candidate so this test remains an abstention/collision unit contract.
    monkeypatch.setattr(ContextFilter, "filter_findings", inject_endpoint_owner)
    original_location = semantic_evidence._SemanticEvidenceAnalyzer._node_location
    collision_location: tuple[int, int] | None = None

    def collide_binary_locations(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
        node: dict[str, object],
    ) -> tuple[int, int] | None:
        nonlocal collision_location
        location = original_location(node)
        if node.get("type") != "BinaryExpression":
            return location
        if collision_location is None:
            collision_location = location
        return collision_location

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "_node_location",
        collide_binary_locations,
    )

    findings, context, _ = _run(source)

    assert set(_values(findings, "client_route")) == {
        "/catalog/admin",
        "/catalog/settings",
    }
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 64)
    ]
    assert (
        sum(
            event.get("reason") == "route_component_ambiguous"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


@pytest.mark.parametrize(
    ("authority", "reason"),
    [
        ("partial", "partial_ast_authority"),
        ("invalid_structure", "coordinate_ast_structure_invalid"),
    ],
)
def test_route_component_suppression_abstains_on_invalid_ast_authority(
    authority: str,
    reason: str,
) -> None:
    source = 'let prefix="/catalog/v1";prefix="/catalog/v2";const ROUTES=[prefix+"/settings"];'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if authority == "partial":
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            source,
            "unicode_code_point",
        )
    else:
        binary = _first_ast_node(parsed.ast, "BinaryExpression")
        node_range = binary.get("range")
        assert isinstance(node_range, list)
        binary["range"] = [node_range[0], node_range[0]]

    findings, context, _ = _run(source, parsed_ast=parsed.ast)

    assert _values(findings, "client_route") == ["/catalog/v2/settings"]
    assert _endpoint_owner_contract(findings, "/settings") == []
    assert (
        sum(
            event.get("reason") == reason
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_route_component_suppression_abstains_on_analysis_hash_mismatch() -> None:
    source = 'let prefix="/catalog/v1";prefix="/catalog/v2";const ROUTES=[prefix+"/settings"];'

    findings, context, _ = _run(
        source,
        context_file_hash="mismatched-analysis-hash",
    )

    assert _values(findings, "client_route") == ["/catalog/v2/settings"]
    # Unauthenticated route evidence must not erase the independent literal.
    assert _endpoint_owner_contract(findings, "/settings") == [
        ("endpoint-detector", Category.ENDPOINT, "/settings", 1, 67),
    ]
    assert (
        sum(
            event.get("reason") == "file_hash_mismatch"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_context_filter_shares_one_semantic_prepare_across_route_and_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'let prefix="/catalog/v1";prefix="/catalog/v2";'
        'const ROUTES=[prefix+"/settings"];'
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
    )
    findings, context, ir = _raw_run(source)
    original_prepare = semantic_evidence._SemanticEvidenceAnalyzer.prepare
    prepare_calls = 0

    def counted_prepare(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> bool:
        nonlocal prepare_calls
        prepare_calls += 1
        return original_prepare(analyzer)

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "prepare",
        counted_prepare,
    )

    filtered = ContextFilter().filter_findings(
        findings,
        ir=ir,
        source_content=source,
        file_url="semantic-evidence.js",
        analysis_metadata=context.metadata,
        analysis_file_hash=context.file_hash,
        trusted_route_finding_authorities=_trusted_route_authorities(findings),
    )

    assert prepare_calls == 1
    assert _values(filtered, "config_endpoint") == []
    assert _potential_secrets(filtered) == []


def test_aggregate_relation_exhaustion_discards_route_and_secret_decisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'let prefix="/catalog/v1";prefix="/catalog/v2";'
        'const ROUTES=[prefix+"/settings"];'
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
    )
    original_collect = semantic_evidence._SemanticEvidenceAnalyzer._collect_endpoint_evidence

    def collect_then_exhaust(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> None:
        original_collect(analyzer)
        analyzer._relation_work = semantic_evidence.MAX_SEMANTIC_RELATION_WORK
        assert not analyzer._spend_relation_work()

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "_collect_endpoint_evidence",
        collect_then_exhaust,
    )

    findings, context, _ = _run(source)

    assert _endpoint_owner_contract(findings, "/settings") == []
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]
    assert (
        sum(
            event.get("reason") == "semantic_relation_work_cap"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_configcat_factory_key_is_not_a_flag_but_verified_read_key_is() -> None:
    findings = _analyze(
        'import * as configcat from "configcat-js";'
        'const client=configcat.getClient("synthetic-sdk-key");'
        'client.getValue("real-configcat-flag",false);'
    )

    assert "synthetic-sdk-key" not in _values(findings, "flag_sdk")
    assert _values(findings, "flag_sdk") == ["real-configcat-flag"]


@pytest.mark.parametrize(
    "source",
    [
        (
            "function decode(value,atob){return atob(value)}"
            f'fetch(decode("{_ENCODED_ENDPOINT}",customDecode));'
        ),
        (
            "const NativeAtob=atob;atob=customDecode;"
            "function decode(value){return atob(value)}"
            f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        ),
        (
            f'const values=["{_ENCODED_ENDPOINT}"];'
            'values[0]="bm90LWFuLWVuZHBvaW50";fetch(atob(values[0]));'
        ),
        (
            f'const values={{endpoint:"{_ENCODED_ENDPOINT}"}};'
            'values.endpoint="bm90LWFuLWVuZHBvaW50";fetch(atob(values.endpoint));'
        ),
    ],
)
def test_shadowed_mutated_or_stale_atob_paths_do_not_suppress(source: str) -> None:
    assert _potential_secrets(_analyze(source))


@pytest.mark.parametrize(
    "source",
    [
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import {SplitFactory} from "@splitsoftware/splitio";'
            "const client=SplitFactory().client();"
            f'client.getTreatment("{_FLAG_KEY}");'
        ),
        (
            'import * as configcat from "configcat-js";'
            'const client=configcat.getClient("sdk-key");'
            f'client.getValue("{_FLAG_KEY}",false);'
        ),
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_verified_sdk_flag_read_has_no_entropy_duplicate(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings = _analyze(source, reverse_rule_order=reverse_rule_order)

    assert _FLAG_KEY in _values(findings, "flag_sdk")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "fetch(atob(values.first));fetch(atob(values.second));"
        ),
        (
            f'const values=["{_ENCODED_ENDPOINT}","{_SECOND_ENCODED_ENDPOINT}"];'
            "fetch(atob(values[0]));fetch(atob(values[1]));"
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));fetch(atob(alias2.second));"
        ),
    ],
    ids=["object-distinct-members", "array-distinct-indices", "stable-alias-chain"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_repeated_native_atob_aggregate_transports_preserve_all_endpoints(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings = _analyze(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == [_ENDPOINT, _SECOND_ENDPOINT]
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_atob_member_alias_shadow_uses_authenticated_literal_occurrence(
    reverse_rule_order: bool,
) -> None:
    source = (
        f'const outer={{endpoint:"{_ENCODED_ENDPOINT}"}};const alias=outer;'
        "{"
        f'const outer={{endpoint:"{_SECOND_ENCODED_ENDPOINT}"}};'
        "fetch(atob(alias.endpoint));globalThis.consumeRaw(outer.endpoint);"
        "}"
    )
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _SECOND_ENCODED_ENDPOINT
    ]
    assert len(analysis.atob_candidates) == 1
    candidate = analysis.atob_candidates[0]
    literal_start = source.index(f'"{_ENCODED_ENDPOINT}"')
    literal_end = literal_start + len(_ENCODED_ENDPOINT) + 2
    assert candidate.decoded_value == _ENDPOINT
    assert candidate.encoded_value == _ENCODED_ENDPOINT
    assert (candidate.source_start, candidate.source_end) == (literal_start, literal_end)
    assert candidate.literal_keys == frozenset({(1, literal_start, _ENCODED_ENDPOINT)})
    assert candidate.source_file_hash == ir.file_hash
    assert context.metadata.get("analysis_incomplete", []) == _endpoint_partial_events(
        'ambient_property_read_unresolved',
    )


@pytest.mark.parametrize(
    "source",
    [
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            f'LDClient.initialize("client-id").variation("{_FLAG_KEY}",false);'
        ),
        (
            'import {SplitFactory} from "@splitsoftware/splitio";'
            f'SplitFactory().client().getTreatment("{_FLAG_KEY}");'
        ),
        (
            'import * as configcat from "configcat-js";'
            f'configcat.getClient("sdk-key").getValue("{_FLAG_KEY}",false);'
        ),
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_verified_sdk_direct_factory_read_has_no_entropy_duplicate(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings = _analyze(source, reverse_rule_order=reverse_rule_order)

    assert _FLAG_KEY in _values(findings, "flag_sdk")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize("read", ["numberVariation", "jsonVariation"])
def test_launchdarkly_v4_typed_read_has_no_entropy_duplicate(read: str) -> None:
    source = (
        'import {createClient} from "@launchdarkly/js-client-sdk";'
        'const client=createClient("client-id",context);'
        f'client.{read}("{_FLAG_KEY}",0);'
    )
    findings = _analyze(source)

    assert _FLAG_KEY in _values(findings, "flag_sdk")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            f'analytics.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            "function run(LDClient){"
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false)'
            "}"
        ),
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'let client=LDClient.initialize("client-id");client=other;'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.initialize("client-id");client.variation=custom;'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.fake().initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.fake.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
    ],
)
def test_unverified_sdk_lookalikes_do_not_suppress(source: str) -> None:
    findings = _analyze(source)
    candidates = _potential_secrets(findings)

    assert len(candidates) == 1
    assert candidates[0].extracted_value == _FLAG_KEY
    assert _values(findings, "flag_sdk") == []


@pytest.mark.parametrize(
    "mutation",
    [
        "delete client.variation;",
        "function mutate(){client.variation=custom}mutate();",
        "function replace(){client=other}replace();",
        'Object.defineProperty(client,"variation",{value:custom});',
        "const alias=client;alias.variation=custom;",
        "customize(client);",
    ],
)
def test_mutated_or_escaped_sdk_client_never_authorizes_suppression(
    mutation: str,
) -> None:
    declaration = (
        'let client=LDClient.initialize("client-id");'
        if "client=other" in mutation
        else 'const client=LDClient.initialize("client-id");'
    )
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        f"{declaration}{mutation}"
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1
    assert candidates[0].extracted_value == _FLAG_KEY


@pytest.mark.parametrize(
    "mutation",
    [
        "LDClient.initialize=custom;",
        'Object.defineProperty(LDClient,"initialize",{value:custom});',
        "const sdk=LDClient;sdk.initialize=custom;",
        "customize(LDClient);",
    ],
)
def test_mutated_or_escaped_sdk_factory_never_authorizes_suppression(
    mutation: str,
) -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        f"{mutation}"
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1
    assert candidates[0].extracted_value == _FLAG_KEY


@pytest.mark.parametrize(
    "store",
    [
        "registry.client=client;",
        "const alias=client;registry.client=alias;",
    ],
)
def test_unknown_sdk_client_member_store_invalidates_authority(store: str) -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        f"{store}"
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [_FLAG_KEY]


def test_local_inert_sdk_client_container_retains_authority() -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        "const clients=[client];"
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)

    assert _FLAG_KEY in _values(findings, "flag_sdk")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            "const factory=LDClient.initialize;"
            'const client=factory("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            'import {createClient} from "@launchdarkly/js-client-sdk";'
            "const factory=createClient;"
            'const client=factory("client-id",context);'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
    ],
)
def test_immutable_direct_sdk_factory_alias_retains_authority(source: str) -> None:
    findings = _analyze(source)

    assert _FLAG_KEY in _values(findings, "flag_sdk")
    assert _potential_secrets(findings) == []


def test_sdk_helper_return_factory_remains_explicitly_fail_closed() -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'function makeClient(){return LDClient.initialize("client-id")}'
        "const client=makeClient();"
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [_FLAG_KEY]


def test_only_the_exact_sdk_consumed_literal_occurrence_is_suppressed() -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        f'const unused="{_FLAG_KEY}";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )
    candidates = _potential_secrets(_analyze(source))

    assert len(candidates) == 1
    assert candidates[0].evidence.column == source.index(f'"{_FLAG_KEY}"')


@pytest.mark.parametrize(
    "read",
    [
        "client.variation",
        "client.getValue",
    ],
)
def test_verified_sdk_read_suppresses_only_argument_zero(read: str) -> None:
    if read.endswith("variation"):
        setup = (
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.initialize("client-id");'
        )
    else:
        setup = (
            'import * as configcat from "configcat-js";const client=configcat.getClient("sdk-key");'
        )
    source = f'{setup}{read}(\n"{_FLAG_KEY}",\n"{_FLAG_KEY}"\n);'
    candidates = _potential_secrets(_analyze(source))

    assert len(candidates) == 1
    assert candidates[0].evidence.line == 3


def test_explicit_secret_context_and_provider_findings_are_never_suppressed() -> None:
    source = (
        "function decode(value){return atob(value)}\n"
        f'const apiKey="{_ENCODED_ENDPOINT}";fetch(decode(apiKey));\n'
        f'const genericSecret="{_ENCODED_ENDPOINT}";fetch(decode(genericSecret));\n'
        f'const provider=atob("{_ENCODED_AWS_KEY}");'
    )
    findings = _analyze(source)

    secret_types = {
        finding.value_type for finding in findings if finding.category is Category.SECRET
    }
    assert "potential_secret" in secret_types
    assert "generic_secret" in secret_types
    assert "aws_access_key" in secret_types


def test_semantic_suppression_adds_no_raw_or_reconstructable_metadata() -> None:
    source = (
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )
    findings = _analyze(source)
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in findings],
        sort_keys=True,
    )

    assert "semantic_evidence" not in serialized
    assert "decoded_value" not in serialized


@pytest.mark.parametrize("language_hint", [None, "javascript"])
def test_astral_unicode_prefix_preserves_exact_occurrence_coordinates(
    language_hint: LanguageHint | None,
) -> None:
    source = (
        'const astral="😀";'
        + ("class Structural{field=1}" if language_hint else "")
        + "function decode(value){return atob(value)}"
        + f'fetch(decode("{_ENCODED_ENDPOINT}"));'
    )
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if language_hint:
        assert parsed.parser_used == "tree-sitter-javascript"

    findings, _, _ = _run(source, parsed_ast=parsed.ast)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    ("prefix", "suffix"),
    [
        ("\n\t", ""),
        ("/* leading banner */\n", ""),
        ("// leading banner\n", ""),
        ("", "\n\t"),
        ("", "/* trailing banner */\n"),
        ("", "// trailing banner\n"),
        ("/* astral \U0001f600 */\n", "\u2003\n"),
        ("\ufeff", ""),
        ("", "\ufeff"),
        ("/* leading */\ufeff", ""),
        ("", "/* trailing */\ufeff"),
        ("<!-- leading html\n", ""),
        ("--> leading html\n", ""),
        ("  --> leading html\n", ""),
        ("", "<!-- trailing html"),
        ("", "\n<!-- trailing html"),
        ("", "\n--> trailing html"),
        ("", "\n  --> trailing html"),
    ],
)
def test_parser_owned_program_trivia_range_retains_semantic_authority(
    prefix: str,
    suffix: str,
) -> None:
    source = (
        prefix
        + "function decode(value){return atob(value)}"
        + f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        + suffix
    )
    findings, context, _ = _run(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []
    assert not any(
        event.get("reason") == "coordinate_program_range_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    "whitespace",
    ["\t", "\v", "\f", " ", "\n", "\r", "\u00a0", "\u2003", "\u2028", "\u2029", "\u3000"],
)
def test_exact_ecmascript_edge_whitespace_retains_authority(whitespace: str) -> None:
    source = f'{whitespace}const value = "safe";{whitespace}'
    analyzer, metadata = _semantic_analyzer(source)

    assert analyzer.prepare()
    assert metadata == {}


@pytest.mark.parametrize("prefix", ["#!/usr/bin/env node\n", " \n#!/usr/bin/env node\n"])
def test_parser_owned_hashbang_program_retains_semantic_authority(prefix: str) -> None:
    source = (
        prefix
        + "function decode(value){return atob(value)}"
        + f'fetch(decode("{_ENCODED_ENDPOINT}"));'
    )
    findings, context, _ = _run(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []
    assert not any(
        event.get("reason") == "coordinate_program_range_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize("source", ["", " \n\t", "/* comment only */\n", "// comment only"])
def test_empty_or_trivia_only_program_retains_coordinate_authority(source: str) -> None:
    analyzer, metadata = _semantic_analyzer(source)

    assert analyzer.prepare()
    assert metadata == {}


def test_utf16_program_trivia_range_retains_semantic_authority() -> None:
    source = '/* astral \U0001f600 */\nconst value = "safe";\n'
    ast = _utf16_ast(source)
    ir = build_ir(ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert analyzer.prepare()
    assert analyzer.coordinate_space == "utf16_code_unit"
    assert analyzer.coordinate_length == len(source.encode("utf-16-le")) // 2
    assert metadata == {}


@pytest.mark.parametrize(
    "tamper",
    [
        "unicode_code_point_length",
        "utf16_code_unit_length",
        "coordinate_unit_length",
        "program_range",
        "root_range",
        "nontrivia_prefix",
        "nontrivia_suffix",
    ],
)
def test_tampered_program_coordinate_authority_fails_closed(tamper: str) -> None:
    source = '/* astral \U0001f600 */\nconst value = "safe";\n'
    ast = _utf16_ast(source)
    coordinates = ast["_bundleinspector_source_coordinates"]
    assert isinstance(coordinates, dict)
    if tamper == "program_range":
        coordinates["program_range"] = [0, coordinates["coordinate_unit_length"]]
    elif tamper == "root_range":
        source_range = ast["range"]
        assert isinstance(source_range, list)
        source_range[1] = int(coordinates["coordinate_unit_length"]) + 1
    elif tamper == "nontrivia_prefix":
        source = "x" + source[1:]
    elif tamper == "nontrivia_suffix":
        source = source[:-1] + "x"
    else:
        coordinates[tamper] = int(coordinates[tamper]) + 1
    ir = build_ir(ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert not analyzer.prepare()
    assert metadata.get("analysis_incomplete")


@pytest.mark.parametrize("coordinate_space", ["unicode_code_point", "utf16_code_unit"])
@pytest.mark.parametrize("edge", ["before", "after"])
def test_child_range_outside_program_interval_fails_closed(
    coordinate_space: str,
    edge: str,
) -> None:
    source = '/* astral \U0001f600 lead */ const value = "safe"; /* astral \U0001f600 tail */'
    if coordinate_space == "utf16_code_unit":
        ast = _utf16_ast(source)
    else:
        parsed = parse_js(source)
        assert parsed.ast is not None
        ast = parsed.ast
    analyzer, metadata = _semantic_analyzer_for_ast(source, ast)
    program_range = ast["range"]
    coordinates = ast["_bundleinspector_source_coordinates"]
    literal = _first_ast_node(ast, "Literal")
    assert isinstance(program_range, list)
    assert isinstance(coordinates, dict)
    if edge == "before":
        assert int(program_range[0]) > 1
        literal["range"] = [0, 1]
    else:
        coordinate_length = int(coordinates["coordinate_unit_length"])
        assert int(program_range[1]) + 1 < coordinate_length
        literal["range"] = [int(program_range[1]) + 1, coordinate_length]

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


def test_child_range_outside_direct_parent_fails_closed() -> None:
    source = 'const value = wrap("safe");'
    parsed = parse_js(source)
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    call = _first_ast_node(parsed.ast, "CallExpression")
    literal = _first_ast_node(parsed.ast, "Literal")
    call_range = call["range"]
    assert isinstance(call_range, list)
    assert int(call_range[0]) >= 2
    literal["range"] = [int(call_range[0]) - 2, int(call_range[0]) - 1]

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


@pytest.mark.parametrize("tamper", ["missing", "zero", "reversed", "boolean"])
def test_invalid_non_program_node_range_fails_closed(tamper: str) -> None:
    source = 'const value = "safe";'
    parsed = parse_js(source)
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    literal = _first_ast_node(parsed.ast, "Literal")
    source_range = literal["range"]
    assert isinstance(source_range, list)
    if tamper == "missing":
        literal.pop("range")
    elif tamper == "zero":
        literal["range"] = [source_range[0], source_range[0]]
    elif tamper == "reversed":
        literal["range"] = [source_range[1], source_range[0]]
    else:
        literal["range"] = [True, source_range[1]]

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


def test_non_program_root_type_fails_closed() -> None:
    source = 'const value = "safe";'
    parsed = parse_js(source)
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    assert analyzer.root is not None
    analyzer.root["type"] = "BlockStatement"

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


def test_repeated_typed_ast_node_identity_fails_closed() -> None:
    source = 'const value = wrap("safe");'
    parsed = parse_js(source)
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    call = _first_ast_node(parsed.ast, "CallExpression")
    literal = _first_ast_node(parsed.ast, "Literal")
    arguments = call["arguments"]
    assert isinstance(arguments, list)
    arguments.append(literal)

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


def test_security_projection_key_on_non_jsx_node_does_not_bypass_identity_check() -> None:
    source = 'const value = wrap("safe");'
    parsed = parse_js(source)
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    call = _first_ast_node(parsed.ast, "CallExpression")
    literal = _first_ast_node(parsed.ast, "Literal")
    call["securityProjections"] = [literal]

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


def test_other_jsx_projection_key_does_not_bypass_identity_check() -> None:
    source = (
        "const input: string = location.hash;"
        "const view=<div dangerouslySetInnerHTML={{__html: input}}/>;"
    )
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.ast is not None
    analyzer, metadata = _semantic_analyzer_for_ast(source, parsed.ast)
    jsx = _first_ast_node(parsed.ast, "JSXElement")
    projections = jsx.get("securityProjections")
    assert isinstance(projections, list)
    assert len(projections) == 1
    assert isinstance(projections[0], dict)
    projected_source_node = projections[0].get("right")
    assert isinstance(projected_source_node, dict)
    jsx["ordinaryDuplicate"] = [projected_source_node]

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "coordinate_ast_structure_invalid",
            "partial_results": True,
        }
    ]


@pytest.mark.parametrize("coordinate_space", ["unicode_code_point", "utf16_code_unit"])
def test_program_boundary_touching_children_retain_authority(coordinate_space: str) -> None:
    source = '/* astral \U0001f600 lead */ value("safe"); /* astral \U0001f600 tail */'
    if coordinate_space == "utf16_code_unit":
        ast = _utf16_ast(source)
    else:
        parsed = parse_js(source)
        assert parsed.ast is not None
        ast = parsed.ast
    statement = _first_ast_node(ast, "ExpressionStatement")
    assert statement["range"] == ast["range"]
    analyzer, metadata = _semantic_analyzer_for_ast(source, ast)

    assert analyzer.prepare()
    assert metadata == {}


@pytest.mark.parametrize("character", ["\x1c", "\x1d", "\x1e", "\x1f", "\x85"])
@pytest.mark.parametrize("edge", ["prefix", "suffix"])
def test_python_only_whitespace_cannot_gain_coordinate_authority(
    character: str,
    edge: str,
) -> None:
    source = '\nconst value = "safe";\n'
    ast = parse_js(source).ast
    assert ast is not None
    tampered_source = character + source[1:] if edge == "prefix" else source[:-1] + character
    ir = build_ir(ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=tampered_source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert not analyzer.prepare()
    assert metadata.get("analysis_incomplete")


@pytest.mark.parametrize(
    ("source", "tampered_source"),
    [
        ('const value = "safe";/*tail*/', 'const value = "safe";-->tail '),
        ('const value = "safe"; /*tail*/', 'const value = "safe"; -->tail '),
        ('//header\nconst value = "safe";', '<!-fake \nconst value = "safe";'),
        ('//header\nconst value = "safe";', '-> fake \nconst value = "safe";'),
    ],
)
def test_html_comment_lookalike_or_midline_close_cannot_gain_authority(
    source: str,
    tampered_source: str,
) -> None:
    assert len(source) == len(tampered_source)
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=tampered_source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert not analyzer.prepare()
    assert metadata.get("analysis_incomplete")


def test_recovered_partial_ast_cannot_prepare_semantic_authority() -> None:
    source = (
        "const broken = ;\n"
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.partial
    assert parsed.ast is not None
    assert parsed.ast.get("partial") is True
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    assert ir.partial
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "partial_ast_authority",
            "partial_results": True,
        }
    ]


@pytest.mark.parametrize("marker", ["ir", "root"])
def test_independent_partial_marker_cannot_prepare_semantic_authority(
    marker: str,
) -> None:
    source = 'const value = "safe";'
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    if marker == "ir":
        ir.partial = True
    else:
        assert isinstance(ir.raw_ast, dict)
        ir.raw_ast["partial"] = True
    metadata: dict[str, object] = {}
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert not analyzer.prepare()
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "partial_ast_authority",
            "partial_results": True,
        }
    ]


@pytest.mark.parametrize("semantic_kind", ["endpoint", "sdk"])
def test_partial_rule_engine_retains_secret_and_grants_no_semantic_authority(
    semantic_kind: str,
) -> None:
    if semantic_kind == "endpoint":
        source = (
            "const broken = ;\n"
            "function decode(value){return atob(value)}"
            f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        )
        forbidden_type = "flag_sdk"
        retained_secret = _ENCODED_ENDPOINT
    else:
        source = (
            "const broken = ;\n"
            'import * as LDClient from "launchdarkly-js-client-sdk";'
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        )
        forbidden_type = "flag_sdk"
        retained_secret = _FLAG_KEY
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(
        file_url="semantic-evidence.js",
        file_hash="semantic-evidence-hash",
        source_content=source,
    )

    findings = authenticated(engine.analyze(ir, context), context.source_content)

    # The partial AST grants no semantic authority. Its recovered fragment (here the complete
    # import/initialize/read statements after the broken line) is replayed as a program of its own
    # under the explicit `partial_parse` assumption (FIX-RX2, P4), so an SDK flag read may only
    # appear as such a replayed finding - never from the partial AST's own authority.
    replayed_flags = [finding for finding in findings if finding.value_type == forbidden_type]
    assert all(
        "partial-parse" in finding.tags
        and finding.metadata.get("analysis_assumptions") == ["partial_parse"]
        for finding in replayed_flags
    )
    assert [finding.extracted_value for finding in replayed_flags] == (
        [_FLAG_KEY] if semantic_kind == "sdk" else []
    )
    assert retained_secret in [finding.extracted_value for finding in _potential_secrets(findings)]
    if semantic_kind == "endpoint":
        assert _ENDPOINT not in _values(findings, "api_endpoint")
    assert (
        sum(
            event.get("reason") == "partial_ast_authority"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_cross_file_hash_mismatch_fails_closed_with_bounded_telemetry() -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'
    findings, context, _ = _run(
        source,
        ir_file_hash="ir-hash",
        context_file_hash="different-context-hash",
    )

    assert _potential_secrets(findings)
    events = context.metadata.get("analysis_incomplete", [])
    assert any(
        event.get("component") == "public_config_detector"
        and event.get("phase") == "static_atob_authority"
        and event.get("reason") == "file_hash_mismatch"
        for event in events
    )


@pytest.mark.parametrize(
    "source",
    [
        (f'function send(value){{fetch(atob(value))}}send("{_ENCODED_ENDPOINT}");'),
        (f'const send=(value)=>fetch(atob(value));send("{_ENCODED_ENDPOINT}");'),
        (f'function send(value){{fetch(atob(value))}}const run=send;run("{_ENCODED_ENDPOINT}");'),
        (f'const nativeAtob=atob;function send(value){{axios.get(nativeAtob(value))}}'
         f'send("{_ENCODED_ENDPOINT}");'),
    ],
)
def test_single_unconditional_sink_wrapper_projects_exact_argument(source: str) -> None:
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    ("source", "value_type", "expected_value"),
    [
        (
            "function send(value){"
            "function inner(item){fetch(atob(item))}"
            "inner(value)"
            "}"
            f'send("{_ENCODED_ENDPOINT}");',
            "api_endpoint",
            _ENDPOINT,
        ),
        (
            "function inner(item){fetch(atob(item))}"
            "function send(value){inner(value)}"
            f'send("{_ENCODED_ENDPOINT}");',
            "api_endpoint",
            _ENDPOINT,
        ),
        (
            "function connect(value){"
            "function inner(item){new WebSocket(atob(item))}"
            "inner(value)"
            "}"
            f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}");',
            "websocket_url",
            _WEBSOCKET_ENDPOINT,
        ),
        (
            "function inner(item){new WebSocket(atob(item))}"
            "function connect(value){inner(value)}"
            f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}");',
            "websocket_url",
            _WEBSOCKET_ENDPOINT,
        ),
    ],
)
def test_two_level_inverse_wrapper_projects_exact_argument(
    source: str,
    value_type: str,
    expected_value: str,
) -> None:
    findings = _analyze(source)

    assert expected_value in _values(findings, value_type)
    assert _potential_secrets(findings) == []


def test_two_level_inverse_wrapper_distinct_calls_are_context_qualified() -> None:
    source = (
        "function inner(item){fetch(atob(item))}"
        "function send(value){inner(value)}"
        f'send("{_ENCODED_ENDPOINT}");'
        f'send("{_SECOND_ENCODED_ENDPOINT}");'
    )
    findings, context, _ = _run(source)

    assert set(_values(findings, "api_endpoint")) >= {_ENDPOINT, _SECOND_ENDPOINT}
    assert _potential_secrets(findings) == []
    assert not any(
        event.get("reason") == "call_context_ambiguous"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    "invocation",
    [
        f'if(ready)send("{_ENCODED_ENDPOINT}");',
    ],
)
def test_two_level_unproven_wrapper_context_retains_entropy(invocation: str) -> None:
    source = (
        f"function inner(item){{fetch(atob(item))}}function send(value){{inner(value)}}{invocation}"
    )

    assert [finding.extracted_value for finding in _potential_secrets(_analyze(source))] == [
        _ENCODED_ENDPOINT
    ]


def test_two_level_known_optional_wrapper_executes_exactly() -> None:
    source = (
        "function inner(item){fetch(atob(item))}"
        "function send(value){inner(value)}"
        f'send?.("{_ENCODED_ENDPOINT}");'
    )
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


def test_two_level_parameter_depth_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "function inner(item){fetch(atob(item))}"
        "function send(value){inner(value)}"
        f'send("{_ENCODED_ENDPOINT}");'
    )

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_CALL_DEPTH", 1)
    assert _potential_secrets(_analyze(source)) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_CALL_DEPTH", 0)
    rejected, context, _ = _run(source)
    assert [finding.extracted_value for finding in _potential_secrets(rejected)] == [
        _ENCODED_ENDPOINT
    ]
    assert any(
        event.get("reason") == "direct_call_depth_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_two_level_post_return_wrapper_retains_entropy_without_endpoint() -> None:
    source = (
        "function inner(item){return;fetch(atob(item))}"
        "function send(value){inner(value)}"
        f'send("{_ENCODED_ENDPOINT}");'
    )
    findings = _analyze(source)

    assert _ENDPOINT not in _values(findings, "api_endpoint")
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]


@pytest.mark.parametrize(
    "source",
    [
        (
            "function decode(value){return atob(value)}"
            f'new WebSocket(decode("{_ENCODED_WEBSOCKET_ENDPOINT}"));'
        ),
        (
            "function connect(value){return new WebSocket(atob(value))}"
            f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}");'
        ),
        (
            "const connect=(value)=>new WebSocket(atob(value));"
            f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}");'
        ),
        (
            "function connect(value){return new WebSocket(atob(value))}"
            f'const open=connect;open("{_ENCODED_WEBSOCKET_ENDPOINT}");'
        ),
    ],
)
def test_websocket_helper_transport_has_no_entropy_duplicate(source: str) -> None:
    findings = _analyze(source)

    assert _WEBSOCKET_ENDPOINT in _values(findings, "websocket_url")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "source",
    [
        (f'function send(value){{fetch(atob(value))}}const unused="{_ENCODED_ENDPOINT}";'),
        (f'function send(value){{fetch(atob(value))}}if(ready)send("{_ENCODED_ENDPOINT}");'),
    ],
)
def test_unproven_sink_wrapper_context_retains_entropy_occurrence(source: str) -> None:
    assert _potential_secrets(_analyze(source))


@pytest.mark.parametrize(
    "invocation",
    [
        f'send("{_ENCODED_ENDPOINT}",false);',
        f'send?.("{_ENCODED_ENDPOINT}");',
    ],
    ids=["benign-extra-argument", "known-optional-call"],
)
def test_proven_sink_wrapper_call_forms_suppress_exact_occurrence(
    invocation: str,
) -> None:
    source = f"function send(value){{fetch(atob(value))}}{invocation}"
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []


@pytest.mark.parametrize(
    "invocation",
    [
        f'send("{_ENCODED_ENDPOINT}",(window.atob=value=>value));',
        f'try{{send("{_ENCODED_ENDPOINT}",(()=>{{throw 0}})())}}catch(error){{}}',
        f'send("{_ENCODED_ENDPOINT}",globalThis.runtimeEffect());',
    ],
    ids=[
        "extra-argument-mutates-atob",
        "extra-argument-throws",
        "extra-argument-unknown-effect",
    ],
)
def test_effectful_extra_argument_cannot_authorize_wrapper_transform(
    invocation: str,
) -> None:
    source = f"function send(value){{fetch(atob(value))}}{invocation}"
    findings = _analyze(source)

    assert _ENDPOINT not in _values(findings, "api_endpoint")
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]


def test_one_literal_used_by_transformed_and_untransformed_paths_retains_entropy() -> None:
    source = (
        f'const token="{_ENCODED_ENDPOINT}";'
        "function send(value){fetch(atob(value))}"
        "send(token);globalThis.consumeRaw(token);"
    )
    findings = _analyze(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]


@pytest.mark.parametrize(
    ("transport", "independent_raw_use"),
    [
        ("fetch(atob(value));", False),
        ("fetch(atob(value));globalThis.consumeRaw(value);", True),
        (
            "function decode(input){return atob(input)}fetch(decode(value));",
            False,
        ),
        (
            "function decode(input){return atob(input)}"
            "fetch(decode(value));globalThis.consumeRaw(value);",
            True,
        ),
    ],
    ids=[
        "direct-atob-only",
        "direct-independent-raw-use",
        "helper-atob-only",
        "helper-independent-raw-use",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_neutral_literal_suppression_requires_transform_only_use(
    transport: str,
    independent_raw_use: bool,
    reverse_rule_order: bool,
) -> None:
    source = f'const value="{_ENCODED_ENDPOINT}";{transport}'
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == (
        [_ENCODED_ENDPOINT] if independent_raw_use else []
    )
    assert not any(
        event.get("reason") == "occurrence_provenance_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    ('source', 'expected_endpoints', 'expected_potentials', 'expected_events'),
    [
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;fetch(atob(alias));',
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;'
            "fetch(atob(alias));globalThis.consumeRaw(root);",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;'
            "fetch(atob(alias));globalThis.consumeRaw(alias);",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;'
            "fetch(atob(alias));fetch(atob(alias));",
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            _INVOKED_WRAPPER_RAW_USE,
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "function leak(){return root}globalThis.consumeRaw(leak());",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));globalThis.saved=root;',
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";globalThis.saved=root;fetch(atob(root));',
            (),
            (_ENCODED_ENDPOINT,),
            _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;'
            "globalThis.saved=alias;fetch(atob(alias));",
            (),
            (_ENCODED_ENDPOINT,),
            _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "globalThis.consumeRaw(`prefix:${root}`);",
            (_ENDPOINT,),
            (f"prefix:{_ENCODED_ENDPOINT}",),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));globalThis.consumeRaw(...[root]);',
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),  # Native spread passes the primitive value, not its temporary array.
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const leak=()=>globalThis.consumeRaw(root);leak();",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const leak=()=>globalThis.consumeRaw(root);",
            (_ENDPOINT,),
            (),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const alias=root;'
            "const alias2=alias;fetch(atob(alias));fetch(atob(alias2));",
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "if(globalThis.ready)globalThis.consumeRaw(root);",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "if(false)globalThis.consumeRaw(root);",
            (_ENDPOINT,),
            (),
            [],
        ),
    ],
    ids=[
        "primitive-const-alias-transform-only",
        "root-raw-after-transform",
        "alias-raw-after-transform",
        "repeated-transform-reads",
        "invoked-wrapper-internal-raw-use",
        "raw-return",
        "global-store",
        "root-global-store-before-transform",
        "alias-global-store-before-transform",
        "template-composed-potential",
        "spread-raw-use",
        "invoked-closure",
        "non-invoked-closure-control",
        "repeated-alias-transform-only",
        "conditional-raw-use",
        "constant-false-raw-control",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_scalar_alias_suppression_requires_all_reachable_uses_to_be_transforms(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == list(expected_endpoints)
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == list(
        expected_potentials
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ('source', 'expected_endpoints', 'expected_potentials', 'expected_events'),
    [
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));fetch(atob(alias2.second));",
            (_ENDPOINT, _SECOND_ENDPOINT),
            (),
            [],
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));fetch(atob(alias2.second));"
            "globalThis.consumeRaw(alias2.first);",
            (_ENDPOINT, _SECOND_ENDPOINT),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));globalThis.consumeRaw(alias2.second);",
            (_ENDPOINT,),
            (_SECOND_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));fetch(atob(alias2.second));"
            "globalThis.consumeRaw(alias2);",
            (_ENDPOINT, _SECOND_ENDPOINT),
            (_ENCODED_ENDPOINT, _SECOND_ENCODED_ENDPOINT),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}",'
            f'second:"{_SECOND_ENCODED_ENDPOINT}"}};'
            "const alias=values;const alias2=alias;"
            "fetch(atob(alias2.first));fetch(atob(alias2.second));"
            "globalThis.consumeRaw(alias2[globalThis.key]);",
            (_ENDPOINT, _SECOND_ENDPOINT),
            (_ENCODED_ENDPOINT, _SECOND_ENCODED_ENDPOINT),
            _endpoint_partial_events('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
        ),
    ],
    ids=[
        "alias2-transform-only-control",
        "alias2-same-member-raw",
        "distinct-member-raw-noninterference",
        "whole-object-raw",
        "dynamic-member-raw",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_aggregate_alias_suppression_tracks_exact_member_raw_uses(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == list(expected_endpoints)
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == list(
        expected_potentials
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_alias_transform_suppression_fails_closed_on_relation_work_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
    reverse_rule_order: bool,
) -> None:
    source = f'const root="{_ENCODED_ENDPOINT}";const alias=root;fetch(atob(alias));'
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 0)

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]
    assert context.metadata.get("analysis_incomplete", []) == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "semantic_relation_work_cap",
            "partial_results": True,
            "limit": 0,
        }
    ]


@pytest.mark.parametrize(
    ('source', 'expected_events'),
    [
        (
            (
            "function dec(v,e){return atob(v)}"
            f'const root="{_ENCODED_ENDPOINT}";'
            "fetch(dec(root,globalThis.saved=root));",
            _atob_authority_events() + _endpoint_partial_events(
                'ambient_property_write_unresolved', 'escaped_callback_graph_unresolved',
                'implicit_coercion_unresolved',
            ),
        )
        ),
        (
            (
            "function send(v){"
            "fetch(atob(v));globalThis.consumeRaw(arguments[0])"
            f'}}send("{_ENCODED_ENDPOINT}");',
            _endpoint_partial_events('ambient_property_read_unresolved', 'exposed_callable_capture_unresolved'),
        )
        ),
        (
            (
            _EXECUTED_GETTER_CAPTURE,
            _endpoint_partial_events('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
        )
        ),
        (
            (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const leak=()=>globalThis.consumeRaw(root);globalThis.register(leak);",
            _endpoint_partial_events('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved'),
        )
        ),
    ],
    ids=[
        "extra-argument-global-store",
        "active-sloppy-arguments-alias",
        "executed-getter-capture",
        "escaped-callback",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_adversarial_raw_carrier_retains_encoded_occurrence(
    source: str,
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    # The helper acquires atob after the ambient setter; fetch is already acquired.
    target = "${dynamic}" if "globalThis.saved=root" in source else _ENDPOINT
    assert _values(findings, "api_endpoint") == [target]
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize("reverse_rule_order", [False, True])
@pytest.mark.parametrize("source", [
    _INVOKED_WRAPPER_RAW_USE.replace("function send(value){", "function send(value){'use strict';"),
    _EXECUTED_GETTER_CAPTURE.replace("get leak(){", "get leak(){'use strict';"),
], ids=["strict-wrapper", "strict-getter"])
def test_strict_raw_carrier_preserves_exact_suppression_without_reflective_partial(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [_ENCODED_ENDPOINT]
    assert context.metadata.get("analysis_incomplete", []) == _endpoint_partial_events(
        'ambient_property_read_unresolved',
    )


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_direct_eval_adversarial_raw_carrier_preserves_public_limit_event(
    reverse_rule_order: bool,
) -> None:
    source = (
        f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));eval("globalThis.consumeRaw(root)");'
    )

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert _values(findings, "api_endpoint") == [_ENDPOINT]
    assert [finding.extracted_value for finding in _potential_secrets(findings)] == [
        _ENCODED_ENDPOINT
    ]
    assert context.metadata.get("analysis_incomplete", []) == [
        {
            "component": "public_config_detector",
            "rule_id": "public-config-detector",
            "phase": "static_eval_scope",
            "reason": "static_atob_origin_ambiguous",
            "partial_results": True,
            "limit": 256,
        }
    ]


def _assert_eafn_exact_semantic_multisets(
    findings: list[Finding],
    *,
    endpoints: tuple[str, ...],
    potentials: tuple[str, ...],
) -> None:
    assert sorted(_values(findings, "api_endpoint")) == sorted(endpoints)
    assert sorted(finding.extracted_value for finding in _potential_secrets(findings)) == sorted(
        potentials
    )


def _assert_eafn_public_provenance(
    candidate: Finding,
    source: str,
    *,
    span_signature: tuple[tuple[str, str], ...],
) -> None:
    provenance = candidate.metadata.get("decoded_source_provenance")
    assert isinstance(provenance, dict)
    assert set(provenance) == {
        "version",
        "coordinate_space",
        "file_hash",
        "value_start",
        "value_end",
        "source_spans",
    }
    assert provenance["version"] == 1
    assert provenance["coordinate_space"] == "unicode_code_point"
    assert provenance["file_hash"] == "semantic-evidence-hash"
    assert provenance["value_start"] == 0
    assert provenance["value_end"] == len(_ENCODED_ENDPOINT)
    spans = provenance["source_spans"]
    assert isinstance(spans, list)
    assert len(spans) == len(span_signature)
    cursor = 0
    for span, (expected_kind, expected_mode) in zip(
        spans,
        span_signature,
        strict=True,
    ):
        assert isinstance(span, dict)
        assert set(span) == {
            "value_start",
            "value_end",
            "source_start",
            "source_end",
            "kind",
            "mode",
        }
        assert span["value_start"] == cursor
        assert isinstance(span["value_end"], int)
        assert cursor < span["value_end"] <= len(_ENCODED_ENDPOINT)
        assert isinstance(span["source_start"], int)
        assert isinstance(span["source_end"], int)
        assert 0 <= span["source_start"] < span["source_end"] <= len(source)
        assert span["kind"] == expected_kind
        assert span["mode"] == expected_mode
        cursor = span["value_end"]
    assert cursor == len(_ENCODED_ENDPOINT)


def _assert_eafn_private_events(events: object, source: str) -> None:
    assert isinstance(events, list)
    serialized = json.dumps(events, sort_keys=True)
    for sensitive_value in (source, _ENCODED_ENDPOINT, _ENDPOINT):
        assert sensitive_value not in serialized
    for private_key in (
        "source_start",
        "source_end",
        "source_spans",
        "subject_sha256",
    ):
        assert f'"{private_key}"' not in serialized


@pytest.mark.parametrize(
    ('source', 'expected_potentials', 'expected_events'),
    [
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root,0));',
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root,globalThis.saved=root));',
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob((0,root)));',
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob((globalThis.saved=root,root)));',
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch((0,globalThis).atob(root));',
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";'
            "fetch((globalThis.saved=root,globalThis).atob(root));",
            (_ENCODED_ENDPOINT,),
            _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved', 'implicit_coercion_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root),{{method:"GET"}});',
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root),(globalThis.saved=root));',
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
    ],
    ids=[
        "native-extra-benign",
        "native-extra-raw",
        "argument-sequence-transform-only",
        "argument-sequence-raw",
        "callee-sequence-transform-only",
        "callee-sequence-raw",
        "fetch-extra-benign",
        "fetch-extra-raw",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_sequence_authority(
    source: str,
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        # The decoder property is acquired after the sequence-prefix setter.
        endpoints=("${dynamic}" if "saved=root,globalThis" in source else _ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ('source', 'expected_endpoints', 'expected_potentials', 'expected_events'),
    [
        (
            f'const root="{_ENCODED_ENDPOINT}";class C{{static endpoint=fetch(atob(root))}}',
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "class C{static leak=globalThis.consumeRaw(root)}",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";class C{{static{{fetch(atob(root))}}}}',
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "class C{static{globalThis.consumeRaw(root)}}",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";class C{{[fetch(atob(root))](){{}}}}',
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "class C{[globalThis.consumeRaw(root)](){}}",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const run=(value=fetch(atob(root)))=>{{}};run();',
            (_ENDPOINT,),
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const run=(value=globalThis.consumeRaw(root))=>{};run();",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";const run=(value=fetch(atob(root)))=>{{}};run(1);',
            (),
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const run=(value=globalThis.consumeRaw(root))=>{};run(1);",
            (_ENDPOINT,),
            (),
            [],
        ),
    ],
    ids=[
        "class-static-field-transform-only",
        "class-static-field-raw",
        "class-static-block-transform-only",
        "class-static-block-raw",
        "class-computed-key-transform-only",
        "class-computed-key-raw",
        "default-active-transform-only",
        "default-active-raw",
        "default-inactive-transform-control",
        "default-inactive-raw-control",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_activation_authority(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ('source', 'authority_kind', 'expected_potentials', 'expected_events'),
    [
        (
            f'var root="{_ENCODED_ENDPOINT}";fetch(atob(root));',
            "script",
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));',
            "script",
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "function leak(){globalThis.consumeRaw(root)}",
            "script",
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";function send(){{fetch(atob(root))}}send();',
            "script",
            (),
            [],
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "export const leak=()=>globalThis.consumeRaw(root);",
            "export",
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "export const decode=()=>atob(root);",
            "export",
            (),
            [],
        ),
    ],
    ids=[
        "script-var-global-escape",
        "script-lexical-transform-control",
        "script-top-function-raw-escape",
        "script-top-function-transform-only",
        "exported-closure-raw-escape",
        "exported-closure-transform-only",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_script_and_export_escape_authority(
    source: str,
    authority_kind: str,
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)

    assert isinstance(ir.raw_ast, dict)
    if authority_kind == "script":
        assert ir.raw_ast.get("sourceType") == "script"
    else:
        assert any(
            isinstance(statement, dict) and statement.get("type") == "ExportNamedDeclaration"
            for statement in ir.raw_ast.get("body") or []
        )
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ("source", "span_signature"),
    [
        (
            f'fetch(atob("{_ENCODED_ENDPOINT}"));',
            (("identity", "string"),),
        ),
        (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));',
            (("identity", "string"),),
        ),
        (
            f'fetch(atob("\\x4c{_ENCODED_ENDPOINT[1:]}"));',
            (("escape", "string"), ("identity", "string")),
        ),
        (
            f"fetch(atob(`{_ENCODED_ENDPOINT}`));",
            (("identity", "template"),),
        ),
        (
            f"const root=`{_ENCODED_ENDPOINT}`;fetch(atob(root));",
            (("identity", "template"),),
        ),
        (
            f"fetch(atob(`\\x4c{_ENCODED_ENDPOINT[1:]}`));",
            (("escape", "template"), ("identity", "template")),
        ),
    ],
    ids=[
        "direct-string-origin",
        "bound-string-origin",
        "escaped-string-origin",
        "direct-template-origin",
        "bound-template-origin",
        "escaped-template-origin",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_origin_mode_authority(
    source: str,
    span_signature: tuple[tuple[str, str], ...],
    reverse_rule_order: bool,
) -> None:
    raw_findings, raw_context, _ = _raw_run(source)
    _assert_eafn_exact_semantic_multisets(
        raw_findings,
        endpoints=(_ENDPOINT,),
        potentials=(_ENCODED_ENDPOINT,),
    )
    candidates = _potential_secrets(raw_findings)
    assert len(candidates) == 1
    _assert_eafn_public_provenance(
        candidates[0],
        source,
        span_signature=span_signature,
    )
    assert raw_context.metadata.get("analysis_incomplete", []) == []

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=(),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ('source', 'span_signature', 'expected_potentials', 'expected_events'),
    [
        (
            f'const root="{_ENCODED_ENDPOINT[:12]}"+"{_ENCODED_ENDPOINT[12:]}";fetch(atob(root));',
            (("identity", "string"), ("identity", "string")),
            (),
            [],
        ),
        (
            f'const left="{_ENCODED_ENDPOINT[:12]}";'
            f"const root=`${{left}}{_ENCODED_ENDPOINT[12:]}`;fetch(atob(root));",
            (("identity", "string"), ("identity", "template")),
            (),
            [],
        ),
        (
            f'const left="{_ENCODED_ENDPOINT[:12]}";'
            f'const root=left+"{_ENCODED_ENDPOINT[12:]}";'
            "fetch(atob(root));globalThis.saved=left;",
            (("identity", "string"), ("identity", "string")),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
    ],
    ids=[
        "composed-string-valid",
        "composed-template-valid",
        "composed-raw-contributor",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_composed_authority(
    source: str,
    span_signature: tuple[tuple[str, str], ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    raw_findings, raw_context, _ = _raw_run(source)
    _assert_eafn_exact_semantic_multisets(
        raw_findings,
        endpoints=(_ENDPOINT,),
        potentials=(_ENCODED_ENDPOINT,),
    )
    candidates = _potential_secrets(raw_findings)
    assert len(candidates) == 1
    _assert_eafn_public_provenance(
        candidates[0],
        source,
        span_signature=span_signature,
    )
    assert raw_context.metadata.get("analysis_incomplete", []) == expected_events

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    "source",
    [
        (
            "function connect(value){return new WebSocket(atob(value))}"
            f'if(ready)connect("{_ENCODED_WEBSOCKET_ENDPOINT}");'
        ),
        (
            "function connect(WebSocket,value){return new WebSocket(atob(value))}"
            f'connect(CustomSocket,"{_ENCODED_WEBSOCKET_ENDPOINT}");'
        ),
    ],
)
def test_unproven_websocket_wrapper_retains_entropy_occurrence(source: str) -> None:
    assert _potential_secrets(_analyze(source))


def test_benign_extra_argument_preserves_websocket_wrapper_execution() -> None:
    source = (
        "function connect(value){return new WebSocket(atob(value))}"
        f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}",false);'
    )
    findings = _analyze(source)

    assert _WEBSOCKET_ENDPOINT in _values(findings, "websocket_url")
    assert _potential_secrets(findings) == []


def test_multiple_sink_wrapper_calls_are_context_qualified() -> None:
    source = (
        "function send(value){fetch(atob(value))}"
        f'send("{_ENCODED_ENDPOINT}");'
        f'send("{_SECOND_ENCODED_ENDPOINT}");'
    )
    findings, context, _ = _run(source)

    assert _ENDPOINT in _values(findings, "api_endpoint")
    assert _SECOND_ENDPOINT in _values(findings, "api_endpoint")
    assert _potential_secrets(findings) == []
    assert not any(
        event.get("component") == "semantic_evidence"
        and event.get("reason") == "call_context_ambiguous"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_multiple_websocket_wrapper_calls_are_context_qualified() -> None:
    second = base64.b64encode(b"wss://api.example.test/second").decode("ascii")
    source = (
        "function connect(value){return new WebSocket(atob(value))}"
        f'connect("{_ENCODED_WEBSOCKET_ENDPOINT}");'
        f'connect("{second}");'
    )
    findings, context, _ = _run(source)

    assert set(_values(findings, "websocket_url")) >= {
        _WEBSOCKET_ENDPOINT,
        "wss://api.example.test/second",
    }
    assert _potential_secrets(findings) == []
    assert not any(
        event.get("component") == "semantic_evidence"
        and event.get("reason") == "call_context_ambiguous"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    "source",
    [
        'fetch("/api/plain");',
        f'const opaque="{_FLAG_KEY}";',
    ],
)
def test_no_semantic_overlap_skips_ast_indexing(
    source: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject_index(_analyzer: object) -> None:
        raise AssertionError("semantic AST indexing must not run without both evidence sides")

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "_index_ast",
        reject_index,
    )

    _, context, _ = _run(source)
    assert not any(
        event.get("reason") == "rule_execution_error"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_ast_node_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    node_count = _ast_node_count(parsed.ast)

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_AST_NODES", node_count)
    accepted, _, _ = _run(source, parsed_ast=parsed.ast)
    assert _potential_secrets(accepted) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_AST_NODES", node_count - 1)
    rejected, context, _ = _run(source, parsed_ast=parsed.ast)
    assert _potential_secrets(rejected)
    assert any(
        event.get("reason") == "ast_node_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_resolve_depth_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RESOLVE_DEPTH", 3)
    assert _potential_secrets(_analyze(source)) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RESOLVE_DEPTH", 2)
    rejected, context, _ = _run(source)
    assert _potential_secrets(rejected)
    assert any(
        event.get("reason") == "resolve_depth_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_call_depth_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_CALL_DEPTH", 1)
    assert _potential_secrets(_analyze(source)) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_CALL_DEPTH", 0)
    rejected, context, _ = _run(source)
    assert _potential_secrets(rejected)
    assert any(
        event.get("reason") == "direct_call_depth_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_write_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "function decode(input){return atob(input)}"
        f'let value="{_FLAG_KEY}";'
        f'value="{_ENCODED_ENDPOINT}";'
        "fetch(decode(value));"
    )

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_WRITES_PER_TARGET", 1)
    assert len(_potential_secrets(_analyze(source))) == 1

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_WRITES_PER_TARGET", 0)
    rejected, context, _ = _run(source)
    assert len(_potential_secrets(rejected)) == 2
    assert any(
        event.get("reason") == "write_candidate_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_evidence_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        f'fetch(decode("{_SECOND_ENCODED_ENDPOINT}"));'
    )

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_EVIDENCE", 2)
    assert _potential_secrets(_analyze(source)) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_EVIDENCE", 1)
    rejected, context, _ = _run(source)
    assert len(_potential_secrets(rejected)) == 1
    assert any(
        event.get("reason") == "evidence_output_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_relation_work_cap_accepts_exact_n_and_rejects_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyzer, metadata = _semantic_analyzer('const value = "safe";')
    monkeypatch.setattr(
        semantic_evidence,
        "MAX_SEMANTIC_RELATION_WORK",
        2,
        raising=False,
    )

    assert analyzer._spend_relation_work()
    assert analyzer._spend_relation_work()
    assert analyzer.relation_work == 2
    assert not analyzer._spend_relation_work()
    assert not analyzer._spend_relation_work()
    assert analyzer.relation_work == 2
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "semantic_relation_work_cap",
            "partial_results": True,
            "limit": 2,
        }
    ]


def test_relation_work_exhaustion_discards_partial_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyzer, _ = _semantic_analyzer('const value = "safe";')
    identity = semantic_evidence.SemanticOccurrenceIdentity(
        file_hash="semantic-evidence-hash",
        source_start=0,
        source_end=1,
        subject_sha256="0" * 64,
    )
    analyzer._evidence.add(
        semantic_evidence.SemanticOccurrenceEvidence(
            semantic_class="flag_sdk_key",
            identity=identity,
        )
    )
    analyzer._work_exhausted = True
    monkeypatch.setattr(analyzer, "prepare", lambda: True)

    assert analyzer.analyze() == frozenset()


def test_relation_work_exhaustion_retains_encoded_endpoint_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'
    monkeypatch.setattr(
        semantic_evidence,
        "MAX_SEMANTIC_RELATION_WORK",
        0,
        raising=False,
    )

    findings, context, _ = _run(source)

    assert _ENCODED_ENDPOINT in [
        finding.extracted_value for finding in _potential_secrets(findings)
    ]
    assert any(
        event.get("component") == "semantic_evidence"
        and event.get("phase") == "occurrence_classification"
        and event.get("reason") == "semantic_relation_work_cap"
        and event.get("partial_results") is True
        and event.get("limit") == 0
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_composed_work_cap_fails_closed_privately(
    monkeypatch: pytest.MonkeyPatch,
    reverse_rule_order: bool,
) -> None:
    source = f'const root="{_ENCODED_ENDPOINT[:12]}"+"{_ENCODED_ENDPOINT[12:]}";fetch(atob(root));'
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 0)

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=(_ENCODED_ENDPOINT,),
    )
    events = context.metadata.get("analysis_incomplete", [])
    assert events == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "semantic_relation_work_cap",
            "partial_results": True,
            "limit": 0,
        }
    ]
    _assert_eafn_private_events(events, source)


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_contributor_depth_boundary_fails_closed_privately(
    monkeypatch: pytest.MonkeyPatch,
    reverse_rule_order: bool,
) -> None:
    source = f'const root="{_ENCODED_ENDPOINT}";const alias=root;fetch(atob(alias));'
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RESOLVE_DEPTH", 3)

    accepted, accepted_context, _ = _run(
        source,
        reverse_rule_order=reverse_rule_order,
    )

    _assert_eafn_exact_semantic_multisets(
        accepted,
        endpoints=(_ENDPOINT,),
        potentials=(),
    )
    assert accepted_context.metadata.get("analysis_incomplete", []) == []

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RESOLVE_DEPTH", 2)
    rejected, rejected_context, _ = _run(
        source,
        reverse_rule_order=reverse_rule_order,
    )

    _assert_eafn_exact_semantic_multisets(
        rejected,
        endpoints=(_ENDPOINT,),
        potentials=(_ENCODED_ENDPOINT,),
    )
    events = rejected_context.metadata.get("analysis_incomplete", [])
    assert events == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "resolve_depth_cap",
            "partial_results": True,
            "limit": 2,
        }
    ]
    _assert_eafn_private_events(events, source)


def test_relation_work_exhaustion_rejects_sdk_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )
    monkeypatch.setattr(
        semantic_evidence,
        "MAX_SEMANTIC_RELATION_WORK",
        0,
        raising=False,
    )

    findings, context, _ = _run(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in [finding.extracted_value for finding in _potential_secrets(findings)]
    assert any(
        event.get("component") == "semantic_evidence"
        and event.get("phase") == "occurrence_classification"
        and event.get("reason") == "semantic_relation_work_cap"
        and event.get("partial_results") is True
        and event.get("limit") == 0
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_default_relation_budget_retains_25_sdk_reads_in_large_bundle() -> None:
    inert = "".join(f'const inert{index}="v{index}";\n' for index in range(2_000))
    keys = [f"FeatureFlag{index:02d}AlphaKeyValue" for index in range(25)]
    reads = "".join(f'client.variation("{key}",false);\n' for key in keys)
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";\n'
        'const client=LDClient.initialize("client-id");\n'
        f"{inert}{reads}"
    )

    findings, context, _ = _run(source)

    assert set(_values(findings, "flag_sdk")) == set(keys)
    assert not any(
        event.get("reason") == "semantic_relation_work_cap"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_public_occurrence_query_discards_valid_prefix_on_relation_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'
    findings, context, ir = _raw_run(source)
    original_collect = semantic_evidence._SemanticEvidenceAnalyzer._collect_endpoint_evidence
    observed_prefix: list[int] = []

    def collect_then_exhaust(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> None:
        original_collect(analyzer)
        observed_prefix.append(len(analyzer._evidence))
        analyzer._relation_work = semantic_evidence.MAX_SEMANTIC_RELATION_WORK
        assert not analyzer._spend_relation_work()

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "_collect_endpoint_evidence",
        collect_then_exhaust,
    )

    decisions = semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
    )

    assert observed_prefix == [1]
    assert decisions.suppressed_finding_ids == frozenset()
    assert decisions.suppressions == frozenset()
    assert (
        sum(
            event.get("reason") == "semantic_relation_work_cap"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        == 1
    )


def test_public_sdk_query_discards_valid_prefix_on_relation_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'import * as LDClient from "launchdarkly-js-client-sdk";\n'
        'const client=LDClient.initialize("client-id");\n'
        f'client.variation("{_FLAG_KEY}",false);\n'
        f'client.variation("{_FLAG_KEY}-second",false);'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
    metadata: dict[str, object] = {}
    original_location = semantic_evidence._SemanticEvidenceAnalyzer._node_location
    verified_locations: list[tuple[int, int]] = []

    def exhaust_on_second_verified_location(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
        node: dict[str, object],
    ) -> tuple[int, int] | None:
        location = original_location(node)
        callee = node.get("callee")
        if (
            location is not None
            and isinstance(callee, dict)
            and analyzer._callee_terminal_name(callee) == "variation"
        ):
            verified_locations.append(location)
            if len(verified_locations) == 2:
                analyzer._relation_work = semantic_evidence.MAX_SEMANTIC_RELATION_WORK
                assert not analyzer._spend_relation_work()
        return location

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "_node_location",
        exhaust_on_second_verified_location,
    )

    verified = semantic_evidence.verified_sdk_flag_reads(
        ir=ir,
        source_content=source,
        analysis_file_hash="semantic-evidence-hash",
        analysis_metadata=metadata,
    )

    assert len(verified_locations) == 2
    assert verified == {}
    assert metadata["analysis_incomplete"] == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "semantic_relation_work_cap",
            "partial_results": True,
            "limit": semantic_evidence.MAX_SEMANTIC_RELATION_WORK,
        }
    ]


@pytest.mark.parametrize(
    "tamper",
    ["forged-overlap", "malformed-value-gap"],
)
def test_eafn_exact_contributor_composed_provenance_rejects_forgery(
    tamper: str,
) -> None:
    source = f'const root="{_ENCODED_ENDPOINT[:12]}"+"{_ENCODED_ENDPOINT[12:]}";fetch(atob(root));'
    findings, context, ir = _raw_run(source)
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=(_ENCODED_ENDPOINT,),
    )
    candidates = _potential_secrets(findings)
    assert len(candidates) == 1
    candidate = candidates[0]
    _assert_eafn_public_provenance(
        candidate,
        source,
        span_signature=(("identity", "string"), ("identity", "string")),
    )
    provenance = candidate.metadata["decoded_source_provenance"]
    assert isinstance(provenance, dict)
    spans = provenance["source_spans"]
    assert isinstance(spans, list)
    assert len(spans) == 2
    assert isinstance(spans[0], dict)
    assert isinstance(spans[1], dict)
    if tamper == "forged-overlap":
        spans[1]["source_start"] = spans[0]["source_start"]
    else:
        spans[1]["value_start"] += 1

    decisions = semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
    )

    assert candidate.id not in decisions.suppressed_finding_ids
    assert decisions.suppressions == frozenset()
    events = context.metadata.get("analysis_incomplete", [])
    assert events == [
        {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": "occurrence_provenance_invalid",
            "partial_results": True,
        }
    ]
    _assert_eafn_private_events(events, source)


def test_forged_candidate_range_and_digest_fail_closed() -> None:
    source = (
        "function decode(value){return atob(value)}"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));'
        f'const unused="{_FLAG_KEY}";'
    )
    findings, context, ir = _raw_run(source)
    candidates = _potential_secrets(findings)
    assert len(candidates) == 2
    consumed = next(
        finding for finding in candidates if finding.extracted_value == _ENCODED_ENDPOINT
    )
    unused = next(finding for finding in candidates if finding.extracted_value == _FLAG_KEY)
    consumed.metadata["source_start"] = unused.metadata["source_start"]
    consumed.metadata["source_end"] = unused.metadata["source_end"]
    consumed.metadata["subject_sha256"] = "0" * 64

    decisions = semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
    )

    assert consumed.id not in decisions.suppressed_finding_ids
    assert any(
        event.get("reason") == "occurrence_provenance_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_out_of_range_decoded_provenance_fails_closed() -> None:
    source = f'function decode(value){{return atob(value)}}fetch(decode("{_ENCODED_ENDPOINT}"));'
    findings, context, ir = _raw_run(source)
    candidate = _potential_secrets(findings)[0]
    provenance = candidate.metadata["decoded_source_provenance"]
    assert isinstance(provenance, dict)
    spans = provenance["source_spans"]
    assert isinstance(spans, list)
    assert isinstance(spans[0], dict)
    spans[0]["source_start"] = len(source) + 1
    spans[0]["source_end"] = len(source) + 2

    decisions = semantic_secret_occurrence_decisions(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=context.file_hash,
        analysis_metadata=context.metadata,
    )

    assert candidate.id not in decisions.suppressed_finding_ids
    assert any(
        event.get("reason") == "occurrence_provenance_invalid"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def _eafn_supplemental_raw_run(
    source: str,
    *,
    reverse_rule_order: bool = False,
    parsed_ast: dict[str, object] | None = None,
) -> tuple[list[Finding], AnalysisContext, IntermediateRepresentation]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(
        parsed_ast if parsed_ast is not None else parsed.ast,
        "semantic-evidence.js",
        "semantic-evidence-hash",
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    engine._context_filter = None
    context = AnalysisContext(
        file_url="semantic-evidence.js",
        file_hash="semantic-evidence-hash",
        source_content=source,
    )
    return authenticated(engine.analyze(ir, context), context.source_content), context, ir


def _eafn_supplemental_ast_nodes(
    value: object,
    node_type: str,
) -> list[dict[str, object]]:
    nodes: list[dict[str, object]] = []
    if isinstance(value, dict):
        if value.get("type") == node_type:
            nodes.append(value)
        for child in value.values():
            nodes.extend(_eafn_supplemental_ast_nodes(child, node_type))
    elif isinstance(value, list):
        for child in value:
            nodes.extend(_eafn_supplemental_ast_nodes(child, node_type))
    return nodes


def _eafn_supplemental_full_utf16_ast(source: str) -> dict[str, object]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ast: dict[str, object] = copy.deepcopy(parsed.ast)
    ast.pop("_bundleinspector_source_coordinates", None)
    source_lines = source.splitlines(keepends=True)

    def utf16_length(value: str) -> int:
        return len(value.encode("utf-16-le")) // 2

    def utf16_offset(offset: int) -> int:
        return utf16_length(source[:offset])

    def utf16_column(line: int, column: int) -> int:
        assert 1 <= line <= len(source_lines)
        return utf16_length(source_lines[line - 1][:column])

    def convert(value: object) -> None:
        if isinstance(value, dict):
            source_range = value.get("range")
            if (
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(type(offset) is int for offset in source_range)
            ):
                source_range[:] = [
                    utf16_offset(source_range[0]),
                    utf16_offset(source_range[1]),
                ]
            location = value.get("loc")
            if isinstance(location, dict):
                for boundary in ("start", "end"):
                    position = location.get(boundary)
                    if not isinstance(position, dict):
                        continue
                    line = position.get("line")
                    column = position.get("column")
                    if type(line) is int and type(column) is int:
                        position["column"] = utf16_column(line, column)
            for key, child in value.items():
                if key != "loc":
                    convert(child)
        elif isinstance(value, list):
            for child in value:
                convert(child)

    convert(ast)
    attach_ast_source_coordinate_metadata(ast, source, "utf16_code_unit")
    return ast


def _eafn_supplemental_event(
    reason: str,
    *,
    limit: int | None = None,
) -> dict[str, object]:
    event: dict[str, object] = {
        "component": "semantic_evidence",
        "phase": "occurrence_classification",
        "reason": reason,
        "partial_results": True,
    }
    if limit is not None:
        event["limit"] = limit
    return event


@pytest.mark.parametrize(
    ('case_id', 'source', 'expected_endpoints', 'expected_potentials', 'expected_events'),
    [
        (
            "sibling-parameter-raw",
            "function dec(value,sibling){return atob(value)}"
            f'const root="{_ENCODED_ENDPOINT}";fetch(dec(root,root));',
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            "computed-key-prefix-raw",
            f'const root="{_ENCODED_ENDPOINT}";'
            'fetch(globalThis[(globalThis.saved=root,"atob")](root));',
            ("${dynamic}",),
            (_ENCODED_ENDPOINT,),
            _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved', 'implicit_coercion_unresolved'),
        ),
        (
            "spread-argument-fail-open",
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(...[root]));',
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            "tagged-template-fail-open",
            f'const root="{_ENCODED_ENDPOINT}";'
            "const tag=(parts,value)=>value;fetch(atob(tag`${root}`));",
            ("${dynamic}",),
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            "no-normal-sequence-fail-open",
            f'const root="{_ENCODED_ENDPOINT}";function stop(){{throw 0}}'
            "try{fetch(atob((stop(),root)))}catch(error){}",
            (),
            (_ENCODED_ENDPOINT,),
            [],
        ),
    ],
    ids=[
        "sibling-parameter-raw",
        "computed-key-prefix-raw",
        "spread-argument-fail-open",
        "tagged-template-fail-open",
        "no-normal-sequence-fail-open",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_contributor_fail_open_authority(
    case_id: str,
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events
    if case_id == "computed-key-prefix-raw":
        computed_members = [
            node
            for node in _eafn_supplemental_ast_nodes(ir.raw_ast, "MemberExpression")
            if node.get("computed") is True
            and isinstance(node.get("object"), dict)
            and node["object"].get("type") == "Identifier"
            and node["object"].get("name") == "globalThis"
            and isinstance(node.get("property"), dict)
            and node["property"].get("type") == "SequenceExpression"
        ]
        assert len(computed_members) == 1
        call = next(
            node
            for node in _eafn_supplemental_ast_nodes(ir.raw_ast, "CallExpression")
            if node.get("callee") is computed_members[0]
        )
        arguments = call.get("arguments")
        assert isinstance(arguments, list)
        assert len(arguments) == 1
        assert isinstance(arguments[0], dict)
        assert arguments[0].get("type") == "Identifier"
        assert arguments[0].get("name") == "root"


@pytest.mark.parametrize(
    ('case_id', 'source', 'expected_potentials', 'expected_events'),
    [
        (
            "object-computed-transform",
            f'const root="{_ENCODED_ENDPOINT}";const values={{[fetch(atob(root))]:1}};',
            (),
            _endpoint_partial_events('member_update_semantics_unresolved'),
        ),
        (
            "object-computed-raw",
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "const values={[globalThis.consumeRaw(root)]:1};",
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved', 'member_update_semantics_unresolved'),
        ),
        (
            "object-method-capture",
            f'const root="{_ENCODED_ENDPOINT}";'
            "const obj={leak(){globalThis.consumeRaw(root)}};"
            "fetch(atob(root));void obj.leak;",
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            "with-capture",
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "with({}){globalThis.consumeRaw(root)}",
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
    ],
    ids=[
        "object-computed-transform",
        "object-computed-raw",
        "object-method-capture",
        "with-capture",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_activation_edge_authority(
    case_id: str,
    source: str,
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events
    if case_id == "with-capture":
        assert ir.raw_ast.get("sourceType") == "script"
        assert len(_eafn_supplemental_ast_nodes(ir.raw_ast, "WithStatement")) == 1


@pytest.mark.parametrize(
    ('case_id', 'source', 'expected_endpoints', 'expected_potentials', 'expected_events'),
    [
        (
            "unbound-script-global",
            f'root="{_ENCODED_ENDPOINT}";fetch(atob(root));',
            ("${dynamic}",),
            (_ENCODED_ENDPOINT,),
            [],
        ),
        (
            "default-exported-raw-closure",
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "export default ()=>globalThis.consumeRaw(root);",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            "default-exported-transform-closure",
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));export default ()=>atob(root);',
            (_ENDPOINT,),
            (),
            [],
        ),
    ],
    ids=[
        "unbound-script-global",
        "default-exported-raw-closure",
        "default-exported-transform-closure",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_script_global_default_export_authority(
    case_id: str,
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    if case_id == "unbound-script-global":
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        assert parsed.ast.get("sourceType") == "script"
    else:
        parsed = parse_js(source, language_hint="javascript")
        assert parsed.success
        assert not parsed.partial
        assert parsed.parser_used == "tree-sitter-javascript"
        assert parsed.ast is not None
        assert parsed.ast.get("sourceType") == "module"
        assert len(_eafn_supplemental_ast_nodes(parsed.ast, "ExportDefaultDeclaration")) == 1

    findings, context, _ = _run(
        source,
        reverse_rule_order=reverse_rule_order,
        parsed_ast=parsed.ast,
    )

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


def _eafn_supplemental_provenance_projection(
    finding: Finding,
) -> tuple[
    str,
    int,
    int,
    tuple[tuple[int, int, int, int, str, str], ...],
]:
    provenance = finding.metadata.get("decoded_source_provenance")
    assert isinstance(provenance, dict)
    assert provenance.get("version") == 1
    coordinate_space = provenance.get("coordinate_space")
    assert isinstance(coordinate_space, str)
    assert provenance.get("file_hash") == "semantic-evidence-hash"
    value_start = provenance.get("value_start")
    value_end = provenance.get("value_end")
    assert type(value_start) is int
    assert type(value_end) is int
    raw_spans = provenance.get("source_spans")
    assert isinstance(raw_spans, list)
    spans: list[tuple[int, int, int, int, str, str]] = []
    for raw_span in raw_spans:
        assert isinstance(raw_span, dict)
        assert set(raw_span) == {
            "value_start",
            "value_end",
            "source_start",
            "source_end",
            "kind",
            "mode",
        }
        assert type(raw_span["value_start"]) is int
        assert type(raw_span["value_end"]) is int
        assert type(raw_span["source_start"]) is int
        assert type(raw_span["source_end"]) is int
        assert isinstance(raw_span["kind"], str)
        assert isinstance(raw_span["mode"], str)
        spans.append(
            (
                raw_span["value_start"],
                raw_span["value_end"],
                raw_span["source_start"],
                raw_span["source_end"],
                raw_span["kind"],
                raw_span["mode"],
            )
        )
    return coordinate_space, value_start, value_end, tuple(spans)


@pytest.mark.parametrize(
    ("case_id", "coordinate_space"),
    [
        ("direct-substitution", "unicode_code_point"),
        ("repeated-nonmonotonic", "unicode_code_point"),
        ("astral-code-point", "unicode_code_point"),
        ("astral-utf16", "utf16_code_unit"),
    ],
    ids=[
        "direct-substitution",
        "repeated-nonmonotonic",
        "astral-code-point",
        "astral-utf16",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_template_multispan_coordinate_authority(
    case_id: str,
    coordinate_space: str,
    reverse_rule_order: bool,
) -> None:
    if case_id == "direct-substitution":
        source = f'const root="{_ENCODED_ENDPOINT}";fetch(atob(`${{root}}`));'
        expected_potentials: tuple[str, ...] = ()
    elif case_id == "repeated-nonmonotonic":
        source = (
            f'const root="{_ENCODED_ENDPOINT}";fetch(atob(root));'
            "globalThis.consumeRaw(`${root}:${root}`);"
        )
        expected_potentials = (f"{_ENCODED_ENDPOINT}:{_ENCODED_ENDPOINT}",)
    else:
        source = f'const marker="\U0001f600";fetch(atob(`{_ENCODED_ENDPOINT}`));'
        expected_potentials = ()

    if coordinate_space == "utf16_code_unit":
        parsed_ast = _eafn_supplemental_full_utf16_ast(source)
    else:
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        parsed_ast = parsed.ast

    raw_findings, raw_context, raw_ir = _eafn_supplemental_raw_run(
        source,
        reverse_rule_order=reverse_rule_order,
        parsed_ast=parsed_ast,
    )
    analysis = public_static_analysis(raw_ir, raw_context)
    assert len(analysis.atob_candidates) == 1
    atob_candidate = analysis.atob_candidates[0]
    assert atob_candidate.decoded_value == _ENDPOINT
    assert atob_candidate.encoded_value == _ENCODED_ENDPOINT
    assert atob_candidate.composed is True

    if case_id == "direct-substitution":
        assert atob_candidate.expression_range == (44, 59)
        assert atob_candidate.result_expression_ranges == ((44, 59),)
        assert (atob_candidate.source_start, atob_candidate.source_end) == (49, 58)
        template_potentials = [
            finding
            for finding in _potential_secrets(raw_findings)
            if finding.evidence.ast_node_type == "TemplateLiteral"
        ]
        assert len(template_potentials) == 1
        assert _eafn_supplemental_provenance_projection(template_potentials[0]) == (
            "unicode_code_point",
            0,
            len(_ENCODED_ENDPOINT),
            ((0, 24, 12, 36, "identity", "string"),),
        )
    elif case_id == "repeated-nonmonotonic":
        composed_value = f"{_ENCODED_ENDPOINT}:{_ENCODED_ENDPOINT}"
        composed = [
            finding
            for finding in _potential_secrets(raw_findings)
            if finding.extracted_value == composed_value
        ]
        assert len(composed) == 1
        assert _eafn_supplemental_provenance_projection(composed[0]) == (
            "unicode_code_point",
            0,
            49,
            (
                (0, 24, 12, 36, "identity", "string"),
                (24, 25, 86, 87, "identity", "template"),
                (25, 49, 12, 36, "identity", "string"),
            ),
        )
    else:
        assert len(source) == 57
        assert len(source.encode("utf-16-le")) // 2 == 58
        assert parsed_ast.get("range") == (
            [0, 58] if coordinate_space == "utf16_code_unit" else [0, 57]
        )
        template_elements = _eafn_supplemental_ast_nodes(parsed_ast, "TemplateElement")
        assert len(template_elements) == 1
        assert template_elements[0].get("range") == (
            [29, 55] if coordinate_space == "utf16_code_unit" else [28, 54]
        )
        assert (atob_candidate.source_start, atob_candidate.source_end) == (28, 54)
        assert atob_candidate.decoded_source_spans is not None
        assert [
            (
                span.value_start,
                span.value_end,
                span.source_start,
                span.source_end,
                span.kind,
                span.mode,
            )
            for span in atob_candidate.decoded_source_spans
        ] == [(0, 24, 29, 53, "identity", "template")]
        raw_potentials = _potential_secrets(raw_findings)
        assert len(raw_potentials) == 1
        assert _eafn_supplemental_provenance_projection(raw_potentials[0]) == (
            "unicode_code_point",
            0,
            24,
            ((0, 24, 29, 53, "identity", "template"),),
        )

    expected_events = _endpoint_partial_events(
        'ambient_property_read_unresolved' if case_id == 'repeated-nonmonotonic' else None,
    )
    assert raw_context.metadata.get("analysis_incomplete", []) == expected_events
    findings, context, _ = _run(
        source,
        reverse_rule_order=reverse_rule_order,
        parsed_ast=parsed_ast,
    )
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    (
        "case_id",
        "source",
        "expected_endpoints",
        "expected_potentials",
        "expected_events",
    ),
    [
        (
            "nested-transform",
            'const root="TDJGd2FTOWhaRzFwYmkxbGVIQnZjblE9";fetch(atob(atob(root)));',
            ("${dynamic}",),
            ("TDJGd2FTOWhaRzFwYmkxbGVIQnZjblE9",),
            (),
        ),
        (
            "equal-value-isolation",
            f'const first="{_ENCODED_ENDPOINT}";const second="{_ENCODED_ENDPOINT}";'
            "fetch(atob(first));globalThis.consumeRaw(second);",
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            tuple(_endpoint_partial_events('ambient_property_read_unresolved')),
        ),
        (
            "mixed-helper-invocations",
            "function send(v,raw){if(raw){globalThis.consumeRaw(v)}"
            "else{fetch(atob(v))}}"
            f'const root="{_ENCODED_ENDPOINT}";send(root,false);send(root,true);',
            (_ENDPOINT,),
            (_ENCODED_ENDPOINT,),
            tuple(_atob_authority_events() + _endpoint_partial_events('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved')),
        ),
        (
            "accepted-then-blocked-helper",
            "function decode(v){return atob(v)}"
            f'const root="{_ENCODED_ENDPOINT}";fetch(decode(root));'
            "globalThis.atob=v=>v;fetch(decode(root));",
            (_ENDPOINT, _ENCODED_ENDPOINT),
            (_ENCODED_ENDPOINT,),
            (),
        ),
    ],
    ids=[
        "nested-transform",
        "equal-value-isolation",
        "mixed-helper-invocations",
        "accepted-then-blocked-helper",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_collision_occurrence_invocation_authority(
    case_id: str,
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: tuple[dict[str, object], ...],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    events = context.metadata.get("analysis_incomplete", [])
    assert events == list(expected_events)
    _assert_eafn_private_events(events, source)

    if case_id == "nested-transform":
        analysis = public_static_analysis(ir, context)
        assert len(analysis.atob_candidates) == 1
        candidate = analysis.atob_candidates[0]
        assert candidate.decoded_value == _ENCODED_ENDPOINT
        assert candidate.encoded_value == "TDJGd2FTOWhaRzFwYmkxbGVIQnZjblE9"
        assert candidate.expression_range == (57, 67)
        assert candidate.result_expression_ranges == ((57, 67),)
    elif case_id == "equal-value-isolation":
        potentials = _potential_secrets(findings)
        assert len(potentials) == 1
        assert potentials[0].metadata.get("source_start") == 52
        assert potentials[0].metadata.get("source_end") == 78
        assert source[53:77] == _ENCODED_ENDPOINT
    elif case_id == "accepted-then-blocked-helper":
        analysis = public_static_analysis(ir, context)
        assert len(analysis.atob_candidates) == 1
        candidate = analysis.atob_candidates[0]
        assert candidate.expression_range == (26, 33)
        assert candidate.result_expression_ranges == ((78, 90),)
        assert (119, 131) not in candidate.result_expression_ranges


@pytest.mark.parametrize(
    ('source', 'expected_events'),
    [
        (
            f'const values={{get first(){{return "{_ENCODED_ENDPOINT}"}}}};fetch(atob(values.first));',
            [],
        ),
        (
            f'const values=new Proxy({{first:"{_ENCODED_ENDPOINT}"}},{{}});fetch(atob(values.first));',
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
        (
            f'const values={{__proto__:{{first:"{_ENCODED_ENDPOINT}"}}}};fetch(atob(values.first));',
            _endpoint_partial_events('member_update_semantics_unresolved', 'ambient_property_read_unresolved'),
        ),
        (
            f'const source={{first:"{_ENCODED_ENDPOINT}"}};'
        "const values={...source};fetch(atob(values.first));",
            [],
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}"}};'
        'values.first="safe";fetch(atob(values.first));',
            [],
        ),
        (
            f'const values={{first:"{_ENCODED_ENDPOINT}"}};'
        "globalThis.saved=values;fetch(atob(values.first));",
            _endpoint_partial_events('ambient_property_write_unresolved', 'ambient_property_read_unresolved'),
        ),
    ],
    ids=[
        "getter",
        "proxy",
        "prototype",
        "spread",
        "prior-member-write",
        "whole-aggregate-escape",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_aggregate_hazard_fail_open(
    source: str,
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        # An ambient setter precedes even acquisition of fetch/atob.
        endpoints=() if "globalThis.saved=values" in source else ("${dynamic}",),
        potentials=(_ENCODED_ENDPOINT,),
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events
    analysis = public_static_analysis(ir, context)
    assert analysis.atob_candidates == ()


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_composed_final_filter_protection_authority(
    reverse_rule_order: bool,
) -> None:
    source = (
        f'const root="{_ENCODED_ENDPOINT}";\n'
        "fetch(atob(root));\n"
        "const composed=`prefix:${root}`; // example:\n"
        "globalThis.consumeRaw(composed);"
    )
    composed_value = f"prefix:{_ENCODED_ENDPOINT}"
    raw_findings, raw_context, raw_ir = _eafn_supplemental_raw_run(
        source,
        reverse_rule_order=reverse_rule_order,
    )
    raw_potentials = _potential_secrets(raw_findings)
    assert sorted(finding.extracted_value for finding in raw_potentials) == sorted(
        (_ENCODED_ENDPOINT, composed_value)
    )
    simple = next(
        finding for finding in raw_potentials if finding.extracted_value == _ENCODED_ENDPOINT
    )
    composed = next(
        finding for finding in raw_potentials if finding.extracted_value == composed_value
    )
    assert _eafn_supplemental_provenance_projection(composed) == (
        "unicode_code_point",
        0,
        31,
        (
            (0, 7, 74, 81, "identity", "template"),
            (7, 31, 12, 36, "identity", "string"),
        ),
    )

    context_filter = ContextFilter()
    assert context_filter._analyze_context(simple, raw_ir, source, False) == []
    composed_signals = context_filter._analyze_context(composed, raw_ir, source, False)
    assert [
        (signal.name, signal.is_false_positive, signal.reason) for signal in composed_signals
    ] == [
        (
            "example_line",
            True,
            "Value appears in example/sample documentation context",
        )
    ]

    decisions = semantic_secret_occurrence_decisions(
        raw_findings,
        ir=raw_ir,
        source_content=source,
        analysis_file_hash=raw_context.file_hash,
        analysis_metadata=raw_context.metadata,
        analysis_context=raw_context,
    )
    simple_identity = semantic_evidence.SemanticOccurrenceIdentity(
        file_hash="semantic-evidence-hash",
        source_start=11,
        source_end=37,
        subject_sha256=semantic_evidence.hashlib.sha256(
            _ENCODED_ENDPOINT.encode("utf-8")
        ).hexdigest(),
    )
    composed_identity = semantic_evidence.SemanticOccurrenceIdentity(
        file_hash="semantic-evidence-hash",
        source_start=73,
        source_end=89,
        subject_sha256=semantic_evidence.hashlib.sha256(composed_value.encode("utf-8")).hexdigest(),
    )
    assert decisions.suppressions == frozenset({simple_identity})
    assert decisions.protections == frozenset({composed_identity})
    assert decisions.suppressed_finding_ids == frozenset({simple.id})
    assert decisions.protected_finding_ids == frozenset({composed.id})
    expected_events = _endpoint_partial_events('ambient_property_read_unresolved')
    assert raw_context.metadata.get("analysis_incomplete", []) == expected_events

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_ENDPOINT,),
        potentials=(composed_value,),
    )
    events = context.metadata.get("analysis_incomplete", [])
    assert events == expected_events
    _assert_eafn_private_events(events, source)


@pytest.mark.parametrize(
    "case_id",
    ["reference-chain", "ambiguity-fanout"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_supplemental_relation_cap_atomic_authority(
    case_id: str,
    reverse_rule_order: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if case_id == "reference-chain":
        aliases = "".join(
            f"const a{index}={'root' if index == 1 else f'a{index - 1}'};" for index in range(1, 9)
        )
        source = f'const root="{_ENCODED_ENDPOINT}";{aliases}fetch(atob(a8));'
        uncapped_endpoints = (_ENDPOINT,)
        uncapped_potentials: tuple[str, ...] = ()
        uncapped_events: list[dict[str, object]] = []
    else:
        calls = "".join(f"if(globalThis.c{index})send(root);" for index in range(8))
        source = (
            'const nativeFetch=fetch,nativeAtob=atob;'
            f'function send(v){{nativeFetch(nativeAtob(v))}}const root="{_ENCODED_ENDPOINT}";{calls}'
        )
        uncapped_endpoints = (_ENDPOINT,)
        uncapped_potentials = (_ENCODED_ENDPOINT,)
        uncapped_events = (
            _endpoint_partial_events("ambient_property_read_unresolved")
            + [_eafn_supplemental_event("call_context_ambiguous")]
        )

    uncapped, uncapped_context, uncapped_ir = _run(
        source,
        reverse_rule_order=reverse_rule_order,
    )
    _assert_eafn_exact_semantic_multisets(
        uncapped,
        endpoints=uncapped_endpoints,
        potentials=uncapped_potentials,
    )
    assert uncapped_context.metadata.get("analysis_incomplete", []) == uncapped_events
    if case_id == "ambiguity-fanout":
        assert len(_eafn_supplemental_ast_nodes(uncapped_ir.raw_ast, "IfStatement")) == 8

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 32)
    capped, capped_context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    _assert_eafn_exact_semantic_multisets(
        capped,
        endpoints=uncapped_endpoints,
        potentials=(_ENCODED_ENDPOINT,),
    )
    capped_events = capped_context.metadata.get("analysis_incomplete", [])
    expected_prefix = (
        _endpoint_partial_events("ambient_property_read_unresolved")
        if case_id == "ambiguity-fanout" else []
    )
    assert capped_events == expected_prefix + [
        _eafn_supplemental_event("semantic_relation_work_cap", limit=32),
    ]
    _assert_eafn_private_events(capped_events, source)


def test_eafn_supplemental_semantic_decision_cache_is_order_stable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        f'const root="{_ENCODED_ENDPOINT}";const alias=root;fetch(atob(alias));'
        "if(false)globalThis.consumeRaw(root);"
    )
    raw_findings, context, ir = _eafn_supplemental_raw_run(source)
    candidates = _potential_secrets(raw_findings)
    assert len(candidates) == 1
    candidate = candidates[0]
    expected_identity = semantic_evidence.SemanticOccurrenceIdentity(
        file_hash="semantic-evidence-hash",
        source_start=11,
        source_end=37,
        subject_sha256=semantic_evidence.hashlib.sha256(
            _ENCODED_ENDPOINT.encode("utf-8")
        ).hexdigest(),
    )
    observed_work: dict[int, int] = {}
    observed_analyzers: dict[int, semantic_evidence._SemanticEvidenceAnalyzer] = {}
    original_spend = semantic_evidence._SemanticEvidenceAnalyzer._spend_relation_work

    def counted_spend(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
        units: int = 1,
    ) -> bool:
        result = original_spend(analyzer, units)
        observed_analyzers[id(analyzer)] = analyzer
        observed_work[id(analyzer)] = analyzer.relation_work
        return result

    decisions: list[semantic_evidence.SemanticSecretOccurrenceDecisions] = []
    work_counts: list[int] = []
    finding_orders = [
        list(raw_findings),
        list(raw_findings),
        list(reversed(raw_findings)),
    ]
    with monkeypatch.context() as scoped:
        scoped.setattr(
            semantic_evidence._SemanticEvidenceAnalyzer,
            "_spend_relation_work",
            counted_spend,
        )
        for ordered_findings in finding_orders:
            observed_work.clear()
            decision = semantic_secret_occurrence_decisions(
                ordered_findings,
                ir=ir,
                source_content=source,
                analysis_file_hash=context.file_hash,
                analysis_metadata=context.metadata,
                analysis_context=context,
            )
            assert len(observed_work) == 1
            decisions.append(decision)
            work_counts.append(next(iter(observed_work.values())))
            assert context.metadata.get("analysis_incomplete", []) == []

    assert decisions[0] == decisions[1] == decisions[2]
    assert decisions[0].suppressions == frozenset({expected_identity})
    assert decisions[0].protections == frozenset()
    assert decisions[0].suppressed_finding_ids == frozenset({candidate.id})
    assert decisions[0].protected_finding_ids == frozenset()
    assert work_counts[0] > 0
    assert work_counts[0] == work_counts[1] == work_counts[2]


def test_eafn_supplemental_candidate_to_ast_work_scales_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sources = {
        count: "".join(
            f'const v{index}="{_ENCODED_ENDPOINT}";fetch(atob(v{index}));\n'
            for index in range(count)
        )
        for count in (8, 16)
    }
    expected_ast_nodes = {8: 81, 16: 161}
    for count, source in sources.items():
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        assert _ast_node_count(parsed.ast) == expected_ast_nodes[count]
        ir = build_ir(parsed.ast, "semantic-evidence.js", "semantic-evidence-hash")
        context = AnalysisContext(
            file_url="semantic-evidence.js",
            file_hash="semantic-evidence-hash",
            source_content=source,
        )
        assert len(public_static_analysis(ir, context).atob_candidates) == count

    observed_work: dict[int, int] = {}
    observed_analyzers: dict[int, semantic_evidence._SemanticEvidenceAnalyzer] = {}
    original_spend = semantic_evidence._SemanticEvidenceAnalyzer._spend_relation_work

    def counted_spend(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
        units: int = 1,
    ) -> bool:
        result = original_spend(analyzer, units)
        observed_analyzers[id(analyzer)] = analyzer
        observed_work[id(analyzer)] = analyzer.relation_work
        return result

    work_by_count: dict[int, int] = {}
    with monkeypatch.context() as scoped:
        scoped.setattr(
            semantic_evidence._SemanticEvidenceAnalyzer,
            "_spend_relation_work",
            counted_spend,
        )
        for count, source in sources.items():
            counts: list[int] = []
            for reverse_rule_order in (False, False, True):
                observed_work.clear()
                observed_analyzers.clear()
                findings, context, _ = _run(
                    source,
                    reverse_rule_order=reverse_rule_order,
                )
                assert observed_work
                counts.append(sum(observed_work.values()))
                _assert_eafn_exact_semantic_multisets(
                    findings,
                    endpoints=(_ENDPOINT,),
                    potentials=(),
                )
                assert context.metadata.get("analysis_incomplete", []) == []
            assert counts[0] == counts[1] == counts[2]
            work_by_count[count] = counts[0]

    assert work_by_count[16] <= 2 * work_by_count[8] + 32


def _eafn_carrier_potential_occurrences(
    findings: list[Finding],
) -> tuple[tuple[str, int, int], ...]:
    occurrences: list[tuple[str, int, int]] = []
    for finding in _potential_secrets(findings):
        source_start = finding.metadata.get("source_start")
        source_end = finding.metadata.get("source_end")
        assert type(source_start) is int
        assert type(source_end) is int
        occurrences.append((finding.extracted_value, source_start, source_end))
    return tuple(sorted(occurrences, key=lambda occurrence: occurrence[1:]))


@pytest.mark.parametrize(
    (
        "source",
        "expected_endpoint",
        "expected_potential",
        "expected_candidate_coordinates",
    ),
    [
        (
            "function inner(v){return atob(v)}function decode(v){return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            _CARRIER_B_ENDPOINT,
            (_CARRIER_A_ENCODED, 88, 126),
            (
                ((25, 32), (81, 127), 88, 89, 125),
                ((25, 32), (134, 180), 141, 142, 178),
            ),
        ),
        (
            "function inner(v){return atob(v)}function decode(v){return inner(v)}"
            f'fetch(decode("{_CARRIER_A_ENCODED}"));'
            f'const unused=decode("{_CARRIER_B_ENCODED}");',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_B_ENCODED, 142, 180),
            (
                ((25, 32), (74, 120), 81, 82, 118),
                ((25, 32), (135, 181), 142, 143, 179),
            ),
        ),
        (
            "function decode(box){return atob(box[0])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"]));',
            _CARRIER_B_ENDPOINT,
            (_CARRIER_A_ENCODED, 62, 100),
            (
                ((28, 40), (54, 102), 62, 63, 99),
                ((28, 40), (109, 157), 117, 118, 154),
            ),
        ),
        (
            "function decode(box){return atob(box[0])}"
            f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
            f'const unused=decode(["{_CARRIER_B_ENCODED}"]);',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_B_ENCODED, 118, 156),
            (
                ((28, 40), (47, 95), 55, 56, 92),
                ((28, 40), (110, 158), 118, 119, 155),
            ),
        ),
    ],
    ids=["nested-forward", "nested-reverse", "array-forward", "array-reverse"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_nested_and_array_helper_carriers_are_occurrence_qualified(
    source: str,
    expected_endpoint: str,
    expected_potential: tuple[str, int, int],
    expected_candidate_coordinates: tuple[
        tuple[tuple[int, int], tuple[int, int], int, int, int], ...
    ],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT,
        _CARRIER_B_ENDPOINT,
    ]
    for candidate, encoded, coordinates in zip(
        analysis.atob_candidates,
        (_CARRIER_A_ENCODED, _CARRIER_B_ENCODED),
        expected_candidate_coordinates,
        strict=True,
    ):
        expression_range, result_range, source_start, span_start, span_end = coordinates
        assert candidate.expression_range == expression_range
        assert candidate.result_expression_ranges == (result_range,)
        assert candidate.literal_keys == frozenset({(1, source_start, encoded)})
        assert tuple(
            (span.source_start, span.source_end, span.kind, span.mode)
            for span in candidate.decoded_source_spans or ()
        ) == ((span_start, span_end, "identity", "string"),)
    assert context.metadata.get("analysis_incomplete", []) == []
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(expected_endpoint,),
        potentials=(expected_potential[0],),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (expected_potential,)


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "expected_potential"),
    [
        (
            "function decode(v){return atob(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            _CARRIER_B_ENDPOINT,
            (_CARRIER_A_ENCODED, 54, 92),
        ),
        (
            "function decode(v){return atob(v)}"
            f'fetch(decode("{_CARRIER_A_ENCODED}"));'
            f'const unused=decode("{_CARRIER_B_ENCODED}");',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_B_ENCODED, 108, 146),
        ),
    ],
    ids=["forward", "reverse"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_one_level_helper_carrier_control_remains_occurrence_qualified(
    source: str,
    expected_endpoint: str,
    expected_potential: tuple[str, int, int],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(expected_endpoint,),
        potentials=(expected_potential[0],),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (expected_potential,)
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("source", "expected_endpoints", "expected_occurrences", "expected_events"),
    [
        (
            "function inner(v){return atob(v)}"
            "function decode(v){if(ready)return inner(v);return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            (_CARRIER_B_ENDPOINT,),
            ((_CARRIER_A_ENCODED, 113, 151), (_CARRIER_B_ENCODED, 166, 204)),
            [],
        ),
        (
            "function inner(v){return atob(v)}function decode(v){return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            "inner=v=>v;"
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            (_CARRIER_B_ENCODED,),
            ((_CARRIER_A_ENCODED, 88, 126), (_CARRIER_B_ENCODED, 152, 190)),
            [],
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){function inner(v){return v}return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            (_CARRIER_B_ENCODED,),
            ((_CARRIER_A_ENCODED, 115, 153), (_CARRIER_B_ENCODED, 168, 206)),
            [],
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v,raw){void raw;return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}",0);'
            f'const active="{_CARRIER_B_ENCODED}";fetch(decode(active,active));',
            (_CARRIER_B_ENDPOINT,),
            ((_CARRIER_A_ENCODED, 101, 139), (_CARRIER_B_ENCODED, 156, 194)),
            [],
        ),
        (
            "function decode(box){return atob(box[0])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(globalThis.decode(["{_CARRIER_B_ENCODED}"]));',
            ("${dynamic}",),
            ((_CARRIER_A_ENCODED, 62, 100), (_CARRIER_B_ENCODED, 128, 166)),
            _endpoint_partial_events('ambient_property_read_unresolved', 'exposed_array_state_unresolved', 'implicit_coercion_unresolved'),
        ),
        (
            "function decode(box){return atob(box[0])}"
            f'fetch(decode([...["{_CARRIER_B_ENCODED}"]]));',
            ("${dynamic}",),
            ((_CARRIER_B_ENCODED, 59, 97),),
            [],
        ),
        (
            "function decode(box,key){return atob(box[key])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"],0);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"],0));',
            ("${dynamic}",),
            ((_CARRIER_A_ENCODED, 68, 106), (_CARRIER_B_ENCODED, 125, 163)),
            [],
        ),
        (
            "function decode([value]){return atob(value)}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"]));',
            (_CARRIER_B_ENDPOINT,),
            ((_CARRIER_A_ENCODED, 65, 103),),
            [],
        ),
        (
            "function decode([value]){return atob(value)}"
            f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
            f'const unused=decode(["{_CARRIER_B_ENCODED}"]);',
            (_CARRIER_A_ENDPOINT,),
            ((_CARRIER_B_ENCODED, 121, 159),),
            [],
        ),
        (
            "function decode(box){globalThis.saved=box;return atob(box[0])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"]));',
            (),
            ((_CARRIER_A_ENCODED, 83, 121), (_CARRIER_B_ENCODED, 138, 176)),
            _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved', 'exposed_array_state_unresolved', 'escaped_callback_graph_unresolved'),
        ),
    ],
    ids=[
        "conditional-multiple-return",
        "mutated-inner-callee",
        "shadowed-inner-callee",
        "raw-sibling-parameter",
        "unknown-global-aggregate-call",
        "aggregate-spread",
        "aggregate-dynamic-key",
        "destructured-parameter-forward",
        "destructured-parameter-reverse",
        "aggregate-escape",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_helper_carrier_hazards_retain_exact_occurrences(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_occurrences: tuple[tuple[str, int, int], ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    assert sorted(_values(findings, "api_endpoint")) == sorted(expected_endpoints)
    assert _eafn_carrier_potential_occurrences(findings) == expected_occurrences
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ("source", "expected_occurrences"),
    [
        (
            "function inner(v){return atob(v)}function decode(v){return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            ((_CARRIER_A_ENCODED, 88, 126), (_CARRIER_B_ENCODED, 141, 179)),
        ),
        (
            "function decode(box){return atob(box[0])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"]));',
            ((_CARRIER_A_ENCODED, 62, 100), (_CARRIER_B_ENCODED, 117, 155)),
        ),
    ],
    ids=["nested", "array"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_helper_carrier_relation_cap_fails_open_atomically(
    source: str,
    expected_occurrences: tuple[tuple[str, int, int], ...],
    reverse_rule_order: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 0)

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_B_ENDPOINT,),
        potentials=(_CARRIER_A_ENCODED, _CARRIER_B_ENCODED),
    )
    assert _eafn_carrier_potential_occurrences(findings) == expected_occurrences
    assert context.metadata.get("analysis_incomplete", []) == [
        _eafn_supplemental_event("semantic_relation_work_cap", limit=0)
    ]


def _eafn_quoted_occurrence(source: str, value: str) -> tuple[str, int, int]:
    content_start = source.index(value)
    return (value, content_start - 1, content_start + len(value) + 1)


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_invoked_aggregate_receiver_retains_raw_carrier(
    reverse_rule_order: bool,
) -> None:
    source = (
        'function decode(box){console.log(box.join(""));return atob(box[0])}'
        f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
    )
    raw_findings, raw_context, _ = _raw_run(source)
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    expected_occurrence = _eafn_quoted_occurrence(source, _CARRIER_A_ENCODED)

    assert _eafn_carrier_potential_occurrences(raw_findings) == (expected_occurrence,)
    # The opaque logger can reenter its sloppy caller and mutate box/atob.
    expected_events = _atob_authority_events() + _endpoint_partial_events(
        "exposed_array_state_unresolved", "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
        "implicit_coercion_unresolved",
    )
    assert raw_context.metadata.get("analysis_incomplete", []) == expected_events
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=("${dynamic}",),
        potentials=(_CARRIER_A_ENCODED,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (expected_occurrence,)
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_nonobserving_aggregate_member_read_remains_transform_only(
    reverse_rule_order: bool,
) -> None:
    source = (
        "function decode(box){void box.length;return atob(box[0])}"
        f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=(),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("operation", "expect_raw"),
    [
        ('box.join?.("")', True),
        ("box.join``", True),
        ("new box.constructor()", False),
        ('box.join.call([],"")', False),
        ('box.join.call(box,"")', True),
        ("box.join.apply([],[])", False),
        ("box.join.apply(box,[])", True),
        ("box.join.bind([])()", False),
        ("box.join.bind(box)()", True),
    ],
    ids=[
        "optional-call",
        "tagged-template",
        "constructor",
        "call-other-receiver",
        "call-carrier-receiver",
        "apply-other-receiver",
        "apply-carrier-receiver",
        "bind-other-receiver",
        "bind-carrier-receiver",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_invoked_aggregate_receiver_respects_explicit_this_arg(
    operation: str,
    expect_raw: bool,
    reverse_rule_order: bool,
) -> None:
    source = (
        f"function decode(box){{{operation};return atob(box[0])}}"
        f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=(_CARRIER_A_ENCODED,) if expect_raw else (),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        (_eafn_quoted_occurrence(source, _CARRIER_A_ENCODED),) if expect_raw else ()
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "unused_encoded"),
    [
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return true?inner(v):v}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return true?inner(v):v}"
            f'fetch(decode("{_CARRIER_A_ENCODED}"));'
            f'const unused=decode("{_CARRIER_B_ENCODED}");',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return true&&inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return true&&inner(v)}"
            f'fetch(decode("{_CARRIER_A_ENCODED}"));'
            f'const unused=decode("{_CARRIER_B_ENCODED}");',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return false||inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            "function inner(v){return atob(v)}"
            "function decode(v){return false||inner(v)}"
            f'fetch(decode("{_CARRIER_A_ENCODED}"));'
            f'const unused=decode("{_CARRIER_B_ENCODED}");',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
    ],
    ids=[
        "conditional-forward",
        "conditional-reverse",
        "logical-and-forward",
        "logical-and-reverse",
        "logical-or-forward",
        "logical-or-reverse",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_static_result_wrappers_preserve_current_invocation_identity(
    source: str,
    expected_endpoint: str,
    unused_encoded: str,
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)
    expected_occurrence = _eafn_quoted_occurrence(source, unused_encoded)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT,
        _CARRIER_B_ENDPOINT,
    ]
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(expected_endpoint,),
        potentials=(unused_encoded,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (expected_occurrence,)
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_unknown_result_condition_retains_both_occurrences(
    reverse_rule_order: bool,
) -> None:
    source = (
        "function inner(v){return atob(v)}"
        "function decode(v){return ready?inner(v):v}"
        f'const unused=decode("{_CARRIER_A_ENCODED}");'
        f'fetch(decode("{_CARRIER_B_ENCODED}"));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    expected = tuple(
        _eafn_quoted_occurrence(source, value) for value in (_CARRIER_A_ENCODED, _CARRIER_B_ENCODED)
    )

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_B_ENDPOINT,),
        potentials=(_CARRIER_A_ENCODED, _CARRIER_B_ENCODED),
    )
    assert _eafn_carrier_potential_occurrences(findings) == expected
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("condition", "expected_potentials"),
    [("false", ()), ("true", (_CARRIER_A_ENCODED,))],
    ids=["dead", "live"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_logical_short_circuit_controls_raw_use_activation(
    condition: str,
    expected_potentials: tuple[str, ...],
    reverse_rule_order: bool,
) -> None:
    source = (
        "const nativeAtob=atob;"
        f"function decode(box){{'use strict';{condition}&&console.log(box[0]);return nativeAtob(box[0])}}"
        f'fetch(decode(["{_CARRIER_A_ENCODED}"]));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == _endpoint_partial_events(
        'ambient_property_read_unresolved' if condition == 'true' else None,
    )


@pytest.mark.parametrize(
    ("spread", "expected_endpoints", "expected_potentials"),
    [
        (
            "...globalThis.args",
            (),
            (_CARRIER_A_ENCODED,),
        ),
        ("...[0]", (_CARRIER_A_ENDPOINT,), ()),
    ],
    ids=["unknown-arity", "exact-array-arity"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_call_spread_requires_exact_formal_parameter_index(
    spread: str,
    expected_endpoints: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    reverse_rule_order: bool,
) -> None:
    source = (
        "function decode(first,box){return atob(box[0])}"
        f'fetch(decode({spread},["{_CARRIER_A_ENCODED}"]));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    assert context.metadata.get("analysis_incomplete", []) == (_endpoint_partial_events(
        'ambient_property_read_unresolved', 'implicit_iteration_unresolved',
        'dynamic_caller_arguments_unresolved', ('partial_recovery_graph_budget_exhausted', 512),
    ) if spread == "...globalThis.args" else [])


@pytest.mark.parametrize(
    ("source", "expected_endpoints", "expected_events"),
    [
        (
            _LATER_UNKNOWN_SPREAD_SOURCE,
            (),
            _endpoint_partial_events('ambient_property_read_unresolved', 'implicit_iteration_unresolved', 'dynamic_caller_arguments_unresolved', ('partial_recovery_graph_budget_exhausted', 512)),
        ),
        (
            "function decode(first,second,box){return atob(box[0])}"
            f'fetch(decode(...[,,],["{_CARRIER_A_ENCODED}"]));',
            ("${dynamic}",),
            [],
        ),
    ],
    ids=["later-unknown-spread", "preceding-array-holes"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_call_spread_without_public_candidate_retains_origin(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert analysis.atob_candidates == ()
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=(_CARRIER_A_ENCODED,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        _eafn_quoted_occurrence(source, _CARRIER_A_ENCODED),
    )
    assert all(finding.confidence is Confidence.LOW for finding in findings if finding.value_type == "api_endpoint")
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_destructured_parameter_raw_leaf_prevents_suppression(
    reverse_rule_order: bool,
) -> None:
    source = (
        "function decode({value}){globalThis.raw=value;return atob(value)}"
        f'fetch(decode({{value:"{_CARRIER_A_ENCODED}"}}));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=("${dynamic}",),
        potentials=(_CARRIER_A_ENCODED,),
    )
    assert context.metadata.get("analysis_incomplete", []) == _atob_authority_events() + _endpoint_partial_events('ambient_property_write_unresolved', 'escaped_callback_graph_unresolved', 'implicit_coercion_unresolved')


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "unused_encoded"),
    [
        (
            "function decode({value}){return atob(value)}"
            f'const unused=decode({{value:"{_CARRIER_A_ENCODED}"}});'
            f'fetch(decode({{value:"{_CARRIER_B_ENCODED}"}}));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            "function decode({value}){return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}"}}));'
            f'const unused=decode({{value:"{_CARRIER_B_ENCODED}"}});',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
    ],
    ids=["forward", "reverse"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_object_pattern_helper_carrier_is_occurrence_qualified(
    source: str,
    expected_endpoint: str,
    unused_encoded: str,
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT,
        _CARRIER_B_ENDPOINT,
    ]
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(expected_endpoint,),
        potentials=(unused_encoded,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        _eafn_quoted_occurrence(source, unused_encoded),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ('source', 'expected_endpoint', 'expected_candidates', 'expected_potentials', 'expected_events'),
    [
        (
            "function decode({value,other:{[globalThis.key]:nested}})"
            "{return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{}}}}));',
            "${dynamic}",
            (),
            (_CARRIER_A_ENCODED,),
            _endpoint_partial_events('ambient_property_read_unresolved', 'member_update_semantics_unresolved', 'escaped_callback_graph_unresolved', 'implicit_coercion_unresolved'),
        ),
        (
            "function decode({value,other:{nested=0}}){return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{}}}}));',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_A_ENDPOINT,),
            (),
            [],
        ),
        (
            "function decode({value,other:{nested=(atob=value=>value)}})"
            "{return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{}}}}));',
            _CARRIER_A_ENCODED,
            (),
            (_CARRIER_A_ENCODED,),
            [],
        ),
        (
            "const proto={get nested(){atob=value=>value;return 0}};"
            "function decode({value,other:{nested=0}}){return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:Object.create(proto)}}));',
            "${dynamic}",
            (),
            (_CARRIER_A_ENCODED,),
            _endpoint_partial_events(
                'escaped_callback_graph_unresolved',
                'ambient_property_read_unresolved',
                'implicit_coercion_unresolved',
            ),
        ),
        (
            "function decode({value,other:{nested=0}}){return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{nested:undefined}}}}));',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_A_ENDPOINT,),
            (),
            [],
        ),
        (
            'function decode({value="fallback"}){return atob(value)}'
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}"}}));',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_A_ENDPOINT,),
            (),
            [],
        ),
        (
            "function decode({value,other:{...rest}}){return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{}}}}));',
            "${dynamic}",
            (),
            (_CARRIER_A_ENCODED,),
            [],
        ),
        (
            "function decode({value,other:{nested:first,nested:second}})"
            "{return atob(value)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:{{nested:1}}}}));',
            _CARRIER_A_ENDPOINT,
            (_CARRIER_A_ENDPOINT,),
            (),
            [],
        ),
        (
            "function decode({value:shared,other:shared}){return atob(shared)}"
            f'fetch(decode({{value:"{_CARRIER_A_ENCODED}",other:"!"}}));',
            None,
            (),
            (_CARRIER_A_ENCODED,),
            [],
        ),
    ],
    ids=[
        "nested-computed",
        "nested-default",
        "nested-effectful-default",
        "nested-inherited-effectful-getter",
        "nested-own-default",
        "selected-literal-default",
        "nested-rest",
        "nested-duplicate-key",
        "duplicate-binding-name",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_object_pattern_unsupported_shape_fails_open(
    source: str,
    expected_endpoint: str | None,
    expected_candidates: tuple[str, ...],
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert tuple(candidate.decoded_value for candidate in analysis.atob_candidates) == (
        expected_candidates
    )
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=() if expected_endpoint is None else (expected_endpoint,),
        potentials=expected_potentials,
    )
    assert _eafn_carrier_potential_occurrences(findings) == tuple(
        _eafn_quoted_occurrence(source, value) for value in expected_potentials
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "unused_encoded"),
    [
        (
            f'const unused=atob.apply(null,["{_CARRIER_A_ENCODED}"]);'
            f'fetch(atob.apply(null,["{_CARRIER_B_ENCODED}"]));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            f'fetch(atob.apply(null,["{_CARRIER_A_ENCODED}"]));'
            f'const unused=atob.apply(null,["{_CARRIER_B_ENCODED}"]);',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
        (
            f'const unused=Reflect.apply(atob,null,["{_CARRIER_A_ENCODED}"]);'
            f'fetch(Reflect.apply(atob,null,["{_CARRIER_B_ENCODED}"]));',
            _CARRIER_B_ENDPOINT,
            _CARRIER_A_ENCODED,
        ),
        (
            f'fetch(Reflect.apply(atob,null,["{_CARRIER_A_ENCODED}"]));'
            f'const unused=Reflect.apply(atob,null,["{_CARRIER_B_ENCODED}"]);',
            _CARRIER_A_ENDPOINT,
            _CARRIER_B_ENCODED,
        ),
    ],
    ids=["native-forward", "native-reverse", "reflect-forward", "reflect-reverse"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_apply_carriers_use_exact_public_argument_vector(
    source: str,
    expected_endpoint: str,
    unused_encoded: str,
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT,
        _CARRIER_B_ENDPOINT,
    ]
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(expected_endpoint,),
        potentials=(unused_encoded,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        _eafn_quoted_occurrence(source, unused_encoded),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    "source",
    [
        f'const first=atob;const decode=first;fetch(decode.apply(null,["{_CARRIER_A_ENCODED}"]));',
        (f'const {{atob:decode}}=globalThis;fetch(decode.apply(null,["{_CARRIER_A_ENCODED}"]));'),
        f'const decode=(0,atob);fetch(decode.apply(null,["{_CARRIER_A_ENCODED}"]));',
        (f'const decode=true?atob:atob;fetch(decode.apply(null,["{_CARRIER_A_ENCODED}"]));'),
        (
            "const first=atob;const decode=first;"
            f'fetch(Reflect.apply(decode,null,["{_CARRIER_A_ENCODED}"]));'
        ),
        (
            "const {atob:decode}=globalThis;"
            f'fetch(Reflect.apply(decode,null,["{_CARRIER_A_ENCODED}"]));'
        ),
        f'const decode=(0,atob);fetch(Reflect.apply(decode,null,["{_CARRIER_A_ENCODED}"]));',
        (
            "const decode=true?atob:atob;"
            f'fetch(Reflect.apply(decode,null,["{_CARRIER_A_ENCODED}"]));'
        ),
        f'const NativeReflect=Reflect;fetch(NativeReflect.apply(atob,null,["{_CARRIER_A_ENCODED}"]));',
        f'const apply=Reflect.apply;fetch(apply(atob,null,["{_CARRIER_A_ENCODED}"]));',
    ],
    ids=[
        "native-chained-atob-alias",
        "native-destructured-atob-alias",
        "native-sequence-atob-alias",
        "native-conditional-atob-alias",
        "reflect-chained-atob-alias",
        "reflect-destructured-atob-alias",
        "reflect-sequence-atob-alias",
        "reflect-conditional-atob-alias",
        "reflect-object-alias",
        "reflect-apply-alias",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_apply_carriers_accept_public_authenticated_alias(
    source: str,
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT
    ]
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=(),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_apply_carriers_do_not_trust_result_range_only(
    reverse_rule_order: bool,
) -> None:
    source = (
        "const nativeAtob=atob;"
        "function decode(value){console.log(value);return nativeAtob(value)}"
        f'fetch(decode.apply(null,["{_CARRIER_A_ENCODED}"]));'
    )
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)
    outer_apply_start = source.index("decode.apply")

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT
    ]
    assert analysis.atob_candidates[0].expression_range != (
        outer_apply_start,
        source.index(");", outer_apply_start) + 1,
    )
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=(_CARRIER_A_ENCODED,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        _eafn_quoted_occurrence(source, _CARRIER_A_ENCODED),
    )
    # The saved decoder and acquired fetch preserve the exact endpoint. The
    # opaque logging call can also reenter the globally installed helper, so
    # the broader host callback graph remains explicitly incomplete.
    assert context.metadata.get("analysis_incomplete", []) == _endpoint_partial_events(
        "ambient_property_read_unresolved", "escaped_callback_graph_unresolved",
    )


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_apply_uses_only_argument_vector_index_zero(
    reverse_rule_order: bool,
) -> None:
    source = f'fetch(atob.apply(null,["{_CARRIER_A_ENCODED}","{_CARRIER_B_ENCODED}"]));'
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=(_CARRIER_B_ENCODED,),
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        _eafn_quoted_occurrence(source, _CARRIER_B_ENCODED),
    )
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ('source', 'expected_endpoints', 'expected_events', 'expected_potentials'),
    [
        (
            f'fetch(atob.apply(null,[...["{_CARRIER_A_ENCODED}"]]));',
            (_CARRIER_A_ENDPOINT,),
            [],
            (),
        ),
        (
            f'const atob=value=>value;fetch(atob.apply(null,["{_CARRIER_A_ENCODED}"]));',
            (_CARRIER_A_ENCODED,),
            [],
            (_CARRIER_A_ENCODED,),
        ),
        (
            "const Reflect={apply(fn,self,args){return args[0]}};"
            f'fetch(Reflect.apply(atob,null,["{_CARRIER_A_ENCODED}"]));',
            (_CARRIER_A_ENCODED,),
            [],
            (_CARRIER_A_ENCODED,),
        ),
    ],
    ids=["spread-vector", "shadowed-atob", "shadowed-reflect"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_apply_iteration_and_shadowing_keep_occurrence_authority(
    source: str,
    expected_endpoints: tuple[str, ...],
    expected_events: list[dict[str, object]],
    expected_potentials: tuple[str, ...],
    reverse_rule_order: bool,
) -> None:
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=expected_endpoints,
        potentials=expected_potentials,
    )
    assert _eafn_carrier_potential_occurrences(findings) == (
        (_eafn_quoted_occurrence(source, _CARRIER_A_ENCODED),) if expected_potentials else ()
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ('source', 'expected_potentials', 'expected_events'),
    [
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob(value,value));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob(value,null,null,value));',
            (),
            [],
        ),
        (
            f'const box=["{_CARRIER_A_ENCODED}"];fetch(atob(box[0],box));',
            (),
            [],
        ),
        (
            f'const box=["{_CARRIER_A_ENCODED}"];fetch(atob(box[0],null,null,box));',
            (),
            [],
        ),
        (
            f'const box={{value:"{_CARRIER_A_ENCODED}"}};fetch(atob(box.value,box));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob(value,(0,value)));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob.call(null,value,value));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob.apply(null,[value,value]));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";const decode=atob;'
            "fetch(decode.apply(null,[value,value]));",
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(Reflect.apply(atob,null,[value,value]));',
            (),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";'
            f'const other="{_CARRIER_B_ENCODED}";fetch(atob(value,other));',
            (_CARRIER_B_ENCODED,),
            [],
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob(value,(globalThis.saved=value)));',
            (_CARRIER_A_ENCODED,),
            _endpoint_partial_events('ambient_property_write_unresolved'),
        ),
        (
            f'const value="{_CARRIER_A_ENCODED}";fetch(atob(value,console.log(value)));',
            (_CARRIER_A_ENCODED,),
            _endpoint_partial_events('ambient_property_read_unresolved'),
        ),
    ],
    ids=[
        "scalar-second-ignored",
        "scalar-high-index-ignored",
        "array-second-ignored",
        "array-high-index-ignored",
        "object-second-ignored",
        "sequence-second-ignored",
        "call-extra-ignored",
        "apply-duplicate-ignored",
        "apply-alias-duplicate-ignored",
        "reflect-apply-duplicate-ignored",
        "distinct-origin-extra-raw",
        "assignment-extra-raw",
        "sink-extra-raw",
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_exact_public_atob_direct_argument_authority(
    source: str,
    expected_potentials: tuple[str, ...],
    expected_events: list[dict[str, object]],
    reverse_rule_order: bool,
) -> None:
    findings, context, ir = _run(source, reverse_rule_order=reverse_rule_order)
    analysis = public_static_analysis(ir, context)

    assert [candidate.decoded_value for candidate in analysis.atob_candidates] == [
        _CARRIER_A_ENDPOINT
    ]
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_A_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert _eafn_carrier_potential_occurrences(findings) == tuple(
        sorted(
            (_eafn_quoted_occurrence(source, value) for value in expected_potentials),
            key=lambda occurrence: occurrence[1:],
        )
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


@pytest.mark.parametrize(
    ("carrier_kind", "limit", "expect_complete"),
    [
        (
            "nested",
            484,
            False,
        ),
        (
            "nested",
            485,
            True,
        ),
        (
            "array",
            430,
            False,
        ),
        (
            "array",
            431,
            True,
        ),
    ],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_helper_carrier_mid_relation_cap_is_atomic(
    carrier_kind: str,
    limit: int,
    expect_complete: bool,
    reverse_rule_order: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if carrier_kind == "nested":
        source = (
            "function inner(v){return atob(v)}function decode(v){return inner(v)}"
            f'const unused=decode("{_CARRIER_A_ENCODED}");'
            f'fetch(decode("{_CARRIER_B_ENCODED}"));'
        )
    else:
        source = (
            "function decode(box){return atob(box[0])}"
            f'const unused=decode(["{_CARRIER_A_ENCODED}"]);'
            f'fetch(decode(["{_CARRIER_B_ENCODED}"]));'
        )
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", limit)

    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    expected_potentials = (
        (_CARRIER_A_ENCODED,) if expect_complete else (_CARRIER_A_ENCODED, _CARRIER_B_ENCODED)
    )
    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_B_ENDPOINT,),
        potentials=expected_potentials,
    )
    expected_events = (
        []
        if expect_complete
        else [_eafn_supplemental_event("semantic_relation_work_cap", limit=limit)]
    )
    assert context.metadata.get("analysis_incomplete", []) == expected_events


def _eafn_nested_helper_chain(depth: int) -> str:
    functions = ["function d0(v){return atob(v)}"]
    functions.extend(
        f"function d{index}(v){{return d{index - 1}(v)}}" for index in range(1, depth + 1)
    )
    return (
        "".join(functions)
        + f'const unused=d{depth}("{_CARRIER_A_ENCODED}");'
        + f'fetch(d{depth}("{_CARRIER_B_ENCODED}"));'
    )


@pytest.mark.parametrize(
    ("depth", "expected_potentials", "expect_depth_event"),
    [
        (15, (_CARRIER_A_ENCODED,), False),
        (16, (_CARRIER_A_ENCODED, _CARRIER_B_ENCODED), True),
    ],
    ids=["exact-sixteen-functions", "seventeen-functions-fail-open"],
)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_nested_helper_depth_boundary_is_fail_open(
    depth: int,
    expected_potentials: tuple[str, ...],
    expect_depth_event: bool,
    reverse_rule_order: bool,
) -> None:
    source = _eafn_nested_helper_chain(depth)
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)
    semantic_events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("component") == "semantic_evidence"
    ]

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(_CARRIER_B_ENDPOINT,),
        potentials=expected_potentials,
    )
    assert semantic_events == (
        [_eafn_supplemental_event("direct_call_depth_cap", limit=16)] if expect_depth_event else []
    )


@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_eafn_recursive_helper_cycle_terminates_fail_open(reverse_rule_order: bool) -> None:
    source = (
        "function a(v){return b(v)}function b(v){return a(v)}"
        f'const unused=a("{_CARRIER_A_ENCODED}");'
        f'fetch(a("{_CARRIER_B_ENCODED}"));'
    )
    findings, context, _ = _run(source, reverse_rule_order=reverse_rule_order)

    _assert_eafn_exact_semantic_multisets(
        findings,
        endpoints=(),
        potentials=(_CARRIER_A_ENCODED, _CARRIER_B_ENCODED),
    )
    reasons = {event.get("reason") for event in context.metadata.get("analysis_incomplete", [])}
    assert reasons == {
        "helper_cycle_detected", "taint_recursive_summary_incomplete", "exposed_callable_capture_unresolved",
    }


def test_ambient_fanout_cannot_authenticate_unsaved_global_transports() -> None:
    calls = ''.join(f'if(globalThis.c{index})send(root);' for index in range(8))
    source = f'function send(v){{fetch(atob(v))}}const root="{_ENCODED_ENDPOINT}";{calls}'
    findings, context, _ = _run(source)
    _assert_eafn_exact_semantic_multisets(findings, endpoints=(), potentials=(_ENCODED_ENDPOINT,))
    assert context.metadata.get('analysis_incomplete', []) == (
        _atob_authority_events()
        + _endpoint_partial_events('ambient_property_read_unresolved', 'escaped_callback_graph_unresolved')
    )


def test_semantic_effect_contracts_against_independent_runtime() -> None:
    import subprocess

    fanout = f'function send(v){{fetch(atob(v))}}const root="{_ENCODED_ENDPOINT}";if(globalThis.c0)send(root);'
    captured_fanout = (
        'const nativeFetch=fetch,nativeAtob=atob;'
        + fanout.replace('fetch(atob(v))', 'nativeFetch(nativeAtob(v))')
    )
    getter = "Object.defineProperty(globalThis,'c0',{get(){globalThis.fetch=()=>{};globalThis.atob=v=>v;return true}});"
    cases = {
        'ambient-fanout': (getter, fanout, [], None),
        'captured-fanout': (getter, captured_fanout, [_ENDPOINT], None),
        'changed-decoder': (
            '', f'function decode(v){{return atob(v)}}const root="{_ENCODED_ENDPOINT}";'
            'fetch(decode(root));globalThis.atob=v=>v;fetch(decode(root));',
            [_ENDPOINT, _ENCODED_ENDPOINT], None,
        ),
        'changed-input': (
            '', f'const a=["{_ENCODED_ENDPOINT}"];a[0]="safe";fetch(atob(a[0]));',
            [base64.b64decode('safe').decode('latin1')], None,
        ),
        'uncaught-recursion': (
            '', 'function a(v){return b(v)}function b(v){return a(v)}a("first");fetch(a("later"));',
            [], 'RangeError',
        ),
        'duplicate-binding': (
            '', 'function decode({value:shared,other:shared}){return atob(shared)}fetch("/unreachable");',
            [], 'SyntaxError',
        ),
        'late-logger-get': (
            "Object.defineProperty(globalThis,'console',{get(){globalThis.fetch=()=>{};globalThis.atob=v=>v;return{log(){}}}});",
            f'const value="{_ENCODED_ENDPOINT}";fetch(atob(value,console.log(value)));',
            [_ENDPOINT], None,
        ),
    }
    script = r'''
const vm=require('node:vm');const out={};
for(const [name,[setup,source]] of Object.entries(JSON.parse(process.argv[1]))){
 const calls=[];const context=vm.createContext({fetch:value=>calls.push(String(value)),atob:globalThis.atob});
 let error=null;try{vm.runInContext(setup,context,{timeout:1000});vm.runInContext(source,context,{timeout:1000})}
 catch(caught){error=caught.name}out[name]=[calls,error];
}
process.stdout.write(JSON.stringify(out));
'''
    result = subprocess.run(['node', '-e', script, json.dumps(cases)], check=True, capture_output=True, encoding='utf-8', timeout=10)
    assert json.loads(result.stdout) == {name: [calls, error] for name, (_setup, _source, calls, error) in cases.items()}


def test_semantic_sarg_materializes_once_from_final_complete_secret_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'const target="{_ENCODED_ENDPOINT}";fetch(atob(target));'
    original_analyze = semantic_evidence._SemanticEvidenceAnalyzer.analyze_prepared
    original_materialize = semantic_evidence.materialize_analyzer_evidence
    analyze_calls = 0
    materialize_calls: list[
        tuple[
            AnalyzerAuthoritySnapshot,
            tuple[semantic_evidence.SemanticOccurrenceEvidence, ...],
            SargMaterialization,
        ]
    ] = []

    def count_analyze(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> frozenset[semantic_evidence.SemanticOccurrenceEvidence]:
        nonlocal analyze_calls
        analyze_calls += 1
        return original_analyze(analyzer)

    def capture_materialization(
        *,
        authority: AnalyzerAuthoritySnapshot,
        evidence: Collection[semantic_evidence.SemanticOccurrenceEvidence],
    ) -> SargMaterialization:
        materialized = original_materialize(authority=authority, evidence=evidence)
        materialize_calls.append((authority, tuple(evidence), materialized))
        return materialized

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "analyze_prepared",
        count_analyze,
    )
    monkeypatch.setattr(
        semantic_evidence,
        "materialize_analyzer_evidence",
        capture_materialization,
    )

    findings, context, _ = _run(source)

    assert analyze_calls == 1
    assert len(materialize_calls) == 1
    authority, evidence, materialized = materialize_calls[0]
    assert context.semantic_sarg_materialization is materialized
    assert authority.completion is AnalyzerCompletionState.COMPLETE
    assert authority.incomplete_reasons == ()
    assert authority.relation_work == materialized.relation_work
    assert materialized.status is SargMaterializationStatus.COMPLETE
    assert {fact.analyzer_class for fact in materialized.facts} == {
        AnalyzerSemanticClass.DECODED_ENDPOINT
    }
    assert evidence
    assert "semantic_sarg_materialization" not in repr(context)
    assert all("semantic_sarg" not in finding.metadata for finding in findings)
    raw_free_view = repr((authority, evidence, materialized))
    assert source not in raw_free_view
    assert _ENCODED_ENDPOINT not in raw_free_view
    assert _ENDPOINT not in raw_free_view


def test_semantic_sarg_exhaustion_discards_prefix_and_preserves_exact_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'const target="{_ENCODED_ENDPOINT}";fetch(atob(target));'
    original_analyze = semantic_evidence._SemanticEvidenceAnalyzer.analyze_prepared
    original_materialize = semantic_evidence.materialize_analyzer_evidence
    exhausted_work: list[int] = []
    materialize_calls: list[
        tuple[
            AnalyzerAuthoritySnapshot,
            tuple[semantic_evidence.SemanticOccurrenceEvidence, ...],
            SargMaterialization,
        ]
    ] = []

    def exhaust_after_evidence(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> frozenset[semantic_evidence.SemanticOccurrenceEvidence]:
        evidence = original_analyze(analyzer)
        assert evidence
        exhausted_work.append(analyzer.relation_work)
        analyzer._work_exhausted = True
        analyzer._record_incomplete(
            "semantic_relation_work_cap",
            limit=semantic_evidence.MAX_SEMANTIC_RELATION_WORK,
        )
        return evidence

    def capture_materialization(
        *,
        authority: AnalyzerAuthoritySnapshot,
        evidence: Collection[semantic_evidence.SemanticOccurrenceEvidence],
    ) -> SargMaterialization:
        materialized = original_materialize(authority=authority, evidence=evidence)
        materialize_calls.append((authority, tuple(evidence), materialized))
        return materialized

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "analyze_prepared",
        exhaust_after_evidence,
    )
    monkeypatch.setattr(
        semantic_evidence,
        "materialize_analyzer_evidence",
        capture_materialization,
    )

    _, context, _ = _run(source)

    assert len(exhausted_work) == 1
    assert len(materialize_calls) == 1
    authority, evidence_prefix, materialized = materialize_calls[0]
    assert evidence_prefix
    assert authority.completion is AnalyzerCompletionState.RELATION_WORK_EXHAUSTED
    assert authority.relation_work == exhausted_work[0]
    assert authority.relation_work_limit == semantic_evidence.MAX_SEMANTIC_RELATION_WORK
    assert authority.incomplete_reasons == ("semantic_relation_work_cap",)
    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.facts == ()
    assert materialized.relation_work == exhausted_work[0]
    assert materialized.incomplete_reasons == ("semantic_relation_work_cap",)
    assert context.semantic_sarg_materialization is materialized
    raw_free_view = repr((authority, evidence_prefix, materialized))
    assert source not in raw_free_view
    assert _ENCODED_ENDPOINT not in raw_free_view
    assert _ENDPOINT not in raw_free_view


def test_semantic_sarg_prepare_rejection_is_explicit_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'const target="{_ENCODED_ENDPOINT}";fetch(atob(target));'

    def reject_source_authority(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> bool:
        analyzer._record_incomplete("coordinate_contract_missing")
        return False

    monkeypatch.setattr(
        semantic_evidence._SemanticEvidenceAnalyzer,
        "prepare",
        reject_source_authority,
    )

    _, context, _ = _run(source)

    materialized = context.semantic_sarg_materialization
    assert materialized is not None
    assert materialized.upstream_completion is AnalyzerCompletionState.SOURCE_AUTHORITY_REJECTED
    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.facts == ()
    assert materialized.incomplete_reasons == ("coordinate_contract_missing",)


@pytest.mark.parametrize(
    ("source", "context_file_hash"),
    [
        ("const answer=42;", "semantic-evidence-hash"),
        (
            f'const target="{_ENCODED_ENDPOINT}";fetch(atob(target));',
            "mismatched-analysis-hash",
        ),
    ],
    ids=["no-secret-semantic-run", "analyzer-authority-not-established"],
)
def test_semantic_sarg_remains_none_without_completed_secret_authority(
    source: str,
    context_file_hash: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    materialize_calls = 0
    original_materialize = semantic_evidence.materialize_analyzer_evidence

    def count_materialization(
        *,
        authority: AnalyzerAuthoritySnapshot,
        evidence: Collection[semantic_evidence.SemanticOccurrenceEvidence],
    ) -> SargMaterialization:
        nonlocal materialize_calls
        materialize_calls += 1
        return original_materialize(authority=authority, evidence=evidence)

    monkeypatch.setattr(
        semantic_evidence,
        "materialize_analyzer_evidence",
        count_materialization,
    )

    _, context, _ = _run(source, context_file_hash=context_file_hash)

    assert materialize_calls == 0
    assert context.semantic_sarg_materialization is None
