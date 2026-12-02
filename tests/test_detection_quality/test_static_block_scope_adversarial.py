"""ES2022 static-block, local-receiver, and browser-source scope regressions."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from tests.fixtures.wpa_lane_support import authenticated

_ENCODED_ENDPOINT = "L2FwaS9hZG1pbi1leHBvcnQ="


def _analyze(
    source: str,
) -> tuple[list[RuleResult], list[RuleResult]]:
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
    endpoints = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    flows = list(TaintFlowDetector().match(ir, context))
    return endpoints, flows


def _endpoint_values(findings: list[RuleResult], value_type: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in findings
        if finding.value_type == value_type
    }


@pytest.mark.parametrize(
    ("source", "value_type", "forbidden_value"),
    [
        (
            'class C { static { let fetch=x=>x; fetch("/api/not-http"); } }',
            "api_endpoint",
            "/api/not-http",
        ),
        (
            "class C { static { const WebSocket=function(){}; "
            'new WebSocket("wss://evil.example/ws"); } }',
            "websocket_url",
            "wss://evil.example/ws",
        ),
        (
            "class C { static { var atob=x=>x; "
            f'fetch(atob("{_ENCODED_ENDPOINT}"));'
            " } }",
            "api_endpoint",
            "/api/admin-export",
        ),
    ],
)
def test_static_block_local_native_shadows_do_not_emit_network_findings(
    source: str,
    value_type: str,
    forbidden_value: str,
) -> None:
    endpoints, _ = _analyze(source)
    assert forbidden_value not in _endpoint_values(endpoints, value_type)


def test_static_block_var_bindings_do_not_hide_following_browser_natives() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            static {{
                var fetch = x => x;
                var WebSocket = function() {{}};
                var atob = x => x;
            }}
        }}
        fetch("/api/real");
        new WebSocket("wss://example.test/real");
        fetch(atob("{_ENCODED_ENDPOINT}"));
        """
    )
    assert {"/api/real", "/api/admin-export"} <= _endpoint_values(
        endpoints,
        "api_endpoint",
    )
    assert "wss://example.test/real" in _endpoint_values(
        endpoints,
        "websocket_url",
    )


def test_static_block_genuine_browser_source_is_analyzed() -> None:
    _, flows = _analyze(
        "class C { static { document.body.innerHTML=location.hash; } }"
    )
    assert len(flows) == 1
    assert flows[0].metadata.get("source_kind") == "location"


def test_static_block_local_location_shadow_remains_local() -> None:
    _, flows = _analyze(
        """
        class C {
            static {
                var location = {hash: "safe"};
                document.body.innerHTML = location.hash;
            }
            method() {
                document.body.innerHTML = location.hash;
            }
        }
        document.body.innerHTML = location.hash;
        """
    )
    assert len(flows) == 2
    assert all(flow.metadata.get("source_kind") == "location" for flow in flows)


def test_static_block_local_fetch_does_not_leak_into_class_methods() -> None:
    endpoints, _ = _analyze(
        """
        class C {
            static { var fetch = x => x; }
            method() { fetch("/api/method-real"); }
        }
        """
    )
    assert "/api/method-real" in _endpoint_values(endpoints, "api_endpoint")


def test_static_block_global_mutation_affects_following_program_code() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            static {{ window.atob = value => "/safe"; }}
        }}
        fetch(atob("{_ENCODED_ENDPOINT}"));
        """
    )
    assert "/api/admin-export" not in _endpoint_values(endpoints, "api_endpoint")


def test_static_block_statements_share_one_source_ordered_environment() -> None:
    endpoints, _ = _analyze(
        """
        class C {
            static {
                const api = fetch;
                api("/api/static-real");
            }
        }
        """
    )
    assert "/api/static-real" in _endpoint_values(endpoints, "api_endpoint")


def test_static_fields_execute_in_order_and_propagate_global_mutation() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            static x = (window.atob = value => "/safe");
            static y = fetch(atob("{_ENCODED_ENDPOINT}"));
        }}
        """
    )
    assert "/api/admin-export" not in _endpoint_values(endpoints, "api_endpoint")


def test_instance_field_mutation_is_not_applied_during_class_definition() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            field = (window.atob = value => "/safe");
        }}
        fetch(atob("{_ENCODED_ENDPOINT}"));
        """
    )
    assert "/api/admin-export" in _endpoint_values(endpoints, "api_endpoint")


def test_all_computed_keys_precede_static_endpoint_mutation() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            static mutation = (window.atob = value => "/safe");
            [fetch(atob("{_ENCODED_ENDPOINT}"))]() {{}}
        }}
        """
    )
    assert "/api/admin-export" in _endpoint_values(endpoints, "api_endpoint")


def test_computed_key_mutation_precedes_all_static_endpoint_initializers() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            static request = fetch(atob("{_ENCODED_ENDPOINT}"));
            [(window.atob = value => "/safe")]() {{}}
        }}
        """
    )
    assert "/api/admin-export" not in _endpoint_values(
        endpoints,
        "api_endpoint",
    )


def test_dormant_method_uses_final_static_endpoint_snapshot() -> None:
    endpoints, _ = _analyze(
        f"""
        class C {{
            request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
            static mutation = (window.atob = value => "/safe");
        }}
        """
    )
    assert "/api/admin-export" not in _endpoint_values(
        endpoints,
        "api_endpoint",
    )


def test_all_computed_keys_precede_static_taint_mutation() -> None:
    _, flows = _analyze(
        """
        let input = location.hash;
        class C {
            static mutation = (input = "safe");
            [document.body.innerHTML = input]() {}
        }
        """
    )
    assert len(flows) == 1


def test_computed_key_mutation_precedes_all_static_taint_initializers() -> None:
    _, flows = _analyze(
        """
        let input = location.hash;
        class C {
            static render = (document.body.innerHTML = input);
            [(input = "safe")]() {}
        }
        """
    )
    assert flows == []


def test_dormant_method_uses_final_static_taint_snapshot() -> None:
    _, flows = _analyze(
        """
        let input = location.hash;
        class C {
            render() { document.body.innerHTML = input; }
            static mutation = (input = "safe");
        }
        """
    )
    assert flows == []


@pytest.mark.parametrize(
    "class_body",
    [
        "static { document.body.innerHTML = location.hash; }",
        "static rendered = (document.body.innerHTML = location.hash);",
    ],
)
def test_class_expression_declarator_executes_static_taint(
    class_body: str,
) -> None:
    _, flows = _analyze(f"const C = class {{ {class_body} }};")
    assert len(flows) == 1


def test_general_class_heritage_expression_is_evaluated_for_taint() -> None:
    _, flows = _analyze("class C extends eval(location.hash) {}")
    assert flows
    assert any(flow.metadata.get("sink") == "eval()" for flow in flows)


def test_structural_class_field_heritage_survives_rule_engine() -> None:
    endpoints, flows = _analyze(
        """
        class EndpointBase extends fetch("/api/tree-heritage") { field = 1; }
        class TaintBase extends eval(location.hash) { field = 1; }
        """
    )

    assert "/api/tree-heritage" in _endpoint_values(endpoints, "api_endpoint")
    assert any(flow.metadata.get("sink") == "eval()" for flow in flows)


def test_named_class_heritage_does_not_use_shadowed_browser_location() -> None:
    _, flows = _analyze(
        "const C = class location extends eval(location.hash) {};"
    )
    assert flows == []


def test_named_class_expression_heritage_uses_class_name_scope() -> None:
    endpoints, _ = _analyze(
        """
        const FetchClass = class fetch extends fetch("/api/not-http") {};
        const SocketClass = class WebSocket extends
            new WebSocket("wss://evil.example/ws") {};
        """
    )
    assert "/api/not-http" not in _endpoint_values(endpoints, "api_endpoint")
    assert "wss://evil.example/ws" not in _endpoint_values(
        endpoints,
        "websocket_url",
    )


def test_anonymous_class_expression_heritage_keeps_outer_global_native() -> None:
    endpoints, _ = _analyze(
        'const C = class extends fetch("/api/heritage-real") {};'
    )
    assert "/api/heritage-real" in _endpoint_values(endpoints, "api_endpoint")


@pytest.mark.parametrize("method_name", ["fetch", "request", "ajax"])
def test_proven_local_object_network_named_method_is_not_http(
    method_name: str,
) -> None:
    url = f"/api/not-http-{method_name}"
    endpoints, _ = _analyze(
        f"""
        const local = {{
            {method_name}(value) {{ return value; }}
        }};
        local.{method_name}("{url}");
        """
    )
    matching = [
        finding
        for finding in endpoints
        if finding.extracted_value == url
    ]
    assert matching
    assert {finding.value_type for finding in matching} == {"api_path"}


@pytest.mark.parametrize("method_name", ["fetch", "request", "ajax"])
def test_proven_local_this_network_named_method_is_not_http(
    method_name: str,
) -> None:
    url = f"/api/not-http-this-{method_name}"
    endpoints, _ = _analyze(
        f"""
        class LocalClient {{
            {method_name}(value) {{ return value; }}
            run() {{ this.{method_name}("{url}"); }}
        }}
        """
    )
    matching = [
        finding
        for finding in endpoints
        if finding.extracted_value == url
    ]
    assert matching
    assert {finding.value_type for finding in matching} == {"api_path"}


def test_unknown_global_and_wrapper_http_controls_remain_positive() -> None:
    source = """
        unknown.fetch("/api/unknown");
        window.fetch("/api/global");
        const wrapper = value => fetch(value);
        wrapper("/api/wrapper");
        """
    endpoints, _ = _analyze(source)
    # FIX-A S-3a: another object's `fetch` member is not the native fetch; the call stays
    # visible as an unverified candidate, never as an authenticated endpoint.
    assert _endpoint_values(endpoints, "api_endpoint") == set()
    assert "/api/unknown" in _endpoint_values(endpoints, "request_site_candidate")
    controlled = "const observedFetch=fetch;" + source.replace("window.fetch(", "observedFetch(").replace("=> fetch(", "=> observedFetch(")
    endpoints, _ = _analyze(controlled)
    assert _endpoint_values(endpoints, "api_endpoint") == {"/api/global", "/api/wrapper"}
    assert "/api/unknown" in _endpoint_values(endpoints, "request_site_candidate")


@pytest.mark.parametrize(
    ("source", "expected_value"),
    [
        (
            "const local={fetch(value){return window.fetch(value)}};"
            'local.fetch("/api/wrapper-method");',
            "/api/wrapper-method",
        ),
        (
            "class C{fetch(value){return window.fetch(value)}"
            'run(){this.fetch("/api/wrapper-this")}}new C().run();',
            "/api/wrapper-this",
        ),
        (
            "const local={fetch:window.fetch};"
            'local.fetch("/api/function-property");',
            "/api/function-property",
        ),
        (
            'const local={fetch};local.fetch("/api/shorthand-property");',
            "/api/shorthand-property",
        ),
        (
            "const local={fetch(value){return value}};"
            "local.fetch=window.fetch;"
            'local.fetch("/api/overwritten-property");',
            "/api/overwritten-property",
        ),
        (
            "class Base{fetch(value){return window.fetch(value)}}"
            "class C extends Base{"
            'run(){this.fetch("/api/inherited-wrapper")}}',
            "/api/inherited-wrapper",
        ),
    ],
)
def test_proven_http_receiver_methods_remain_positive(
    source: str,
    expected_value: str,
) -> None:
    endpoints, _ = _analyze(source)
    assert expected_value in _endpoint_values(endpoints, "api_endpoint")


def test_unknown_base_preserves_only_path_inventory() -> None:
    source = 'class C extends Unknown{run(){this.fetch("/api/unknown-base")}}'
    endpoints, _ = _analyze(source)
    matching = [finding for finding in endpoints if finding.extracted_value == "/api/unknown-base"]
    assert matching
    assert {finding.value_type for finding in matching} == {"api_path"}


@pytest.mark.parametrize(
    ("source", "forbidden_value"),
    [
        (
            "class Base{fetch(value){return value}}"
            "class C extends Base{"
            'run(){this.fetch("/api/not-http-inherited")}}',
            "/api/not-http-inherited",
        ),
        (
            "function C(){};"
            "C.prototype.fetch=function(value){return value};"
            'new C().fetch("/api/not-http-prototype");',
            "/api/not-http-prototype",
        ),
    ],
)
def test_proven_local_inherited_or_prototype_method_is_not_http(
    source: str,
    forbidden_value: str,
) -> None:
    endpoints, _ = _analyze(source)
    matching = [
        finding
        for finding in endpoints
        if finding.extracted_value == forbidden_value
    ]
    assert matching
    assert {finding.value_type for finding in matching} == {"api_path"}


@pytest.mark.parametrize(
    ("source", "source_kind"),
    [
        (
            "const {location: loc}=window;"
            "document.body.innerHTML=loc.hash;",
            "location",
        ),
        (
            "const {location}=globalThis;"
            "document.body.innerHTML=location.hash;",
            "location",
        ),
        (
            "const {location: loc}=document;"
            "document.body.innerHTML=loc.hash;",
            "location",
        ),
        (
            "const {cookie}=document;"
            "document.body.innerHTML=cookie;",
            "cookie",
        ),
        (
            "const {document: doc}=window;"
            "document.body.innerHTML=doc.cookie;",
            "cookie",
        ),
        (
            "const {document: {location: loc}={}}=window;"
            "document.body.innerHTML=loc.hash;",
            "location",
        ),
        (
            "let loc; ({location: loc}=window);"
            "document.body.innerHTML=loc.hash;",
            "location",
        ),
    ],
)
def test_browser_source_destructuring_preserves_taint(
    source: str,
    source_kind: str,
) -> None:
    _, flows = _analyze(source)
    assert flows
    assert any(
        flow.metadata.get("source_kind") == source_kind
        and flow.metadata.get("sink") == "innerhtml="
        for flow in flows
    )


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML=window.document.cookie;",
        "const doc=window.document; document.body.innerHTML=doc.cookie;",
    ],
)
def test_window_document_member_and_alias_preserve_taint(source: str) -> None:
    _, flows = _analyze(source)
    assert flows
    # `document.cookie` is its own source kind, not URL/location (TNT-07).
    assert any(
        flow.metadata.get("source_kind") == "cookie"
        and flow.metadata.get("sink") == "innerhtml="
        for flow in flows
    )


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML=location.reload;",
        "document.body.innerHTML=location.assign;",
        "document.body.innerHTML=location.replace;",
        "document.body.innerHTML=location.toString;",
        "document.body.innerHTML=location.nonexistent;",
        "const {reload}=location;document.body.innerHTML=reload;",
        "const {nonexistent}=location;document.body.innerHTML=nonexistent;",
    ],
)
def test_location_methods_and_unknown_members_are_not_confirmed_sources(
    source: str,
) -> None:
    _, flows = _analyze(source)
    assert flows == []


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML=location.href;",
        "document.body.innerHTML=location.hash;",
        "document.body.innerHTML=location.search;",
        "document.body.innerHTML=location.pathname;",
        "const {href}=location;document.body.innerHTML=href;",
        "const {hash:fragment}=location;"
        "document.body.innerHTML=fragment;",
    ],
)
def test_location_url_data_members_remain_confirmed_sources(
    source: str,
) -> None:
    _, flows = _analyze(source)
    assert flows
    assert all(flow.metadata.get("source_kind") == "location" for flow in flows)


@pytest.mark.parametrize(
    "body_shadow",
    [
        'var location={hash:"safe"};',
        'let location={hash:"safe"};',
        "function location() {}",
    ],
)
def test_non_simple_parameter_default_precedes_body_location_scope(
    body_shadow: str,
) -> None:
    _, flows = _analyze(
        f"""
        function render(value=location.hash) {{
            document.body.innerHTML=value;
            {body_shadow}
        }}
        render();
        """
    )
    assert flows
    assert any(flow.metadata.get("source_kind") == "location" for flow in flows)


def test_parameter_binding_still_shadows_global_location_in_default() -> None:
    _, flows = _analyze(
        """
        function render(location, value=location.hash) {
            document.body.innerHTML=value;
        }
        render({hash: "safe"});
        """
    )
    assert flows == []


def test_sloppy_direct_eval_blocks_only_following_unqualified_native_claims() -> None:
    source = """
        function render() {
            fetch("/api/pre-eval");
            document.body.innerHTML=location.hash;
            eval("var fetch=x=>x; var location={hash:'safe'}");
            fetch("/api/post-eval");
            document.body.innerHTML=location.hash;
            window.fetch("/api/qualified-real");
            document.body.innerHTML=window.location.hash;
        }
        render();
        """
    endpoints, flows = _analyze(source)
    api_endpoints = _endpoint_values(endpoints, "api_endpoint")
    assert "/api/pre-eval" in api_endpoints
    assert "/api/post-eval" not in api_endpoints
    assert "/api/qualified-real" not in api_endpoints
    assert len(flows) == 2
    controlled = "const observedFetch=fetch;" + source.replace("window.fetch(", "observedFetch(")
    controlled_endpoints, controlled_flows = _analyze(controlled)
    assert _endpoint_values(controlled_endpoints, "api_endpoint") == {"/api/pre-eval", "/api/qualified-real"}
    assert len(controlled_flows) == 2


def test_strict_and_shadowed_eval_do_not_poison_browser_globals() -> None:
    source = """
        function strictRender() {
            "use strict";
            eval("var fetch=x=>x; var location={hash:'safe'}");
            fetch("/api/strict-real");
            document.body.innerHTML=location.hash;
        }
        function shadowedEval(eval) {
            eval("not JavaScript direct eval");
            fetch("/api/shadowed-eval-real");
            document.body.innerHTML=location.hash;
        }
        strictRender();
        shadowedEval(value => value);
        """
    endpoints, flows = _analyze(source)
    assert _endpoint_values(endpoints, "api_endpoint") == {"/api/strict-real"}
    assert len(flows) == 2
    controlled = "const observedFetch=fetch;" + source.replace("fetch(", "observedFetch(")
    controlled_endpoints, controlled_flows = _analyze(controlled)
    assert _endpoint_values(controlled_endpoints, "api_endpoint") == {"/api/strict-real", "/api/shadowed-eval-real"}
    assert len(controlled_flows) == 2


@pytest.mark.parametrize(
    "source",
    [
        (
            'const local={location:{hash:"safe"}};'
            "const {location:loc}=local;"
            "document.body.innerHTML=loc.hash;"
        ),
        (
            "function render(window){"
            "const {location:loc}=window;"
            "document.body.innerHTML=loc.hash;"
            "}"
        ),
        (
            'function render(document){'
            'const {cookie}=document;'
            "globalThis.document.body.innerHTML=cookie;"
            "}"
        ),
    ],
)
def test_local_object_destructuring_does_not_create_browser_taint(
    source: str,
) -> None:
    _, flows = _analyze(source)
    assert flows == []
