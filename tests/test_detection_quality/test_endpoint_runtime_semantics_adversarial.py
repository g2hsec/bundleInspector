"""Endpoint runtime-semantics regressions for construction, eval, and request state."""

from __future__ import annotations

import re
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import (
    EndpointDetector,
    _FlowExpressionEvaluation,
    _FlowExpressionExit,
)
from tests.fixtures.wpa_lane_support import authenticated

_ENCODED_ENDPOINT = "L2FwaS9hZG1pbi1leHBvcnQ="


def _analyze(source: str) -> tuple[list[RuleResult], AnalysisContext]:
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
    return list(authenticated(EndpointDetector().match(ir, context), context.source_content)), context


def _controlled_cfg_source(source: str) -> str:
    """Give CFG choices lexical identities without ambient getter side effects."""
    pattern = r"globalThis\.(mode|alternate|path\d+|memberPath\d+|constructorPath\d+|constructorChoice|opaqueTransport)\b"
    controls = sorted(set(re.findall(pattern, source)))
    assert controls and "eval(" not in source
    imports = ",".join(f"{control} as fixture_{control}" for control in controls)
    return f'import{{{imports}}}from"fixture-controls";' + re.sub(
        pattern, lambda match: f"fixture_{match[1]}", source,
    )


def _analyze_cfg(source: str) -> tuple[list[RuleResult], AnalysisContext]:
    return _analyze(_controlled_cfg_source(source))


def _endpoints(findings: list[RuleResult]) -> set[str]:
    return {finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"}


def _paths(findings: list[RuleResult]) -> set[str]:
    return {finding.extracted_value for finding in findings if finding.value_type == "api_path"}


def _contract(findings: list[RuleResult], endpoint: str) -> dict[str, Any]:
    matches = [
        finding.metadata.get("request_contract")
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == endpoint
    ]
    assert len(matches) == 1
    contract = matches[0]
    assert isinstance(contract, dict)
    return contract


def _assert_http_confidence(
    findings: list[RuleResult],
    endpoint: str,
    confidence: str,
) -> None:
    matches = [
        finding
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == endpoint
    ]
    assert len(matches) == 1
    assert endpoint not in _paths(findings)
    assert matches[0].confidence.value == confidence
    contract = _contract(findings, endpoint)
    assert contract["confidence"] == confidence
    if confidence == "medium":
        assert any("path" in str(note).lower() for note in contract["notes"])


@pytest.mark.parametrize(
    "source",
    [
        """
        function Client() { return {fetch: window.fetch}; }
        Client.prototype.fetch = function(value) { return value; };
        new Client().fetch("/api/function-constructor-object-return");
        """,
        """
        class Client {
          constructor() { return {fetch: window.fetch}; }
          fetch(value) { return value; }
        }
        new Client().fetch("/api/class-constructor-object-return");
        """,
    ],
)
def test_constructor_object_return_replaces_allocated_instance(source: str) -> None:
    findings, _ = _analyze(source)
    assert any("constructor-object-return" in value for value in _endpoints(findings))


@pytest.mark.parametrize(
    "source",
    [
        """
        function Client() { return 7; }
        Client.prototype.fetch = function(value) { return value; };
        new Client().fetch("/api/not-http-function-primitive-return");
        """,
        """
        class Client {
          constructor() { return 7; }
          fetch(value) { return value; }
        }
        new Client().fetch("/api/not-http-class-primitive-return");
        """,
    ],
)
def test_constructor_primitive_return_keeps_allocated_instance(source: str) -> None:
    findings, _ = _analyze(source)
    assert not {
        "/api/not-http-function-primitive-return",
        "/api/not-http-class-primitive-return",
    } & _endpoints(findings)


@pytest.mark.parametrize(
    "mutation",
    [
        "Client.prototype = {fetch: window.fetch};",
        "Object.assign(Client.prototype, {fetch: window.fetch});",
        ('Object.defineProperty(Client.prototype, "fetch", {value: window.fetch});'),
        ("Object.defineProperties(Client.prototype, {fetch: {value: window.fetch}});"),
    ],
)
def test_exact_prototype_replacement_invalidates_stale_local_method(
    mutation: str,
) -> None:
    findings, _ = _analyze(
        f"""
        function Client() {{}}
        Client.prototype.fetch = function(value) {{ return value; }};
        {mutation}
        new Client().fetch("/api/prototype-replaced-real");
        """
    )
    assert "/api/prototype-replaced-real" in _endpoints(findings)


def test_derived_default_constructor_runs_base_constructor() -> None:
    findings, _ = _analyze(
        """
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        class Base { constructor() { window.fetch = nativeFetch; } }
        class Derived extends Base {}
        new Derived();
        fetch("/api/base-constructor-restored-real");
        """
    )
    assert "/api/base-constructor-restored-real" in _endpoints(findings)


def test_derived_explicit_super_runs_base_fields_then_constructor() -> None:
    findings, _ = _analyze(
        """
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        class Base {
          field = (window.fetch = value => value);
          constructor() { window.fetch = nativeFetch; }
        }
        class Derived extends Base {
          constructor() { super(); }
        }
        new Derived();
        fetch("/api/explicit-super-restored-real");
        """
    )
    assert "/api/explicit-super-restored-real" in _endpoints(findings)


def test_derived_constructor_without_super_stops_following_execution() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base { constructor() {} }
        new Derived();
        fetch("/api/unreachable-after-missing-super");
        """
    )
    assert "/api/unreachable-after-missing-super" not in _endpoints(findings)


def test_super_constructor_object_return_becomes_derived_this() -> None:
    findings, _ = _analyze(
        """
        class Base {
          constructor() { return {fetch: window.fetch}; }
        }
        class Derived extends Base {
          marker = true;
          constructor() { super(); }
        }
        new Derived().fetch("/api/super-object-return-real");
        """
    )
    assert "/api/super-object-return-real" in _endpoints(findings)


@pytest.mark.parametrize(
    "source",
    [
        """
        class Client {
          setCustom() { this.fetch = value => value; }
        }
        const client = new Client();
        client.setCustom();
        client.fetch("/api/not-http-after-method-this-write");
        """,
        """
        class Client {
          constructor() { this.fetch = value => value; }
        }
        new Client().fetch("/api/not-http-after-class-constructor-this-write");
        """,
        """
        function Client() { this.fetch = value => value; }
        new Client().fetch("/api/not-http-after-function-constructor-this-write");
        """,
    ],
)
def test_bound_receiver_mutations_survive_helper_path_cloning(
    source: str,
) -> None:
    findings, _ = _analyze(source)
    assert not _endpoints(findings)


def test_constructor_this_native_write_remains_positive() -> None:
    findings, _ = _analyze(
        """
        class Client {
          constructor() { this.fetch = window.fetch; }
        }
        new Client().fetch("/api/native-after-constructor-this-write");
        """
    )
    assert "/api/native-after-constructor-this-write" in _endpoints(findings)


def test_divergent_native_and_custom_constructor_receiver_is_medium() -> None:
    endpoint = "/api/conditional-http-after-divergent-constructor-write"
    findings, _ = _analyze_cfg(
        f"""
        class Client {{
          constructor() {{
            if (globalThis.mode) {{
              this.fetch = window.fetch;
            }} else {{
              this.fetch = value => value;
            }}
          }}
        }}
        new Client().fetch("{endpoint}");
        """
    )
    matches = [
        finding
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == endpoint
    ]
    assert len(matches) == 1
    assert endpoint not in _paths(findings)
    assert matches[0].confidence.value == "medium"
    contract = _contract(findings, endpoint)
    assert contract["confidence"] == "medium"
    assert any("path" in str(note).lower() for note in contract["notes"])


@pytest.mark.parametrize(
    "access",
    [
        "this.value;",
        'this[fetch("/api/dead-pre-super-key")];',
        "typeof this;",
        "(() => this)();",
        'super.fetch("/api/dead-pre-super-member");',
    ],
    ids=[
        "direct-this",
        "computed-member-object-first",
        "typeof-this",
        "lexical-arrow-this",
        "super-member",
    ],
)
def test_derived_constructor_pre_super_this_access_is_abrupt(access: str) -> None:
    findings, _ = _analyze(
        f"""
        class Base {{ fetch(value) {{ return value; }} }}
        class Derived extends Base {{
          constructor() {{
            {access}
            fetch("/api/dead-after-pre-super-this");
            super();
          }}
        }}
        try {{ new Derived(); }} catch {{ fetch("/api/caught-pre-super-this"); }}
        """
    )
    assert _endpoints(findings) == {"/api/caught-pre-super-this"}


def test_repeated_super_preserves_base_effect_then_throws() -> None:
    findings, _ = _analyze(
        """
        class Base {
          constructor(value) { fetch(value); }
        }
        class Derived extends Base {
          constructor() {
            super("/api/base-first-super");
            super("/api/base-second-super");
            fetch("/api/dead-after-double-super");
          }
        }
        try { new Derived(); } catch { fetch("/api/caught-double-super"); }
        """
    )
    assert _endpoints(findings) == {
        "/api/base-first-super",
        "/api/base-second-super",
        "/api/caught-double-super",
    }


def test_caught_repeated_super_preserves_first_receiver_replacement() -> None:
    endpoint = "/api/first-super-receiver"
    findings, _ = _analyze(
        f"""
        class Base {{
          constructor(transport) {{ return {{fetch: transport}}; }}
        }}
        class Derived extends Base {{
          constructor() {{
            super(window.fetch);
            try {{ super(value => value); }} catch {{}}
            this.fetch("{endpoint}");
          }}
        }}
        new Derived();
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def test_caught_repeated_super_does_not_reinitialize_derived_fields() -> None:
    endpoint = "/api/not-http-after-second-super"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        class Base {{
          constructor(transport) {{ window.fetch = transport; }}
        }}
        class Derived extends Base {{
          field = (window.fetch = nativeFetch);
          constructor() {{
            super(value => value);
            try {{ super(value => value); }} catch {{}}
            fetch("{endpoint}");
          }}
        }}
        new Derived();
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


def test_caught_derived_field_throw_keeps_initialized_this() -> None:
    findings, _ = _analyze(
        """
        function fail() { throw new Error("derived field"); }
        class Base {}
        class Derived extends Base {
          broken = fail();
          constructor() {
            try { super(); } catch {}
            this.fetch = window.fetch;
          }
        }
        new Derived().fetch("/api/member-after-caught-derived-field");
        fetch("/api/after-caught-derived-field");
        """
    )
    assert _endpoints(findings) == {
        "/api/member-after-caught-derived-field",
        "/api/after-caught-derived-field",
    }


def test_caught_base_field_throw_leaves_derived_this_uninitialized() -> None:
    findings, _ = _analyze(
        """
        function fail() { throw new Error("base field"); }
        class Base { broken = fail(); }
        class Derived extends Base {
          constructor() {
            try { super(); } catch {}
            this.fetch = window.fetch;
            fetch("/api/dead-after-caught-base-field");
          }
        }
        try { new Derived(); } catch { fetch("/api/caught-base-field"); }
        """
    )
    assert _endpoints(findings) == {"/api/caught-base-field"}


@pytest.mark.parametrize("returned", ["1", "null"])
def test_derived_constructor_primitive_return_throws(returned: str) -> None:
    findings, _ = _analyze(
        f"""
        class Base {{}}
        class Derived extends Base {{
          constructor() {{
            super();
            return {returned};
          }}
        }}
        try {{
          new Derived();
          fetch("/api/dead-after-derived-primitive-return");
        }} catch {{
          fetch("/api/caught-derived-primitive-return");
        }}
        """
    )
    assert _endpoints(findings) == {"/api/caught-derived-primitive-return"}


def test_derived_constructor_undefined_return_uses_initialized_this() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base {
          constructor() {
            super();
            return undefined;
          }
        }
        new Derived();
        fetch("/api/after-derived-undefined-return");
        """
    )
    assert _endpoints(findings) == {"/api/after-derived-undefined-return"}


@pytest.mark.parametrize(
    ("replacement", "expected"),
    [
        ("window.fetch", {"/api/derived-return-member", "/api/after-derived-return"}),
        ("value => value", {"/api/after-derived-return"}),
    ],
    ids=["native-object-replacement", "custom-object-replacement"],
)
def test_derived_constructor_preserves_object_replacement_paths(
    replacement: str,
    expected: set[str],
) -> None:
    findings, _ = _analyze_cfg(
        f"""
        class Base {{}}
        class Derived extends Base {{
          constructor(flag) {{
            if (flag) super();
            else return {{ fetch: {replacement} }};
          }}
        }}
        new Derived(globalThis.mode).fetch("/api/derived-return-member");
        fetch("/api/after-derived-return");
        """
    )
    assert _endpoints(findings) == expected


@pytest.mark.parametrize(
    ("source", "expected_type", "expected_value"),
    [
        (
            """
            function Factory() { return window.fetch; }
            (new Factory())("/api/returned-fetch-callable");
            """,
            "api_endpoint",
            "/api/returned-fetch-callable",
        ),
        (
            """
            function Factory() { return window.Request; }
            const RequestCtor = new Factory();
            fetch(new RequestCtor("/api/returned-request-constructor"));
            """,
            "api_endpoint",
            "/api/returned-request-constructor",
        ),
        (
            """
            function Factory() { return window.XMLHttpRequest; }
            const XhrCtor = new Factory();
            const xhr = new XhrCtor();
            xhr.open("GET", "/api/returned-xhr-constructor");
            xhr.send();
            """,
            "api_endpoint",
            "/api/returned-xhr-constructor",
        ),
        (
            """
            function Factory() { return window.URL; }
            const UrlCtor = new Factory();
            fetch(new UrlCtor("/api/returned-url-constructor", "https://api.example"));
            """,
            "api_endpoint",
            "https://api.example/api/returned-url-constructor",
        ),
        (
            """
            function Factory() { return axios.get; }
            new Factory()("/api/returned-axios-method");
            """,
            "api_endpoint",
            "/api/returned-axios-method",
        ),
        (
            """
            function Factory() { return window.fetch.bind(null); }
            new Factory()("/api/returned-bound-fetch");
            """,
            "api_endpoint",
            "/api/returned-bound-fetch",
        ),
        (
            """
            function Factory() { return window.WebSocket; }
            new (new Factory())("wss://api.example/returned-websocket");
            """,
            "websocket_url",
            "wss://api.example/returned-websocket",
        ),
    ],
    ids=[
        "fetch-callable",
        "request-constructor",
        "xhr-constructor",
        "url-constructor",
        "axios-method",
        "bound-fetch",
        "websocket-constructor",
    ],
)
def test_constructor_object_return_accepts_all_callable_objects(
    source: str,
    expected_type: str,
    expected_value: str,
) -> None:
    findings, _ = _analyze(source)
    assert any(
        finding.value_type == expected_type and finding.extracted_value == expected_value
        for finding in findings
    )


def test_constructor_returned_bound_custom_callable_stays_non_http() -> None:
    findings, _ = _analyze(
        """
        function custom(value) { return value; }
        function Factory() { return custom.bind(null); }
        new Factory()("/api/not-http-returned-bound-custom");
        """
    )
    assert "/api/not-http-returned-bound-custom" not in _endpoints(findings)


@pytest.mark.parametrize(
    "source",
    [
        """
        (globalThis.mode ? window.fetch : value => value)(
          "/api/conditional-call-immediate"
        );
        """,
        """
        const transport = globalThis.mode ? window.fetch : value => value;
        transport("/api/conditional-call-alias");
        """,
        """
        function invoke(transport) {
          transport("/api/conditional-call-parameter");
        }
        invoke(globalThis.mode ? window.fetch : value => value);
        """,
        """
        const transports = [
          globalThis.mode ? window.fetch : value => value
        ];
        transports[0]("/api/conditional-call-array");
        """,
        """
        const holder = globalThis.mode
          ? {transport: window.fetch}
          : {transport: value => value};
        const {transport} = holder;
        transport("/api/conditional-call-destructure");
        """,
    ],
    ids=["immediate", "alias", "parameter", "array", "destructure"],
)
def test_conditional_native_callable_shapes_are_medium(source: str) -> None:
    findings, _ = _analyze_cfg(source)
    matches = [
        finding
        for finding in findings
        if finding.value_type == "api_endpoint"
        and finding.extracted_value.startswith("/api/conditional-call-")
    ]
    assert len(matches) == 1
    assert matches[0].confidence.value == "medium"
    contract = _contract(findings, matches[0].extracted_value)
    assert contract["confidence"] == "medium"
    assert any("path" in str(note).lower() for note in contract["notes"])


@pytest.mark.parametrize(
    ("invocation", "suffix"),
    [
        ("transport.call(null, endpoint);", "call"),
        ("transport.apply(null, [endpoint]);", "apply"),
        ("transport.bind(null)(endpoint);", "bind"),
    ],
)
def test_conditional_native_callable_wrappers_are_medium(
    invocation: str,
    suffix: str,
) -> None:
    endpoint = f"/api/conditional-wrapper-{suffix}"
    findings, _ = _analyze_cfg(
        f"""
        const transport = globalThis.mode ? window.fetch : value => value;
        const endpoint = "{endpoint}";
        {invocation}
        """
    )
    _assert_http_confidence(findings, endpoint, "medium")


@pytest.mark.parametrize(
    ("invocation", "suffix"),
    [
        ("transport.call(null, endpoint);", "call"),
        ("transport.apply(null, [endpoint]);", "apply"),
        ("transport.bind(null)(endpoint);", "bind"),
    ],
)
def test_all_custom_callable_wrappers_are_not_http(
    invocation: str,
    suffix: str,
) -> None:
    endpoint = f"/api/not-http-custom-wrapper-{suffix}"
    findings, _ = _analyze(
        f"""
        function first(value) {{ return value; }}
        function second(value) {{ return value; }}
        const transport = globalThis.mode ? first : second;
        const endpoint = "{endpoint}";
        {invocation}
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


@pytest.mark.parametrize(
    ("transport", "endpoint", "method"),
    [
        (
            "window.fetch",
            "/api/prebound-native-fetch",
            "GET",
        ),
        (
            "axios.get",
            "/api/prebound-native-axios",
            "GET",
        ),
    ],
    ids=["fetch", "axios-get"],
)
def test_native_bind_preserves_prebound_url(
    transport: str,
    endpoint: str,
    method: str,
) -> None:
    findings, _ = _analyze(
        f"""
        const nativeBind = Function.prototype.bind;
        const request = nativeBind.call({transport}, null, "{endpoint}");
        request();
        """
    )
    _assert_http_confidence(findings, endpoint, "high")
    assert _contract(findings, endpoint)["method"] == method


def test_custom_bind_with_prebound_url_is_not_http() -> None:
    endpoint = "/api/not-http-prebound-custom"
    findings, _ = _analyze(
        f"""
        function custom(value) {{ return value; }}
        const request = custom.bind(null, "{endpoint}");
        request();
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


@pytest.mark.parametrize(
    ("initializer", "endpoint", "expected_confidence"),
    [
        (
            "globalThis.mode ? window.fetch : null",
            "/api/optional-native-null",
            "high",
        ),
        (
            ("globalThis.mode ? window.fetch : (globalThis.alternate ? (value => value) : null)"),
            "/api/optional-native-custom-null",
            "medium",
        ),
    ],
    ids=["native-null", "native-custom-null"],
)
def test_optional_conditional_native_callable_partitions_nullish_paths(
    initializer: str,
    endpoint: str,
    expected_confidence: str,
) -> None:
    findings, _ = _analyze_cfg(
        f"""
        const transport = {initializer};
        transport?.("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, expected_confidence)


def test_optional_custom_or_null_callable_is_not_http() -> None:
    endpoint = "/api/not-http-optional-custom-null"
    findings, _ = _analyze(
        f"""
        const transport = globalThis.mode ? (value => value) : null;
        transport?.("{endpoint}");
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


def test_optional_null_call_short_circuits_argument_side_effects() -> None:
    findings, _ = _analyze(
        """
        const transport = null;
        transport?.(fetch("/api/dead-optional-argument"));
        fetch("/api/live-after-optional-short-circuit");
        """
    )
    assert _endpoints(findings) == {"/api/live-after-optional-short-circuit"}


def test_conditional_native_websocket_constructor_is_medium() -> None:
    endpoint = "wss://example.test/conditional-native-constructor"
    findings, _ = _analyze_cfg(
        f"""
        function CustomSocket(value) {{ this.value = value; }}
        const Socket = globalThis.mode ? window.WebSocket : CustomSocket;
        new Socket("{endpoint}");
        """
    )
    matches = [
        finding
        for finding in findings
        if finding.value_type == "websocket_url" and finding.extracted_value == endpoint
    ]
    assert len(matches) == 1
    assert matches[0].confidence.value == "medium"
    assert endpoint not in _paths(findings)


def test_all_custom_conditional_websocket_constructor_is_not_http() -> None:
    endpoint = "wss://example.test/not-http-custom-constructor"
    findings, _ = _analyze(
        f"""
        function FirstSocket(value) {{ this.value = value; }}
        function SecondSocket(value) {{ this.value = value; }}
        const Socket = globalThis.mode ? FirstSocket : SecondSocket;
        new Socket("{endpoint}");
        """
    )
    assert not any(
        finding.value_type == "websocket_url" and finding.extracted_value == endpoint
        for finding in findings
    )


@pytest.mark.parametrize(
    "selection",
    [
        "globalThis.mode ? restoreNative : installCustom",
        "globalThis.mode ? installCustom : restoreNative",
    ],
    ids=["native-first", "custom-first"],
)
def test_custom_helper_union_side_effects_are_source_order_invariant(
    selection: str,
) -> None:
    endpoint = "/api/conditional-helper-side-effect"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        function restoreNative() {{ window.fetch = nativeFetch; }}
        function installCustom() {{ window.fetch = value => value; }}
        const mutate = {selection};
        mutate();
        fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, "medium")


@pytest.mark.parametrize(
    ("constructor", "endpoint", "expected_confidence"),
    [
        (
            """
            function Client(flag) {
              this.fetch = value => value;
              if (flag) return {fetch: window.fetch};
              return 1;
            }
            """,
            "/api/legacy-object-primitive-return",
            "medium",
        ),
        (
            """
            class Client {
              constructor(flag) {
                this.fetch = value => value;
                if (flag) return {fetch: window.fetch};
                return 1;
              }
            }
            """,
            "/api/base-object-primitive-return",
            "medium",
        ),
    ],
    ids=["legacy", "base"],
)
def test_ordinary_constructor_object_and_primitive_returns_remain_distinct(
    constructor: str,
    endpoint: str,
    expected_confidence: str,
) -> None:
    findings, _ = _analyze_cfg(
        f"""
        {constructor}
        new Client(globalThis.mode).fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, expected_confidence)


def test_derived_constructor_primitive_return_does_not_complete_member_call() -> None:
    endpoint = "/api/derived-object-primitive-return"
    findings, _ = _analyze(
        f"""
        class Base {{}}
        class Derived extends Base {{
          constructor(flag) {{
            if (flag) return {{fetch: window.fetch}};
            return 1;
          }}
        }}
        try {{
          new Derived(globalThis.mode).fetch("{endpoint}");
        }} catch {{}}
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def _path_cap_source(
    alternative_count: int,
    native_position: str | None,
    endpoint: str,
) -> str:
    custom_count = alternative_count - (1 if native_position is not None else 0)
    declarations = [
        f"function custom{index}(value) {{ return value; }}" for index in range(custom_count)
    ]
    if native_position == "first":
        initial = "window.fetch"
        assignments = [
            f"if (globalThis.path{index}) transport = custom{index};"
            for index in range(custom_count)
        ]
    else:
        initial = "custom0"
        assignments = [
            f"if (globalThis.path{index}) transport = custom{index};"
            for index in range(1, custom_count)
        ]
        if native_position == "last":
            assignments.append(f"if (globalThis.path{custom_count}) transport = window.fetch;")
    return "\n".join(
        [
            *declarations,
            f"let transport = {initial};",
            *assignments,
            f'transport("{endpoint}");',
        ]
    )


@pytest.mark.parametrize("alternative_count", [32, 33])
@pytest.mark.parametrize("native_position", ["first", "last"])
def test_path_value_cap_is_order_invariant_and_exactly_disclosed(
    alternative_count: int,
    native_position: str,
) -> None:
    endpoint = f"/api/path-cap-{alternative_count}-native-{native_position}"
    findings, context = _analyze_cfg(_path_cap_source(alternative_count, native_position, endpoint))
    _assert_http_confidence(findings, endpoint, "medium")
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("reason") == "provenance_budget_exhausted"
    ]
    assert len(events) == (1 if alternative_count == 33 else 0)
    if events:
        assert events[0].get("phase") == "http_provenance"
        assert events[0].get("limit") == 32


@pytest.mark.parametrize("alternative_count", [32, 33])
def test_all_custom_path_value_cap_remains_non_http(
    alternative_count: int,
) -> None:
    endpoint = f"/api/not-http-custom-path-cap-{alternative_count}"
    findings, context = _analyze(_path_cap_source(alternative_count, None, endpoint))
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("reason") == "provenance_budget_exhausted"
    ]
    assert len(events) == (1 if alternative_count == 33 else 0)


def test_arrow_created_before_super_observes_initialized_this_after_super() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base {
          constructor() {
            const readThis = () => this;
            super();
            readThis().fetch = window.fetch;
          }
        }
        new Derived().fetch("/api/arrow-sees-initialized-this");
        """
    )
    assert _endpoints(findings) == {"/api/arrow-sees-initialized-this"}


def test_pre_super_arrow_observes_super_replacement_object() -> None:
    endpoint = "/api/pre-super-arrow-replacement"
    findings, _ = _analyze(
        f"""
        class Base {{
          constructor() {{ return {{fetch: window.fetch}}; }}
        }}
        class Derived extends Base {{
          constructor() {{
            const readThis = () => this;
            super();
            readThis().fetch("{endpoint}");
          }}
        }}
        new Derived();
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def test_derived_parameter_default_reads_uninitialized_this() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base {
          constructor(value = this) {
            fetch("/api/dead-after-derived-default-this");
            super();
          }
        }
        try { new Derived(); } catch { fetch("/api/caught-derived-default-this"); }
        """
    )
    assert _endpoints(findings) == {"/api/caught-derived-default-this"}


def test_derived_default_arrow_delays_this_read_until_after_super() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base {
          constructor(readThis = () => this) {
            super();
            readThis().fetch = window.fetch;
          }
        }
        new Derived().fetch("/api/default-arrow-sees-initialized-this");
        """
    )
    assert _endpoints(findings) == {"/api/default-arrow-sees-initialized-this"}


def test_super_argument_reads_uninitialized_this_before_base_construct() -> None:
    findings, _ = _analyze(
        """
        class Base {}
        class Derived extends Base {
          constructor() {
            super(this);
            fetch("/api/dead-after-super-this-argument");
          }
        }
        try { new Derived(); } catch { fetch("/api/caught-super-this-argument"); }
        """
    )
    assert _endpoints(findings) == {"/api/caught-super-this-argument"}


def test_returned_this_preserves_receiver_alias_identity() -> None:
    findings, _ = _analyze(
        """
        class Client {
          getThis() { return this; }
        }
        const client = new Client();
        client.getThis().fetch = window.fetch;
        client.fetch("/api/returned-this-alias");
        """
    )
    assert _endpoints(findings) == {"/api/returned-this-alias"}


@pytest.mark.parametrize(
    ("source", "expected_endpoint", "expect_path", "expected_confidence"),
    [
        (
            """
            class Client {
              constructor(flag) {
                if (flag) return {fetch: window.fetch};
                return {};
              }
            }
            new Client(globalThis.mode).fetch("/api/base-native-missing");
            """,
            True,
            False,
            "high",
        ),
        (
            """
            class Client {
              constructor(flag) {
                if (flag) return {fetch: value => value};
                return {};
              }
            }
            new Client(globalThis.mode).fetch("/api/base-custom-missing");
            """,
            False,
            True,
            None,
        ),
        (
            """
            class Client {
              constructor(flag) {
                if (flag) return {fetch: window.fetch};
                return {fetch: value => value};
              }
            }
            new Client(globalThis.mode).fetch("/api/base-native-custom");
            """,
            True,
            False,
            "medium",
        ),
        (
            """
            class Client {
              constructor(flag) {
                if (flag) return {fetch: window.fetch};
                return {fetch: self.fetch};
              }
            }
            new Client(globalThis.mode).fetch("/api/base-all-native");
            """,
            True,
            False,
            "high",
        ),
        (
            """
            function Client(flag) {
              if (flag) return {fetch: window.fetch};
              return {};
            }
            new Client(globalThis.mode).fetch("/api/legacy-native-missing");
            """,
            True,
            False,
            "high",
        ),
        (
            """
            function Client(flag) {
              if (flag) return {fetch: value => value};
              return {};
            }
            new Client(globalThis.mode).fetch("/api/legacy-custom-missing");
            """,
            False,
            True,
            None,
        ),
        (
            """
            function Client(flag) {
              if (flag) return {fetch: window.fetch};
              return {fetch: value => value};
            }
            new Client(globalThis.mode).fetch("/api/legacy-native-custom");
            """,
            True,
            False,
            "medium",
        ),
        (
            """
            function Client(flag) {
              if (flag) return {fetch: window.fetch};
              return {fetch: self.fetch};
            }
            new Client(globalThis.mode).fetch("/api/legacy-all-native");
            """,
            True,
            False,
            "high",
        ),
        (
            """
            class Client {
              select(flag) {
                if (flag) return {fetch: window.fetch};
                return {};
              }
            }
            new Client().select(globalThis.mode).fetch("/api/method-native-missing");
            """,
            True,
            False,
            "high",
        ),
        (
            """
            class Client {
              select(flag) {
                if (flag) return {fetch: value => value};
                return {};
              }
            }
            new Client().select(globalThis.mode).fetch("/api/method-custom-missing");
            """,
            False,
            True,
            None,
        ),
        (
            """
            class Client {
              select(flag) {
                if (flag) return {fetch: window.fetch};
                return {fetch: value => value};
              }
            }
            new Client().select(globalThis.mode).fetch("/api/method-native-custom");
            """,
            True,
            False,
            "medium",
        ),
        (
            """
            class Client {
              select(flag) {
                if (flag) return {fetch: window.fetch};
                return {fetch: self.fetch};
              }
            }
            new Client().select(globalThis.mode).fetch("/api/method-all-native");
            """,
            True,
            False,
            "high",
        ),
    ],
    ids=[
        "base-native-missing",
        "base-custom-missing",
        "base-native-custom",
        "base-all-native",
        "legacy-native-missing",
        "legacy-custom-missing",
        "legacy-native-custom",
        "legacy-all-native",
        "method-native-missing",
        "method-custom-missing",
        "method-native-custom",
        "method-all-native",
    ],
)
def test_path_value_member_resolution_distinguishes_callable_alternatives(
    source: str,
    expected_endpoint: bool,
    expect_path: bool,
    expected_confidence: str | None,
) -> None:
    findings, _ = _analyze_cfg(source)
    marker = next(
        value
        for value in {
            *(_endpoints(findings)),
            *(_paths(findings)),
        }
        if value.startswith("/api/")
    )
    assert (marker in _endpoints(findings)) is expected_endpoint
    assert (marker in _paths(findings)) is expect_path
    endpoint_matches = [
        finding
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == marker
    ]
    if expected_confidence is None:
        assert not endpoint_matches
    else:
        assert len(endpoint_matches) == 1
        assert endpoint_matches[0].confidence.value == expected_confidence
        contract = _contract(findings, marker)
        assert contract["confidence"] == expected_confidence
        if expected_confidence == "medium":
            assert any("path" in str(note).lower() for note in contract["notes"])


def test_derived_construction_does_not_retain_eager_base_field_endpoint() -> None:
    findings, _ = _analyze(
        f"""
        class Base {{ field = fetch(atob("{_ENCODED_ENDPOINT}")); }}
        class Derived extends Base {{}}
        window.atob = value => "/safe";
        new Derived();
        """
    )
    assert "/api/admin-export" not in _endpoints(findings)


@pytest.mark.parametrize(
    "source",
    [
        """
        class Base { fetch(value) { return value; } }
        class Derived extends Base {
          run() { super.fetch("/api/not-http-class-super"); }
        }
        new Derived().run();
        """,
        """
        function Base() {}
        Base.prototype.fetch = function(value) { return value; };
        class Derived extends Base {
          run() { super.fetch("/api/not-http-legacy-super"); }
        }
        new Derived().run();
        """,
        """
        class Base { static fetch(value) { return value; } }
        class Derived extends Base {
          static run() { super.fetch("/api/not-http-static-super"); }
        }
        Derived.run();
        """,
    ],
)
def test_proven_local_super_method_is_not_http(source: str) -> None:
    findings, _ = _analyze(source)
    assert not {
        "/api/not-http-class-super",
        "/api/not-http-legacy-super",
        "/api/not-http-static-super",
    } & _endpoints(findings)


def test_forwarding_super_method_remains_http() -> None:
    findings, _ = _analyze(
        """
        class Base { fetch(value) { return window.fetch(value); } }
        class Derived extends Base {
          run() { super.fetch("/api/forwarding-super-real"); }
        }
        new Derived().run();
        """
    )
    assert "/api/forwarding-super-real" in _endpoints(findings)


def test_xhr_helper_mutations_update_the_open_occurrence() -> None:
    findings, _ = _analyze(
        """
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/xhr-helper");
        function configureAndSend() {
          xhr.setRequestHeader("X-Test", "yes");
          xhr.send("body");
        }
        configureAndSend();
        """
    )
    contract = _contract(findings, "/api/xhr-helper")
    assert contract["headers"] == {"X-Test": "yes"}
    assert contract["body"]["kind"] == "raw"


def test_xhr_helper_header_survives_until_outer_send() -> None:
    findings, _ = _analyze(
        """
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/xhr-outer-send");
        function configure() { xhr.setRequestHeader("X-Test", "yes"); }
        configure();
        xhr.send("body");
        """
    )
    contract = _contract(findings, "/api/xhr-outer-send")
    assert contract["headers"] == {"X-Test": "yes"}
    assert contract["body"]["kind"] == "raw"


def test_xhr_identical_branch_state_is_retained() -> None:
    findings, _ = _analyze(
        """
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/xhr-identical-branch");
        if (flag) {
          xhr.setRequestHeader("X-Common", "yes");
        } else {
          xhr.setRequestHeader("X-Common", "yes");
        }
        xhr.send("body");
        """
    )
    contract = _contract(findings, "/api/xhr-identical-branch")
    assert contract["headers"] == {"X-Common": "yes"}
    assert contract["body"]["kind"] == "raw"


def test_xhr_divergent_branch_state_keeps_only_guaranteed_contract() -> None:
    findings, _ = _analyze(
        """
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/xhr-divergent-branch");
        if (flag) {
          xhr.setRequestHeader("X-Branch", "left");
        } else {
          xhr.setRequestHeader("X-Branch", "right");
        }
        xhr.setRequestHeader("X-Common", "yes");
        xhr.send("body");
        """
    )
    contract = _contract(findings, "/api/xhr-divergent-branch")
    assert contract["headers"] == {"X-Common": "yes"}
    assert contract["body"]["kind"] == "raw"


@pytest.mark.parametrize(
    "source",
    [
        f"""
        class Client {{ field = fetch(atob("{_ENCODED_ENDPOINT}")); }}
        window.atob = value => "/safe";
        new Client();
        """,
        f"""
        function Client() {{}}
        Client.prototype.request = function() {{
          fetch(atob("{_ENCODED_ENDPOINT}"));
        }};
        window.atob = value => "/safe";
        new Client().request();
        """,
        f"""
        const client = {{
          request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
        }};
        window.atob = value => "/safe";
        client.request();
        """,
    ],
)
def test_callable_and_field_bodies_use_real_execution_snapshot(source: str) -> None:
    findings, _ = _analyze(source)
    assert "/api/admin-export" not in _endpoints(findings)


def test_generator_body_is_dormant_until_next() -> None:
    no_advance, _ = _analyze(
        """
        class Client {
          *fetch(value) { return window.fetch(value); }
        }
        new Client().fetch("/api/not-http-unadvanced-generator");
        """
    )
    advanced, _ = _analyze(
        """
        class Client {
          *request(value) { return window.fetch(value); }
        }
        const iterator = new Client().request("/api/advanced-generator-real");
        iterator.next();
        """
    )
    assert "/api/not-http-unadvanced-generator" not in _endpoints(no_advance)
    assert "/api/advanced-generator-real" in _endpoints(advanced)


def test_equivalent_local_class_branch_join_stays_local() -> None:
    findings, _ = _analyze(
        """
        let Client = class { fetch(value) { return value; } };
        if (flag) {
          Client = class { fetch(value) { return value; } };
        }
        new Client().fetch("/api/not-http-equivalent-class-join");
        """
    )
    assert "/api/not-http-equivalent-class-join" not in _endpoints(findings)


def test_divergent_local_and_native_class_join_remains_possible_http() -> None:
    findings, _ = _analyze(
        """
        let Client = class { fetch(value) { return value; } };
        if (flag) {
          Client = class { fetch(value) { return window.fetch(value); } };
        }
        new Client().fetch("/api/divergent-class-possible-http");
        """
    )
    assert "/api/divergent-class-possible-http" in _endpoints(findings)


def test_exact_data_only_with_preserves_unshadowed_native_fetch() -> None:
    findings, _ = _analyze(
        """
        with ({eval: function() {}}) {
          eval("var fetch=value=>value");
          fetch("/api/exact-with-real");
        }
        """
    )
    assert "/api/exact-with-real" in _endpoints(findings)


def test_exact_with_fetch_property_shadows_native_fetch() -> None:
    findings, _ = _analyze(
        """
        with ({fetch: function(value) { return value; }}) {
          fetch("/api/not-http-exact-with-shadow");
        }
        """
    )
    assert "/api/not-http-exact-with-shadow" not in _endpoints(findings)


@pytest.mark.parametrize(
    "argument",
    [
        "",
        "42",
        "null",
        "false",
        "{value: 1}",
        "/not source/",
    ],
)
def test_non_string_or_absent_direct_eval_is_noop(argument: str) -> None:
    call = f"eval({argument});" if argument else "eval();"
    findings, _ = _analyze(f'{call} fetch("/api/real-after-noop-eval");')
    assert "/api/real-after-noop-eval" in _endpoints(findings)


def test_exact_direct_eval_shadows_only_declared_name() -> None:
    source = """
        function run() {
          eval("var fetch=value=>value");
          fetch("/api/not-http-after-exact-direct-eval");
          window.fetch("/api/qualified-after-exact-direct-eval");
        }
        run();
        """
    findings, context = _analyze(source)
    # The declared name is known, but the new callable's body is not interpreted.
    # Invoking it may affect the later global property; retain that boundary.
    assert _endpoints(findings) == set()
    assert context.metadata.get("analysis_incomplete", []) == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "exposed_callable_capture_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]
    findings, _ = _analyze(
        """
        function run() {
          eval("var fetch=value=>value");
          window.fetch("/api/qualified-after-exact-direct-eval");
          fetch("/api/not-http-after-exact-direct-eval");
        }
        run();
        """
    )
    endpoints = _endpoints(findings)
    assert "/api/not-http-after-exact-direct-eval" not in endpoints
    assert "/api/qualified-after-exact-direct-eval" in endpoints


def test_unresolved_direct_eval_poison_is_disclosed() -> None:
    findings, context = _analyze(
        """
        eval(source);
        fetch("/api/not-http-after-unresolved-eval");
        """
    )
    assert "/api/not-http-after-unresolved-eval" not in _endpoints(findings)
    assert any(
        event.get("reason") == "eval_source_unresolved"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_direct_eval_limit_poison_is_disclosed() -> None:
    source_text = " " * 8_193
    findings, context = _analyze(
        f"""
        eval({source_text!r});
        fetch("/api/not-http-after-eval-limit");
        """
    )
    assert "/api/not-http-after-eval-limit" not in _endpoints(findings)
    assert any(
        event.get("reason") == "eval_scope_limit_exhausted"
        for event in context.metadata.get("analysis_incomplete", [])
    )


def test_invalid_static_direct_eval_stops_following_execution() -> None:
    findings, _ = _analyze(
        """
        eval("var value = ;");
        fetch("/api/unreachable-after-invalid-eval");
        """
    )
    assert "/api/unreachable-after-invalid-eval" not in _endpoints(findings)


def test_exact_static_indirect_eval_mutates_global_environment() -> None:
    findings, _ = _analyze(
        """
        (0, eval)("var fetch=value=>value");
        fetch("/api/not-http-after-indirect-eval");
        window.fetch("/api/not-http-qualified-after-indirect-eval");
        """
    )
    assert not {
        "/api/not-http-after-indirect-eval",
        "/api/not-http-qualified-after-indirect-eval",
    } & _endpoints(findings)


def test_strict_static_indirect_eval_does_not_install_global_binding() -> None:
    findings, _ = _analyze(
        """
        (0, eval)('"use strict"; var fetch=value=>value');
        fetch("/api/real-after-strict-indirect-eval");
        """
    )
    assert "/api/real-after-strict-indirect-eval" in _endpoints(findings)


def _deep_prototype_source(
    base_declaration: str,
    endpoint: str,
    *,
    first_override: str | None = None,
    deepest_index: int = 34,
    late_mutation: str | None = None,
) -> str:
    first_derived_index = 1
    declarations = [
        base_declaration,
    ]
    if first_override is not None:
        declarations.append(first_override)
        first_derived_index = 2
    declarations.extend(
        f"class C{index} extends C{index - 1} {{}}"
        for index in range(first_derived_index, deepest_index + 1)
    )
    if late_mutation is not None:
        declarations.append(late_mutation)
    return "\n".join(
        [
            *declarations,
            f'new C{deepest_index}().fetch("{endpoint}");',
        ]
    )


def _assert_exact_prototype_depth_event(context: AnalysisContext) -> None:
    assert context.metadata.get("analysis_incomplete", []) == [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "prototype_chain_budget_exhausted",
            "partial_results": True,
            "limit": 32,
            "coverage_preserved": True,
        }
    ]


def test_prototype_depth_cap_does_not_promote_custom_method_to_http() -> None:
    endpoint = "/api/not-http-deep-custom-prototype"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 { fetch(value) { return value; } }",
            endpoint,
        )
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    _assert_exact_prototype_depth_event(context)


def test_prototype_depth_cap_retains_exact_native_ancestor() -> None:
    endpoint = "/api/deep-native-prototype"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 {}\nC0.prototype.fetch = window.fetch;",
            endpoint,
        )
    )
    _assert_http_confidence(findings, endpoint, "high")
    _assert_exact_prototype_depth_event(context)


def test_prototype_depth_summary_respects_custom_shadow_over_native() -> None:
    endpoint = "/api/not-http-deep-custom-shadow"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 {}\nC0.prototype.fetch = window.fetch;",
            endpoint,
            first_override=("class C1 extends C0 { fetch(value) { return value; } }"),
        )
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    _assert_exact_prototype_depth_event(context)


def test_prototype_depth_summary_respects_native_override_over_custom() -> None:
    endpoint = "/api/deep-native-override"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 { fetch(value) { return value; } }",
            endpoint,
            first_override=("class C1 extends C0 {}\nC1.prototype.fetch = window.fetch;"),
        )
    )
    _assert_http_confidence(findings, endpoint, "high")
    _assert_exact_prototype_depth_event(context)


@pytest.mark.parametrize(
    ("deepest_index", "expect_event"),
    [(31, False), (32, True)],
    ids=["exact-boundary", "over-boundary"],
)
def test_prototype_depth_cap_has_exact_boundary(
    deepest_index: int,
    expect_event: bool,
) -> None:
    endpoint = f"/api/not-http-prototype-depth-{deepest_index}"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 { fetch(value) { return value; } }",
            endpoint,
            deepest_index=deepest_index,
        )
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    if expect_event:
        _assert_exact_prototype_depth_event(context)
    else:
        assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    "mutation",
    [
        "C1.prototype.fetch = window.fetch;",
        "Object.assign(C1.prototype, {fetch: window.fetch});",
        ('Object.defineProperty(C1.prototype, "fetch", {value: window.fetch});'),
        ("Object.defineProperties(C1.prototype, {fetch: {value: window.fetch}});"),
        'Reflect.set(C1.prototype, "fetch", window.fetch);',
    ],
    ids=[
        "assignment",
        "object-assign",
        "define-property",
        "define-properties",
        "reflect-set",
    ],
)
def test_prototype_depth_retains_late_native_override(mutation: str) -> None:
    endpoint = "/api/deep-late-native-override"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 { fetch(value) { return value; } }",
            endpoint,
            first_override="class C1 extends C0 {}",
            late_mutation=mutation,
        )
    )
    _assert_http_confidence(findings, endpoint, "high")
    _assert_exact_prototype_depth_event(context)


@pytest.mark.parametrize(
    "mutation",
    [
        "C1.prototype.fetch = value => value;",
        "Object.assign(C1.prototype, {fetch: value => value});",
        ('Object.defineProperty(C1.prototype, "fetch", {value: value => value});'),
        ("Object.defineProperties(C1.prototype, {fetch: {value: value => value}});"),
        'Reflect.set(C1.prototype, "fetch", value => value);',
    ],
    ids=[
        "assignment",
        "object-assign",
        "define-property",
        "define-properties",
        "reflect-set",
    ],
)
def test_prototype_depth_retains_late_custom_shadow(mutation: str) -> None:
    endpoint = "/api/not-http-deep-late-custom-shadow"
    findings, context = _analyze(
        _deep_prototype_source(
            "class C0 {}\nC0.prototype.fetch = window.fetch;",
            endpoint,
            first_override="class C1 extends C0 {}",
            late_mutation=mutation,
        )
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    _assert_exact_prototype_depth_event(context)


@pytest.mark.parametrize(
    ("occurrence_count", "expect_incomplete"),
    [(4_096, False), (4_097, True)],
)
def test_http_occurrence_cap_has_an_exact_disclosed_boundary(
    occurrence_count: int,
    expect_incomplete: bool,
) -> None:
    source = 'function send(){fetch("/api/occurrence-cap")}\n' + "send();\n" * occurrence_count
    findings, context = _analyze(source)
    reasons = {event.get("reason") for event in context.metadata.get("analysis_incomplete", [])}
    assert "/api/occurrence-cap" in _endpoints(findings)
    assert ("http_occurrence_budget_exhausted" in reasons) is expect_incomplete


@pytest.mark.parametrize(
    ("initializer", "endpoint", "expected_confidence"),
    [
        (
            "globalThis.mode ? {fetch: window.fetch} : null",
            "/api/optional-member-native-null",
            "high",
        ),
        (
            (
                "globalThis.mode ? {fetch: window.fetch} : "
                "(globalThis.alternate ? {fetch: value => value} : null)"
            ),
            "/api/optional-member-native-custom-null",
            "medium",
        ),
    ],
    ids=["native-null", "native-custom-null"],
)
def test_optional_member_partitions_nullish_receiver_paths(
    initializer: str,
    endpoint: str,
    expected_confidence: str,
) -> None:
    findings, _ = _analyze_cfg(
        f"""
        const holder = {initializer};
        holder?.fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, expected_confidence)


def test_optional_custom_member_or_null_is_not_http() -> None:
    endpoint = "/api/not-http-optional-custom-member-null"
    findings, _ = _analyze(
        f"""
        const holder = globalThis.mode ? {{fetch: value => value}} : null;
        holder?.fetch("{endpoint}");
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


def test_sloppy_call_with_null_this_restores_browser_global() -> None:
    endpoint = "/api/sloppy-null-this-restored"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        function restore() {{ this.fetch = nativeFetch; }}
        restore.call(null);
        fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def test_strict_call_with_null_this_throws_without_restoring_global() -> None:
    endpoint = "/api/not-http-strict-null-this"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        function restore() {{
          "use strict";
          this.fetch = nativeFetch;
        }}
        try {{ restore.call(null); }} catch {{}}
        fetch("{endpoint}");
        """
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)


def test_call_with_window_receiver_restores_browser_global() -> None:
    endpoint = "/api/window-this-restored"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        function restore() {{ this.fetch = nativeFetch; }}
        restore.call(window);
        fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


@pytest.mark.parametrize(
    ("source", "endpoint"),
    [
        (
            """
            function send() { fetch("/api/custom-call-inner"); }
            send.call(null);
            """,
            "/api/custom-call-inner",
        ),
        (
            """
            function send(value) { fetch(value); }
            const bound = send.bind(null, "/api/custom-bound-inner");
            bound();
            """,
            "/api/custom-bound-inner",
        ),
    ],
    ids=["call", "bound"],
)
def test_custom_callable_wrappers_execute_inner_http(
    source: str,
    endpoint: str,
) -> None:
    findings, _ = _analyze(source)
    assert _endpoints(findings) == {endpoint}


@pytest.mark.parametrize(
    ("source", "endpoint", "expected_confidence"),
    [
        (
            """
            const target = globalThis.mode ? window.fetch : null;
            try {
              target.call(null, "/api/native-null-call");
            } catch {}
            """,
            "/api/native-null-call",
            "high",
        ),
        (
            """
            const target = globalThis.mode ? window.fetch : null;
            try {
              target.apply(null, ["/api/native-null-apply"]);
            } catch {}
            """,
            "/api/native-null-apply",
            "high",
        ),
        (
            """
            const target = globalThis.mode ? window.fetch : null;
            try {
              const send = target.bind(null, "/api/native-null-bind");
              send();
            } catch {}
            """,
            "/api/native-null-bind",
            "high",
        ),
        (
            """
            function custom(value) { return value; }
            const target = globalThis.mode
              ? window.fetch
              : (globalThis.alternate ? custom : 0);
            try {
              target.call(null, "/api/native-custom-noncallable-call");
            } catch {}
            """,
            "/api/native-custom-noncallable-call",
            "medium",
        ),
        (
            """
            function custom(value) { return value; }
            const target = globalThis.mode
              ? window.fetch
              : (globalThis.alternate ? custom : 0);
            try {
              target.apply(null, ["/api/native-custom-noncallable-apply"]);
            } catch {}
            """,
            "/api/native-custom-noncallable-apply",
            "medium",
        ),
        (
            """
            function custom(value) { return value; }
            const target = globalThis.mode
              ? window.fetch
              : (globalThis.alternate ? custom : 0);
            try {
              const send = target.bind(
                null,
                "/api/native-custom-noncallable-bind"
              );
              send();
            } catch {}
            """,
            "/api/native-custom-noncallable-bind",
            "medium",
        ),
    ],
    ids=[
        "call-native-null",
        "apply-native-null",
        "bind-native-null",
        "call-native-custom-noncallable",
        "apply-native-custom-noncallable",
        "bind-native-custom-noncallable",
    ],
)
def test_callable_wrapper_inside_path_union_preserves_invocable_paths(
    source: str,
    endpoint: str,
    expected_confidence: str,
) -> None:
    findings, context = _analyze_cfg(source)
    _assert_http_confidence(findings, endpoint, expected_confidence)
    assert _contract(findings, endpoint)["method"] == "GET"
    assert context.metadata.get("analysis_incomplete", []) == []


def test_nullish_wrapper_path_skips_arguments_before_member_throw() -> None:
    inner_endpoint = "/api/native-wrapper-before-poison"
    suffix_endpoint = "/api/after-nullish-wrapper-partition"
    findings, context = _analyze_cfg(
        f"""
        const nativeFetch = window.fetch;
        function poison() {{
          window.fetch = value => value;
          return "{inner_endpoint}";
        }}
        const target = globalThis.mode ? nativeFetch : null;
        try {{ target.call(null, poison()); }} catch {{}}
        fetch("{suffix_endpoint}");
        """
    )
    _assert_http_confidence(findings, inner_endpoint, "high")
    _assert_http_confidence(findings, suffix_endpoint, "medium")
    assert context.metadata.get("analysis_incomplete", []) == []


def test_noncallable_wrapper_path_evaluates_arguments_before_call_throw() -> None:
    inner_endpoint = "/api/native-wrapper-before-noncallable-throw"
    suffix_endpoint = "/api/not-http-after-noncallable-wrapper-argument"
    findings, context = _analyze_cfg(
        f"""
        const nativeFetch = window.fetch;
        function poison() {{
          window.fetch = value => value;
          return "{inner_endpoint}";
        }}
        const target = globalThis.mode ? nativeFetch : 0;
        try {{ target.call(null, poison()); }} catch {{}}
        fetch("{suffix_endpoint}");
        """
    )
    _assert_http_confidence(findings, inner_endpoint, "high")
    assert suffix_endpoint not in _endpoints(findings)
    assert suffix_endpoint in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("source", "endpoint", "method"),
    [
        (
            """
            const send = window.fetch.bind(
              null,
              "/api/prebound-fetch-config",
              {method: "POST", body: JSON.stringify({name: "bundle"})}
            );
            send();
            """,
            "/api/prebound-fetch-config",
            "POST",
        ),
        (
            """
            const nativeBind = Function.prototype.bind;
            const send = nativeBind.call(
              axios.post,
              axios,
              "/api/prebound-axios-body",
              {name: "bundle"}
            );
            send();
            """,
            "/api/prebound-axios-body",
            "POST",
        ),
    ],
    ids=["fetch-config", "axios-body"],
)
def test_native_bind_preserves_prebound_request_contract(
    source: str,
    endpoint: str,
    method: str,
) -> None:
    findings, _ = _analyze(source)
    _assert_http_confidence(findings, endpoint, "high")
    contract = _contract(findings, endpoint)
    assert contract["method"] == method
    assert contract["body"]["kind"] != "none"


def test_heterogeneous_native_callable_union_preserves_method_variants() -> None:
    endpoint = "/api/heterogeneous-native-methods"
    findings, _ = _analyze_cfg(
        f"""
        const send = globalThis.mode ? window.fetch : axios.post;
        send("{endpoint}");
        """
    )
    matches = [
        finding
        for finding in findings
        if finding.value_type == "api_endpoint" and finding.extracted_value == endpoint
    ]
    assert len(matches) == 2
    assert {finding.metadata.get("method") for finding in matches} == {"GET", "POST"}
    assert {
        method: sum(finding.metadata.get("method") == method for finding in matches)
        for method in ("GET", "POST")
    } == {"GET": 1, "POST": 1}
    assert {finding.confidence.value for finding in matches} == {"medium"}
    assert endpoint not in _paths(findings)
    for finding in matches:
        contract = finding.metadata.get("request_contract")
        assert isinstance(contract, dict)
        assert contract["confidence"] == "medium"
        assert any("path" in str(note).lower() for note in contract["notes"])


def test_bound_constructible_function_preserves_arguments_and_ignores_bound_this() -> None:
    endpoint = "/api/bound-constructor"
    findings, _ = _analyze(
        f"""
        function Client(transport, url) {{
          this.fetch = transport;
          this.url = url;
        }}
        const poison = {{fetch: value => value}};
        const BoundClient = Client.bind(
          poison,
          window.fetch,
          "{endpoint}"
        );
        const client = new BoundClient();
        client.fetch(client.url);
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def test_bound_constructor_executes_body_and_preserves_environment_effects() -> None:
    endpoint = "/api/bound-constructor-environment-effect"
    findings, _ = _analyze(
        f"""
        const nativeFetch = window.fetch;
        window.fetch = value => value;
        function Restore() {{ window.fetch = nativeFetch; }}
        const BoundRestore = Restore.bind(null);
        new BoundRestore();
        fetch("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, "high")


def test_bound_arrow_remains_nonconstructible() -> None:
    caught_endpoint = "/api/caught-bound-arrow-constructor"
    dead_endpoint = "/api/dead-bound-arrow-constructor"
    findings, context = _analyze(
        """
        const BoundArrow = (() => ({fetch: window.fetch})).bind(null);
        try {
          new BoundArrow().fetch("/api/dead-bound-arrow-constructor");
        } catch {
          fetch("/api/caught-bound-arrow-constructor");
        }
        """
    )
    assert _endpoints(findings) == {caught_endpoint}
    _assert_http_confidence(findings, caught_endpoint, "high")
    assert _contract(findings, caught_endpoint)["method"] == "GET"
    assert not [
        finding
        for finding in findings
        if finding.extracted_value == dead_endpoint
        and isinstance(finding.metadata.get("request_contract"), dict)
    ]
    assert context.metadata.get("analysis_incomplete", []) == []


def test_opaque_apply_argument_list_never_crashes_detector() -> None:
    findings, context = _analyze(
        """
        const args = globalThis.args;
        fetch.apply(null, args);
        fetch("/api/live-after-opaque-apply");
        """
    )
    assert all(isinstance(finding, RuleResult) for finding in findings)
    assert _endpoints(findings) == set()
    # The later call is no bare literal clue any more: it is a request published under
    # the external-code assumption (pinned for this source in the assumed-lane record).
    assert "/api/live-after-opaque-apply" not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]


@pytest.mark.parametrize(
    "constructor_expression",
    [
        "globalThis.mode ? window.WebSocket : CustomSocket",
        "globalThis.mode ? CustomSocket : window.WebSocket",
    ],
    ids=["native-first", "native-last"],
)
def test_conditional_new_executes_custom_constructor_effects_before_join(
    constructor_expression: str,
) -> None:
    endpoint = "/api/after-conditional-new"
    websocket_url = "wss://example.test/conditional-new-side-effect"
    findings, context = _analyze_cfg(
        f"""
        let transport = value => value;
        function CustomSocket() {{ transport = window.fetch; }}
        const Socket = {constructor_expression};
        new Socket("{websocket_url}");
        transport("{endpoint}");
        """
    )
    _assert_http_confidence(findings, endpoint, "medium")
    assert _contract(findings, endpoint)["method"] == "GET"
    websocket_matches = [
        finding
        for finding in findings
        if finding.value_type == "websocket_url" and finding.extracted_value == websocket_url
    ]
    assert len(websocket_matches) == 1
    assert websocket_matches[0].confidence.value == "medium"
    assert websocket_url not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def test_conditional_websocket_or_nonconstructible_remains_high() -> None:
    websocket_url = "wss://example.test/conditional-nonconstructible"
    findings, context = _analyze_cfg(
        f"""
        const Socket = globalThis.mode ? window.WebSocket : (() => null);
        try {{ new Socket("{websocket_url}"); }} catch {{}}
        """
    )
    matches = [
        finding
        for finding in findings
        if finding.value_type == "websocket_url" and finding.extracted_value == websocket_url
    ]
    assert len(matches) == 1
    assert matches[0].confidence.value == "high"
    assert websocket_url not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def _member_path_cap_source(
    alternative_count: int,
    native_position: str | None,
    endpoint: str,
) -> str:
    custom_count = alternative_count - (1 if native_position is not None else 0)
    declarations = [
        f"function customMember{index}(value) {{ return value; }}" for index in range(custom_count)
    ]
    if native_position == "first":
        initial = '{slot: "native", fetch: window.fetch}'
        assignments = [
            (
                f"if (globalThis.memberPath{index}) holder = "
                f'{{slot: "custom-{index}", fetch: customMember{index}}};'
            )
            for index in range(custom_count)
        ]
    else:
        initial = '{slot: "custom-0", fetch: customMember0}'
        assignments = [
            (
                f"if (globalThis.memberPath{index}) holder = "
                f'{{slot: "custom-{index}", fetch: customMember{index}}};'
            )
            for index in range(1, custom_count)
        ]
        if native_position == "last":
            assignments.append(
                f"if (globalThis.memberPath{custom_count}) holder = "
                '{slot: "native", fetch: window.fetch};'
            )
    return "\n".join(
        [
            *declarations,
            f"let holder = {initial};",
            *assignments,
            f'holder.fetch("{endpoint}");',
        ]
    )


@pytest.mark.parametrize("alternative_count", [32, 33])
@pytest.mark.parametrize("native_position", ["first", "last"])
def test_object_member_path_cap_is_order_invariant_and_disclosed(
    alternative_count: int,
    native_position: str,
) -> None:
    endpoint = f"/api/member-path-cap-{alternative_count}-native-{native_position}"
    findings, context = _analyze_cfg(
        _member_path_cap_source(
            alternative_count,
            native_position,
            endpoint,
        )
    )
    _assert_http_confidence(findings, endpoint, "medium")
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("reason") == "provenance_budget_exhausted"
    ]
    assert len(events) == (1 if alternative_count == 33 else 0)
    for event in events:
        assert event.get("phase") == "http_provenance"
        assert event.get("limit") == 32


@pytest.mark.parametrize("alternative_count", [32, 33])
def test_all_custom_object_member_path_cap_remains_non_http(
    alternative_count: int,
) -> None:
    endpoint = f"/api/not-http-custom-member-path-cap-{alternative_count}"
    findings, context = _analyze(
        _member_path_cap_source(
            alternative_count,
            None,
            endpoint,
        )
    )
    assert endpoint not in _endpoints(findings)
    assert endpoint in _paths(findings)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("reason") == "provenance_budget_exhausted"
    ]
    assert len(events) == (1 if alternative_count == 33 else 0)
    for event in events:
        assert event.get("phase") == "http_provenance"
        assert event.get("limit") == 32


@pytest.mark.parametrize(
    ("alternate_assignment", "confidence"),
    [
        ("this.send = value => value;", "medium"),
        ("this.send = window.fetch;", "high"),
    ],
    ids=["native-custom", "all-native"],
)
def test_conditional_constructor_result_preserves_distinct_instance_values(
    alternate_assignment: str,
    confidence: str,
) -> None:
    endpoint = f"/api/conditional-constructor-result-{confidence}"
    findings, context = _analyze_cfg(
        f"""
        function NativeClient() {{ this.send = window.fetch; }}
        function AlternateClient() {{ {alternate_assignment} }}
        const Client = globalThis.mode ? NativeClient : AlternateClient;
        new Client().send("{endpoint}");
        """
    )
    assert _endpoints(findings) == {endpoint}
    _assert_http_confidence(findings, endpoint, confidence)
    assert _contract(findings, endpoint)["method"] == "GET"
    assert endpoint not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def test_conditional_constructor_missing_member_keeps_completing_native_path_high() -> None:
    endpoint = "/api/conditional-constructor-native-or-missing"
    findings, context = _analyze_cfg(
        f"""
        function NativeClient() {{ this.send = window.fetch; }}
        function MissingClient() {{}}
        const Client = globalThis.mode ? NativeClient : MissingClient;
        new Client().send("{endpoint}");
        """
    )
    assert _endpoints(findings) == {endpoint}
    _assert_http_confidence(findings, endpoint, "high")
    assert _contract(findings, endpoint)["method"] == "GET"
    assert endpoint not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


@pytest.mark.parametrize(
    ("initial_assignment", "mutation_assignment", "expected_http"),
    [
        ("value => value", "window.fetch", True),
        ("window.fetch", "value => value", False),
    ],
    ids=["custom-to-native", "native-to-custom"],
)
def test_bound_constructor_preargument_preserves_live_object_reference(
    initial_assignment: str,
    mutation_assignment: str,
    expected_http: bool,
) -> None:
    endpoint = f"/api/bound-live-reference-{'native' if expected_http else 'custom'}"
    findings, context = _analyze(
        f"""
        function Client(options) {{ this.send = options.send; }}
        const options = {{send: {initial_assignment}}};
        const BoundClient = Client.bind(null, options);
        options.send = {mutation_assignment};
        new BoundClient().send("{endpoint}");
        """
    )
    if expected_http:
        assert _endpoints(findings) == {endpoint}
        _assert_http_confidence(findings, endpoint, "high")
        assert _contract(findings, endpoint)["method"] == "GET"
        assert endpoint not in _paths(findings)
    else:
        assert endpoint not in _endpoints(findings)
        assert endpoint in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def test_conditional_new_callee_throw_skips_argument_effects() -> None:
    endpoint = "/api/after-conditional-new-callee-throw"
    websocket_url = "wss://example.test/callee-before-argument"
    findings, context = _analyze_cfg(
        f"""
        let transport = window.fetch;
        function poison() {{
          transport = value => value;
          return "{websocket_url}";
        }}
        function fail() {{ throw 0; }}
        try {{
          new (globalThis.mode ? window.WebSocket : fail())(poison());
        }} catch {{}}
        transport("{endpoint}");
        """
    )
    assert _endpoints(findings) == {endpoint}
    _assert_http_confidence(findings, endpoint, "medium")
    assert _contract(findings, endpoint)["method"] == "GET"
    assert endpoint not in _paths(findings)
    websocket_matches = [
        finding
        for finding in findings
        if finding.value_type == "websocket_url" and finding.extracted_value == websocket_url
    ]
    assert len(websocket_matches) == 1
    assert websocket_matches[0].confidence.value == "high"
    assert websocket_url not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def _truncated_constructor_union_source(endpoint: str) -> str:
    callee = "LiveClient"
    for index in reversed(range(32)):
        callee = f"(globalThis.constructorPath{index} ? (() => {index}) : {callee})"
    return "\n".join(
        [
            "function LiveClient() {}",
            f"new ({callee})();",
            f'fetch("{endpoint}");',
        ]
    )


def test_truncated_constructor_union_retains_unknown_normal_successor() -> None:
    endpoint = "/api/after-truncated-constructor-union"
    findings, context = _analyze_cfg(_truncated_constructor_union_source(endpoint))
    assert _endpoints(findings) == {endpoint}
    _assert_http_confidence(findings, endpoint, "high")
    assert _contract(findings, endpoint)["method"] == "GET"
    assert endpoint not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "provenance_budget_exhausted",
            "partial_results": True,
            "limit": 32,
            "coverage_preserved": True,
        }
    ]


def test_optional_wrapper_missing_path_skips_argument_effects() -> None:
    endpoint = "/api/after-optional-wrapper-missing"
    findings, context = _analyze_cfg(
        f"""
        let transport = value => value;
        function poison() {{
          transport = window.fetch;
          throw 0;
        }}
        const target = globalThis.mode ? window.fetch : 0;
        try {{ target.call?.(null, poison()); }} catch {{}}
        transport("{endpoint}");
        """
    )
    assert _endpoints(findings) == {endpoint}
    _assert_http_confidence(findings, endpoint, "medium")
    assert _contract(findings, endpoint)["method"] == "GET"
    assert endpoint not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def test_native_or_unknown_callable_wrapper_retains_uncertain_property_boundary() -> None:
    endpoint = "/api/native-or-unknown-wrapper"
    findings, context = _analyze_cfg(
        f"""
        const target = globalThis.mode
          ? window.fetch
          : globalThis.opaqueTransport;
        target.call(null, "{endpoint}");
        """
    )
    assert _endpoints(findings) == set()
    assert endpoint in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]


def test_optional_wrapper_unknown_getter_cannot_authenticate_later_transport() -> None:
    endpoint = "/api/after-optional-wrapper-unknown"
    findings, context = _analyze_cfg(
        f"""
        let transport = value => value;
        function poison() {{
          transport = window.fetch;
          throw 0;
        }}
        const target = globalThis.mode
          ? window.fetch
          : globalThis.opaqueTransport;
        try {{ target.call?.(null, poison()); }} catch {{}}
        transport("{endpoint}");
        """
    )
    assert _endpoints(findings) == set()
    assert endpoint in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }]


def test_direct_missing_wrapper_evaluates_arguments_then_definitely_throws() -> None:
    dead_endpoint = "/api/dead-after-missing-wrapper"
    live_endpoint = "/api/live-after-missing-wrapper"
    findings, context = _analyze(
        f"""
        let transport = value => value;
        function poison() {{
          transport = window.fetch;
          return 0;
        }}
        try {{
          (0).call(null, poison());
          transport("{dead_endpoint}");
        }} catch {{}}
        transport("{live_endpoint}");
        """
    )
    assert _endpoints(findings) == {live_endpoint}
    _assert_http_confidence(findings, live_endpoint, "high")
    assert _contract(findings, live_endpoint)["method"] == "GET"
    assert dead_endpoint not in _paths(findings)
    assert live_endpoint not in _paths(findings)
    assert context.metadata.get("analysis_incomplete", []) == []


def _dense_constructor_exit_fanout_source() -> str:
    declarations = [
        f"function DenseClient{constructor_index}() {{}}" for constructor_index in range(32)
    ]
    alternatives = [
        (f"globalThis.constructorChoice{constructor_index} ? DenseClient{constructor_index} :")
        for constructor_index in range(31)
    ]
    return "\n".join(
        [
            *declarations,
            "const SelectedDenseClient =",
            *alternatives,
            "DenseClient31;",
            "new SelectedDenseClient();",
        ]
    )


def test_dense_constructor_exit_aggregation_is_incrementally_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_input_sizes: list[int] = []
    original = EndpointDetector._flow_bound_expression_exits
    evaluation_index = 0

    def record_input_size(
        detector: EndpointDetector,
        exits: Any,
        flow: dict[str, Any],
    ) -> Any:
        materialized = tuple(exits)
        observed_input_sizes.append(len(materialized))
        return original(detector, materialized, flow)

    def dense_alternative(
        detector: EndpointDetector,
        _node: dict[str, Any],
        _constructor: dict[str, Any],
        _arguments: list[Any],
        _argument_bindings: list[dict[str, Any]],
        env: list[dict[str, dict[str, Any]]],
        _flow: dict[str, Any],
        *,
        depth: int,
        conditional_websocket_transport: bool,
    ) -> _FlowExpressionEvaluation:
        del depth, conditional_websocket_transport
        nonlocal evaluation_index
        base = evaluation_index * 32
        evaluation_index += 1
        exits = tuple(
            _FlowExpressionExit(
                "normal",
                detector._flow_static_number(base + exit_index),
                detector._flow_clone_env(env),
            )
            for exit_index in range(32)
        )
        return _FlowExpressionEvaluation(
            exits[0].binding,
            frozenset({"normal"}),
            exits,
        )

    monkeypatch.setattr(
        EndpointDetector,
        "_flow_bound_expression_exits",
        record_input_size,
    )
    monkeypatch.setattr(
        EndpointDetector,
        "_flow_eval_constructor_alternative",
        dense_alternative,
    )
    _findings, context = _analyze(_dense_constructor_exit_fanout_source())
    assert evaluation_index == 32
    assert observed_input_sizes
    assert max(observed_input_sizes) <= 64
    endpoint_events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("component") == "endpoint_detector"
        and event.get("reason") == "provenance_budget_exhausted"
    ]
    assert len(endpoint_events) == 1
