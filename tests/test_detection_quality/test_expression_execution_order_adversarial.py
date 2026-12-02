"""JavaScript expression evaluation-order and dynamic-scope regressions."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector

_ENCODED_ENDPOINT = "L2FwaS9hZG1pbi1leHBvcnQ="


def _analyze(source: str) -> tuple[list[RuleResult], list[RuleResult]]:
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
    return (
        list(EndpointDetector().match(ir, context)),
        list(TaintFlowDetector().match(ir, context)),
    )


def _api_endpoints(findings: list[RuleResult]) -> set[str]:
    return {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "api_endpoint"
    }


@pytest.mark.parametrize(
    ("source", "forbidden"),
    [
        (
            """
            let key = "fetch";
            const customFetch = value => value;
            window[key] = (key = "other", customFetch);
            fetch("/api/not-http-lhs-key");
            """,
            "/api/not-http-lhs-key",
        ),
        (
            """
            let host = window;
            const customFetch = value => value;
            host.fetch = (host = {}, customFetch);
            fetch("/api/not-http-lhs-owner");
            """,
            "/api/not-http-lhs-owner",
        ),
    ],
)
def test_member_assignment_captures_lhs_before_rhs(
    source: str,
    forbidden: str,
) -> None:
    endpoints, _ = _analyze(source)
    assert forbidden not in _api_endpoints(endpoints)


@pytest.mark.parametrize(
    "source",
    [
        """
        const customFetch = value => value;
        const object = {
            [(window.fetch = customFetch, "value")]: 1
        };
        fetch("/api/not-http-object-key");
        """,
        """
        const customFetch = value => value;
        const {
            [(window.fetch = customFetch, "value")]: selected
        } = {value: 1};
        fetch("/api/not-http-pattern-key");
        """,
    ],
)
def test_computed_keys_execute_before_later_fetch(source: str) -> None:
    endpoints, _ = _analyze(source)
    assert not {
        "/api/not-http-object-key",
        "/api/not-http-pattern-key",
    } & _api_endpoints(endpoints)


@pytest.mark.parametrize(
    "source",
    [
        "const object={[(document.body.innerHTML=location.hash)]:1};",
        (
            "const {[(document.body.innerHTML=location.hash)]:value}="
            "{value:1};"
        ),
    ],
)
def test_computed_object_and_pattern_keys_execute_taint_sinks(
    source: str,
) -> None:
    _, flows = _analyze(source)
    assert len(flows) == 1


def test_call_callee_effect_precedes_arguments_once() -> None:
    _, flows = _analyze(
        """
        let input = location.hash;
        (input = "safe", element).html(input);
        """
    )
    assert flows == []


@pytest.mark.parametrize(
    ("first", "second", "expected_count"),
    [
        ("location.hash", '"safe"', 1),
        ('"safe"', "location.hash", 0),
    ],
)
def test_sink_argument_is_evaluated_exactly_once(
    first: str,
    second: str,
    expected_count: int,
) -> None:
    _, flows = _analyze(
        f"""
        let count = 0;
        function next() {{
            count += 1;
            return count === 1 ? {first} : {second};
        }}
        element.html(next());
        """
    )
    assert len(flows) == expected_count


def test_invoked_named_function_expression_keeps_inner_self_binding() -> None:
    endpoints, _ = _analyze(
        """
        const invoke = function fetch() {
            fetch("/api/not-http-inner-name");
        };
        invoke();
        """
    )
    assert "/api/not-http-inner-name" not in _api_endpoints(endpoints)


def test_invoked_non_shadowing_function_keeps_outer_fetch_control() -> None:
    endpoints, _ = _analyze(
        """
        const invoke = function helper() {
            fetch("/api/real-inner-call");
        };
        invoke();
        """
    )
    assert "/api/real-inner-call" in _api_endpoints(endpoints)


@pytest.mark.parametrize(
    ("eval_source", "endpoint"),
    [
        ('"1+1"', "/api/after-harmless-eval"),
        ('"let fetch=value=>value"', "/api/after-lexical-eval"),
        (
            '"\\"use strict\\";var fetch=value=>value"',
            "/api/after-inner-strict-eval",
        ),
    ],
)
def test_non_leaking_eval_strings_preserve_unqualified_fetch(
    eval_source: str,
    endpoint: str,
) -> None:
    endpoints, _ = _analyze(f"eval({eval_source});fetch('{endpoint}');")
    assert endpoint in _api_endpoints(endpoints)


def test_parenthesized_direct_eval_blocks_only_declared_native_name() -> None:
    endpoints, flows = _analyze(
        """
        (eval)("var fetch=value=>value");
        fetch("/api/not-http-parenthesized-eval");
        document.body.innerHTML=location.hash;
        """
    )
    assert "/api/not-http-parenthesized-eval" not in _api_endpoints(endpoints)
    assert len(flows) == 1


def test_unresolved_direct_eval_blocks_unproven_http_identity_claims() -> None:
    endpoints, flows = _analyze(
        """
        function render(code) {
            eval(code);
            fetch("/api/not-http-unresolved-eval");
            document.body.innerHTML=location.hash;
            window.fetch("/api/qualified-after-unresolved-eval");
            document.body.innerHTML=window.location.hash;
        }
        render(source);
        """
    )
    assert "/api/not-http-unresolved-eval" not in _api_endpoints(endpoints)
    assert "/api/qualified-after-unresolved-eval" not in _api_endpoints(endpoints)
    # Taint flows behind the unresolved eval are never CONFIRMED, but they are surfaced as
    # PROBABLE with the eval assumption instead of being erased (TNT-05).
    assert flows
    assert all(flow.metadata["confirmed"] is False for flow in flows)
    assert all(
        flow.metadata["provenance_assumptions"] == ["eval_preserves_bindings"]
        for flow in flows
    )


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML=location.toString();",
        "document.body.innerHTML=location.valueOf();",
        "document.body.innerHTML=location.href.toString();",
        "document.body.innerHTML=String(location);",
    ],
)
def test_location_url_coercion_results_remain_tainted(source: str) -> None:
    _, flows = _analyze(source)
    assert len(flows) == 1


@pytest.mark.parametrize(
    "source",
    [
        (
            "const location={toString(){return 'safe'}};"
            "document.body.innerHTML=location.toString();"
        ),
        (
            "const value={valueOf(){return 'safe'}};"
            "document.body.innerHTML=value.valueOf();"
        ),
        (
            "function String(value){return 'safe'};"
            "document.body.innerHTML=String(location);"
        ),
    ],
)
def test_local_coercion_lookalikes_remain_clean(source: str) -> None:
    _, flows = _analyze(source)
    assert flows == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            f"""
            class C {{
                static {{ new C().request(); }}
                request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
                static {{ window.atob = value => "/safe"; }}
            }}
            """,
            True,
        ),
        (
            f"""
            class C {{
                static {{ window.atob = value => "/safe"; }}
                request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
                static {{ new C().request(); }}
            }}
            """,
            False,
        ),
        (
            f"""
            class C {{
                request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
            }}
            new C().request();
            window.atob = value => "/safe";
            """,
            True,
        ),
        (
            f"""
            class C {{
                request() {{ fetch(atob("{_ENCODED_ENDPOINT}")); }}
            }}
            window.atob = value => "/safe";
            new C().request();
            """,
            False,
        ),
    ],
)
def test_class_method_decode_uses_exact_call_site_order(
    source: str,
    expected: bool,
) -> None:
    endpoints, _ = _analyze(source)
    assert (
        "/api/admin-export" in _api_endpoints(endpoints)
    ) is expected


@pytest.mark.parametrize(
    ("transition", "expected_endpoint"),
    [
        (
            f"""
            new C().request("{_ENCODED_ENDPOINT}");
            window.atob = value => "/safe";
            new C().request("L2FwaS9iaWxsaW5nLWV4cG9ydA==");
            """,
            "/api/admin-export",
        ),
        (
            f"""
            window.atob = value => "/safe";
            new C().request("{_ENCODED_ENDPOINT}");
            window.atob = nativeAtob;
            new C().request("L2FwaS9iaWxsaW5nLWV4cG9ydA==");
            """,
            "/api/billing-export",
        ),
    ],
)
def test_class_method_invocations_preserve_each_resolved_occurrence(
    transition: str,
    expected_endpoint: str,
) -> None:
    endpoints, _ = _analyze(
        f"""
        const nativeAtob = window.atob;
        class C {{
            request(value) {{ fetch(atob(value)); }}
        }}
        {transition}
        """
    )
    assert expected_endpoint in _api_endpoints(endpoints)
