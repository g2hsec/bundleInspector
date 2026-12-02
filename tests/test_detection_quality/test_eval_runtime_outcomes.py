"""Direct/indirect eval outcomes and exact ``with`` ownership regressions."""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from tests.fixtures.wpa_lane_support import authenticated

_ENCODED_ENDPOINT = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED_ENDPOINT = "/api/admin-export"


def _analyze(source: str) -> tuple[list[RuleResult], list[str], AnalysisContext]:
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
    decoded = [
        candidate.decoded_value for candidate in public_static_analysis(ir, context).atob_candidates
    ]
    flows = list(TaintFlowDetector().match(ir, context))
    return flows, decoded, context


def _taint_sinks(findings: list[RuleResult]) -> list[str]:
    return [
        str(finding.metadata.get("sink") or "")
        for finding in findings
        if finding.value_type == "taint_flow"
    ]


def _endpoint_results(source: str) -> tuple[list[RuleResult], AnalysisContext]:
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


def _incomplete_reasons(context: AnalysisContext, component: str) -> set[str]:
    return {
        str(event.get("reason") or "")
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == component
    }


@pytest.mark.parametrize(
    "eval_form",
    [
        "eval();",
        "eval(42);",
        "eval(null);",
        "eval(false);",
        "eval({value: 1});",
        "eval(/x/);",
    ],
)
def test_proven_non_string_direct_eval_is_a_noop(
    eval_form: str,
) -> None:
    flows, decoded, context = _analyze(
        f"""
        {eval_form}
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert _taint_sinks(flows) == ["innerhtml="]
    assert "eval_source_unresolved" not in _incomplete_reasons(
        context,
        "public_config_detector",
    )
    assert "eval_source_unresolved" not in _incomplete_reasons(
        context,
        "taint_detector",
    )


def test_unresolved_direct_eval_abstains_with_explicit_incompleteness() -> None:
    flows, decoded, context = _analyze(
        f"""
        function inspect(source) {{
            eval(source);
            atob("{_ENCODED_ENDPOINT}");
            document.body.innerHTML = location.hash;
        }}
        inspect(runtimeSource);
        """
    )

    assert decoded == []
    # The unresolved eval may rebind `document`/`location` before the sink, so the taint detector
    # abstains from a CONFIRMED verdict. The flow is surfaced as PROBABLE with the explicit eval
    # assumption instead of being erased (TNT-05).
    assert _taint_sinks(flows) == ["innerhtml="]
    assert all(flow.metadata["confirmed"] is False for flow in flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)
    assert all(
        flow.metadata["provenance_assumptions"] == ["eval_preserves_bindings"]
        for flow in flows
    )
    assert "eval_source_unresolved" in _incomplete_reasons(
        context,
        "public_config_detector",
    )
    assert "eval_source_unresolved" in _incomplete_reasons(
        context,
        "taint_detector",
    )
    assert all(
        event.get("coverage_preserved") is True
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    )


def test_exact_indirect_eval_mutates_only_global_bindings() -> None:
    flows, decoded, _context = _analyze(
        f"""
        (0, eval)("var atob=value=>value; var location={{hash:'safe'}}");
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == []
    assert _taint_sinks(flows) == ["innerhtml="]


def test_indirect_eval_without_relevant_names_preserves_browser_sources() -> None:
    flows, decoded, _context = _analyze(
        f"""
        (0, eval)("var unrelated=1");
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert _taint_sinks(flows) == ["innerhtml="]


def test_invalid_eval_throws_before_following_statements() -> None:
    flows, decoded, context = _analyze(
        f"""
        eval("var broken; @");
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == []
    assert flows == []
    assert "direct_eval_source_invalid" not in _incomplete_reasons(
        context,
        "taint_detector",
    )


def test_caught_invalid_eval_does_not_poison_following_global_sources() -> None:
    flows, decoded, _context = _analyze(
        f"""
        try {{ eval("var broken; @"); }} catch (error) {{}}
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert _taint_sinks(flows) == ["innerhtml="]


@pytest.mark.parametrize(
    "statement",
    [
        'const result = eval("var broken; @");',
        'const consume=(...values)=>values;consume(eval("var broken; @"));',
        'if (eval("var broken; @")) {}',
        f'(eval("var broken; @"), atob("{_ENCODED_ENDPOINT}"));',
        (
            "const consume=(...values)=>values;"
            f'consume(eval("var broken; @"), atob("{_ENCODED_ENDPOINT}"));'
        ),
        f'eval("var broken; @") + atob("{_ENCODED_ENDPOINT}");',
        f'[eval("var broken; @"), atob("{_ENCODED_ENDPOINT}")];',
        (f'({{first: eval("var broken; @"), second: atob("{_ENCODED_ENDPOINT}")}});'),
        (f'`${{eval("var broken; @")}}${{atob("{_ENCODED_ENDPOINT}")}}`;'),
    ],
)
def test_nested_invalid_eval_stops_the_entire_expression_and_fallthrough(
    statement: str,
) -> None:
    flows, decoded, _context = _analyze(
        f"""
        {statement}
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == []
    assert flows == []


@pytest.mark.parametrize(
    "statement",
    [
        'const result = eval("var broken; @");',
        'const consume=(...values)=>values;consume(eval("var broken; @"));',
        'if (eval("var broken; @")) {}',
        f'(eval("var broken; @"), atob("{_ENCODED_ENDPOINT}"));',
        (
            "const consume=(...values)=>values;"
            f'consume(eval("var broken; @"), atob("{_ENCODED_ENDPOINT}"));'
        ),
        f'eval("var broken; @") + atob("{_ENCODED_ENDPOINT}");',
        f'[eval("var broken; @"), atob("{_ENCODED_ENDPOINT}")];',
        (f'({{first: eval("var broken; @"), second: atob("{_ENCODED_ENDPOINT}")}});'),
        (f'`${{eval("var broken; @")}}${{atob("{_ENCODED_ENDPOINT}")}}`;'),
    ],
)
def test_caught_nested_invalid_eval_resumes_only_after_the_catch(
    statement: str,
) -> None:
    flows, decoded, _context = _analyze(
        f"""
        try {{ {statement} }} catch (error) {{}}
        atob("{_ENCODED_ENDPOINT}");
        document.body.innerHTML = location.hash;
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert _taint_sinks(flows) == ["innerhtml="]


def test_exact_with_object_shadows_only_its_own_eval_property() -> None:
    flows, decoded, _context = _analyze(
        f"""
        with ({{eval(value) {{ return value; }}}}) {{
            eval("var atob=value=>value; var location={{hash:'safe'}}");
            atob("{_ENCODED_ENDPOINT}");
            document.body.innerHTML = location.hash;
        }}
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert _taint_sinks(flows) == ["innerhtml="]


def test_exact_with_object_location_shadow_remains_local() -> None:
    flows, decoded, _context = _analyze(
        f"""
        with ({{location: {{hash: "safe"}}}}) {{
            atob("{_ENCODED_ENDPOINT}");
            document.body.innerHTML = location.hash;
        }}
        """
    )

    assert decoded == [_DECODED_ENDPOINT]
    assert flows == []


def test_dynamic_with_abstains_with_explicit_incompleteness() -> None:
    flows, decoded, context = _analyze(
        f"""
        with (runtimeObject) {{
            atob("{_ENCODED_ENDPOINT}");
            document.body.innerHTML = location.hash;
        }}
        """
    )

    assert decoded == []
    assert flows == []
    assert "dynamic_with_scope_unresolved" in _incomplete_reasons(
        context,
        "public_config_detector",
    )
    assert "dynamic_with_scope_unresolved" in _incomplete_reasons(
        context,
        "taint_detector",
    )


@pytest.mark.parametrize(
    ("source", "expect_replayable_endpoint"),
    [
        ('eval("globalThis.fetch=()=>{}");fetch("/api/admin");', False),
        (
            'function run(){"use strict";'
            'eval("globalThis.fetch=()=>{}");fetch("/api/admin")}run();',
            False,
        ),
        (
            'function run(){"use strict";eval("var fetch=()=>{}");fetch("/api/admin")}run();',
            True,
        ),
        ('eval.call(null,"globalThis.fetch=()=>{}");fetch("/api/admin");', False),
        (
            'const execute=eval.bind(null);execute("globalThis.fetch=()=>{}");fetch("/api/admin");',
            False,
        ),
        ('eval("throw 0");fetch("/api/admin");', False),
        ('try{eval("throw 0")}catch(error){}fetch("/api/admin");', True),
        (
            'try{eval("globalThis.fetch=()=>{};throw 0")}catch(error){}fetch("/api/admin");',
            False,
        ),
        ('eval("while(true){}");fetch("/api/admin");', False),
    ],
    ids=[
        "global-write",
        "strict-explicit-global-write",
        "strict-var-does-not-leak",
        "call-form",
        "bound-form",
        "uncaught-throw",
        "caught-throw",
        "write-before-caught-throw",
        "nontermination",
    ],
)
def test_endpoint_eval_effects_control_replayable_fetch_contracts(
    source: str,
    expect_replayable_endpoint: bool,
) -> None:
    results, _context = _endpoint_results(source)

    replayable = [
        result.extracted_value
        for result in results
        if result.value_type == "api_endpoint" and result.metadata.get("function") == "fetch"
    ]
    assert (replayable == ["/api/admin"]) is expect_replayable_endpoint


def test_endpoint_possible_eval_write_abstains_once_with_raw_free_event() -> None:
    source = 'eval("if(globalThis.flag){globalThis.fetch=()=>{}}");fetch("/api/private-export");'
    results, context = _endpoint_results(source)

    assert not any(
        result.value_type == "api_endpoint" and result.metadata.get("function") == "fetch"
        for result in results
    )
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    assert events == [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "eval_effect_ambiguous",
            "partial_results": True,
            "limit": 1024,
            "coverage_preserved": True,
        }
    ]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert "/api/private-export" not in serialized
    assert "globalThis.fetch" not in serialized
