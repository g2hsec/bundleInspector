"""Deep completion trees and exhausted expression stacks retain truthful prefixes."""

from __future__ import annotations

import json
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated


@pytest.mark.parametrize("shape", ["array", "binary", "unary", "left-logical", "right-logical", "conditional"])
def test_expression_completion_walk_handles_deep_trees_without_recursion(shape):
    literal = {"type": "Literal", "value": True}
    node = literal
    for _ in range(5000):
        if shape == "array":
            node = {"type": "ArrayExpression", "elements": [node]}
        elif shape == "unary":
            node = {"type": "UnaryExpression", "operator": "!", "argument": node}
        elif shape == "conditional":
            node = {"type": "ConditionalExpression", "test": literal, "consequent": node, "alternate": literal}
        else:
            node = {"type": "BinaryExpression" if shape == "binary" else "LogicalExpression",
                    "operator": "+" if shape == "binary" else "&&",
                    "left": literal if shape == "right-logical" else node,
                    "right": node if shape == "right-logical" else literal}
    flow = {"bool_constants": {}, "function_returns": {}}
    expected = {"normal", "throw"} if shape in {"unary", "binary"} else {"normal"}
    assert EndpointDetector()._flow_expression_completions(node, flow) == frozenset(expected)
    flow["recovery_primitive_completions"] = {id(literal): frozenset({"throw"})}
    assert EndpointDetector()._flow_expression_completions(node, flow) == frozenset({"throw"})


@pytest.mark.parametrize("negations", [5000, 5001])
def test_deep_negated_condition_keeps_the_same_branch_decision(negations):
    node = {"type": "Literal", "value": 1}
    for _ in range(negations):
        node = {"type": "UnaryExpression", "operator": "!", "argument": {
            "type": "ParenthesizedExpression", "expression": node,
        }}
    normal = {"type": "Literal", "value": 1}
    throwing = {"type": "Literal", "value": 2}
    condition = {"type": "ConditionalExpression", "test": node, "consequent": normal, "alternate": throwing}
    flow = {"bool_constants": {}, "function_returns": {},
            "recovery_primitive_completions": {id(throwing): frozenset({"throw"})}}
    detector = EndpointDetector()
    assert detector._flow_static_primitive(node, flow, None) == (True, negations % 2 == 0)
    expected = {"throw", "normal"} if negations % 2 == 0 else {"throw"}
    assert detector._flow_expression_completions(condition, flow) == frozenset(expected)


def _scan(source, engine=False):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "stack.js", "stack")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if engine:
        rules = RuleEngine(Config().rules)
        rules.register_defaults()
        results = authenticated(rules.analyze(ir, context), context.source_content)
    else:
        results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    return [row.extracted_value for row in results if row.value_type == "api_endpoint"], context.metadata.get("analysis_incomplete", [])


@pytest.mark.parametrize("engine", [False, True])
def test_exhausted_value_stack_keeps_completed_call_and_blocks_unvisited_suffix(monkeypatch, engine):
    original = EndpointDetector._flow_eval_expr

    def exhausted(self, node, env, flow, **kwargs):
        if isinstance(node, dict) and node.get("type") == "Literal" and node.get("value") == "trigger":
            raise RecursionError("authored stack exhaustion")
        return original(self, node, env, flow, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_flow_eval_expr", exhausted)
    endpoints, events = _scan('fetch("/before");void "trigger";fetch("/after");', engine)
    assert endpoints == ["/before"]
    assert events == [{"component": "endpoint_detector", "rule_id": "endpoint-detector",
                       "phase": "http_provenance", "reason": "provenance_recursion_exhausted",
                       "partial_results": True, "limit": 0, "coverage_preserved": True}]


def test_truncated_expression_cannot_certify_transport_after_hidden_getter():
    source = (
        'fetch("/before");Object.defineProperty(globalThis,"x",{get(){fetch=()=>{};return 0}});'
        + "!" * 600 + 'x;fetch("/after");'
    )
    endpoints, events = _scan(source)
    assert endpoints == ["/before"]
    assert any(event.get("reason") in {"unsupported_expression_ast", "provenance_recursion_exhausted"} for event in events)
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
vm.runInNewContext(JSON.parse(fs.readFileSync(0,'utf8')),{fetch:value=>calls.push(value)},{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(source), capture_output=True,
                          text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == endpoints
