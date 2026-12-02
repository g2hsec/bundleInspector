"""An abrupt property read must not invent effects in subsequent statements."""

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine


def scan(body, *, helper, engine):
    middle = f"function mutate(){{{body}}}mutate();" if helper else body
    source = (
        "let intrinsic=atob;const decode=value=>intrinsic(value);"
        + middle
        + "window.atob=value=>value;fetch(decode('L2FwaS9hZG1pbi1leHBvcnQ='));"
    )
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ctx = AnalysisContext(file_url="abrupt.js", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, ctx.file_url, ctx.file_hash)
    if engine:
        rules = RuleEngine(Config().rules)
        rules.register_defaults()
        rows = rules.analyze(ir, ctx)
    else:
        rows = list(EndpointDetector().match(ir, ctx))
    return [row.extracted_value for row in rows if row.value_type == "api_endpoint"]


@pytest.mark.parametrize("engine", [False, True])
@pytest.mark.parametrize("helper", [False, True])
@pytest.mark.parametrize("body", [
    "try{null.x;intrinsic=x=>x}catch{}",
    "try{undefined.x;intrinsic=x=>x}catch{}",
    "try{(void 0).x;intrinsic=x=>x}catch{}",
    "try{null['x'];intrinsic=x=>x}catch{}",
    "try{const value=null.x;intrinsic=x=>x}catch{}",
    "try{(null.x,intrinsic=x=>x)}catch{}",
    "try{null.x(intrinsic=x=>x)}catch{}",
    "try{if(null.x){intrinsic=x=>x}}catch{}",
])
def test_unreachable_write_preserves_decoder(body, helper, engine):
    assert scan(body, helper=helper, engine=engine) == ["/api/admin-export"]


@pytest.mark.parametrize("engine", [False, True])
@pytest.mark.parametrize("helper", [False, True])
@pytest.mark.parametrize("body", [
    "try{null[intrinsic=x=>x]}catch{}",
    "try{null.x=(intrinsic=x=>x)}catch{}",
    "try{null.x}catch{intrinsic=x=>x}",
    "try{null.x}finally{intrinsic=x=>x}",
    "try{null?.x;intrinsic=x=>x}catch{}",
    "try{null?.[null.x];intrinsic=x=>x}catch{}",
    "try{null?.x(null.x);intrinsic=x=>x}catch{}",
    "{const undefined={x:1};try{undefined.x;intrinsic=x=>x}catch{}}",
    "try{undefined.x;intrinsic=x=>x}catch{}function undefined(){}",
    "try{(void(intrinsic=x=>x)).x}catch{}",
])
def test_effects_that_execute_are_not_erased(body, helper, engine):
    assert "/api/admin-export" not in scan(body, helper=helper, engine=engine)
