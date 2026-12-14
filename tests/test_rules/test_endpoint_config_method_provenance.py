"""Method emission consumes current config state without guessing unresolved verbs."""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated


def _scan_config(source):
    parsed = parse_js(source)
    assert parsed.success
    context = AnalysisContext(file_url="fixture.js", file_hash="hash", source_content=source)
    findings = [
        finding
        for finding in authenticated(EndpointDetector().match(build_ir(parsed.ast, "fixture.js", "hash"), context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    return findings, context


@pytest.mark.parametrize(
    ("source", "method"),
    [
        ("const config={method:'POST'};fetch('/api/config',config);", "POST"),
        ("const method='PUT';const config={method};fetch('/api/config',config);", "PUT"),
        ("const config={method:'PATCH'};const alias=config;fetch('/api/config',alias);", "PATCH"),
        ("const config={method:'PUT'};fetch('/api/config',{method:'POST',...config});", "PUT"),
        # Other unresolved RequestInit fields can require observable conversion.
        # FIX-R3A (R3-05): the literal after the spread is the init's own verb; only the
        # conversion of the spread-in members is unresolved (`init_member_conversion_preserves_members`,
        # F02-7 §12.2.1).
        ("fetch('/api/config',{...runtimeConfig,method:'PATCH'});", "PATCH"),
        (
            "const config={method:'POST'};config.method='DELETE';fetch('/api/config',config);",
            "DELETE",
        ),
        (
            "const config={};function setup(){config.method='PUT';}setup();fetch('/api/config',config);",
            "PUT",
        ),
        ("let config;({config}={config:{method:'PATCH'}});fetch('/api/config',config);", "PATCH"),
        ("{const method='POST';const config={method};fetch('/api/config',config);}", "POST"),
        ("const config={'method':'PATCH'};fetch('/api/config',config);", "PATCH"),
        ("const config={['method']:'DELETE'};fetch('/api/config',config);", "DELETE"),
        ("const req=new Request('/api/config',{method:'POST'});fetch(req);", "POST"),
        (
            "const req=new Request('/api/config',{method:'POST'});const config={method:'PUT'};fetch(req.clone(),config);",
            "PUT",
        ),
        (
            "const req=new Request('/api/config',{method:'DELETE'});const config={headers:{Accept:'text/plain'}};fetch(req,config);",
            "DELETE",
        ),
        ("const req=new Request('/api/config',runtimeConfig);fetch(req,{method:'PUT'});", "PUT"),
        ("const config={method:'PATCH'};fetch.call(null,'/api/config',config);", "PATCH"),
        ("const config={};fetch('/api/config',config);", "GET"),
        ("const config={headers:{Accept:'text/plain'}};fetch('/api/config',config);", "GET"),
        ("const config={headers:{Accept:'text/plain'}};fetch('/api/config',{...config});", "GET"),
        ("const config={};const req=new Request('/api/config',config);fetch(req);", "GET"),
        ("fetch('/api/config',runtimeConfig);", "UNKNOWN"),
        ("let config={method:'POST'};config=runtimeConfig;fetch('/api/config',config);", "UNKNOWN"),
        ("fetch('/api/config',{method:'POST',...runtimeConfig});", "UNKNOWN"),
        ("const config={method:runtimeMethod};fetch('/api/config',config);", "UNKNOWN"),
        ("{const method='POST';}fetch('/api/config',{method});", "UNKNOWN"),
        (
            "const config={method:'POST'};config[runtimeKey]=runtimeValue;fetch('/api/config',config);",
            None,
        ),
        ("const config={get method(){return 'POST';}};fetch('/api/config',config);", "UNKNOWN"),
        ("const req=new Request('/api/config',runtimeConfig);fetch(req);", "UNKNOWN"),
        (
            "const req=new Request('/api/config',{method:'POST'});fetch(req,runtimeConfig);",
            "UNKNOWN",
        ),
        (
            "const req=new Request('/api/config',{method:'POST'});const config=runtimeConfig;fetch(req,config);",
            "UNKNOWN",
        ),
        ("fetch('/api/config',{method:'POST',[runtimeKey]:runtimeValue});", "UNKNOWN"),
        (
            "const req=new Request('/api/config',{method:'POST'});fetch(req,{...runtimeConfig,headers:{Accept:'text/plain'}});",
            "UNKNOWN",
        ),
        (
            "import axios from 'axios';const config={url:'/api/config',method:'PATCH'};axios(config);",
            "PATCH",
        ),
        (
            "import axios from 'axios';const config={url:'/api/config',method:'POST'};axios.request(config);",
            "POST",
        ),
        (
            "import axios from 'axios';const config={method:runtimeMethod};axios.get('/api/config',config);",
            "GET",
        ),
        (
            "import axios from 'axios';const config={url:'/api/config',...runtimeConfig};axios(config);",
            "UNKNOWN",
        ),
        ("const config={method:'POST'};config.method++;fetch('/api/config',config);", "UNKNOWN"),
        (
            "const config={method:'POST'};config.method+=runtimeMethod;fetch('/api/config',config);",
            None,
        ),
        ("const config={method:'POST'};delete config.method;fetch('/api/config',config);", "GET"),
        ("const config={__proto__:{method:'POST'}};fetch('/api/config',config);", "UNKNOWN"),
        ("const config={Method:'POST'};fetch('/api/config',config);", "GET"),
        ("const config={method:'POST'};mutate(config);fetch('/api/config',config);", "UNKNOWN"),
        (
            "const config={method:'POST'};mutate(config);config.method='PATCH';fetch('/api/config',config);",
            None,
        ),
        (
            "const config={method:'POST',prepare:custom};config.prepare();fetch('/api/config',config);",
            "UNKNOWN",
        ),
        (
            "const config={method:'PUT',__proto__:{method:'POST'}};fetch('/api/config',config);",
            "PUT",
        ),
    ],
    ids=[
        "bound",
        "shorthand",
        "alias",
        "known-spread",
        "restored-after-unknown-spread",
        "mutation",
        "helper-mutation",
        "destructuring",
        "block-scope",
        "literal-key",
        "computed-literal-key",
        "request-inherit",
        "request-clone-override",
        "request-method-free-override",
        "request-unknown-then-exact",
        "fetch-call",
        "bound-empty-default",
        "bound-method-free-default",
        "known-spread-default",
        "request-empty-default",
        "dynamic-options",
        "killed-config",
        "unknown-spread-last",
        "dynamic-method",
        "escaped-binding",
        "dynamic-write",
        "getter-abstention",
        "request-dynamic-init",
        "request-dynamic-override",
        "request-bound-dynamic-override",
        "computed-key-last",
        "request-unknown-spread-override",
        "axios-config",
        "axios-request-config",
        "axios-explicit-method",
        "axios-unknown-spread",
        "update-invalidates",
        "compound-invalidates",
        "delete-proves-absence",
        "prototype-abstention",
        "case-sensitive-key",
        "opaque-argument",
        "opaque-then-restored",
        "opaque-receiver",
        "own-method-over-prototype",
    ],
)
def test_method_uses_current_flow_config(source, method):
    findings, context = _scan_config(source)
    if method is None:
        assert findings == []
        assert context.metadata["analysis_incomplete"] == [{
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": "member_update_semantics_unresolved",
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }]
        captured = "const send=fetch;" + source.replace("fetch(", "send(")
        findings, context = _scan_config(captured)
        assert context.metadata["analysis_incomplete"] == [{
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        } for reason in ["member_update_semantics_unresolved", "native_argument_conversion_unresolved"]]
        method = "UNKNOWN"
    assert len(findings) == 1
    finding = findings[0]
    assert finding.metadata["method"] == method
    assert finding.metadata["request_contract"]["method"] == method
    assert finding.title.startswith(f"API Endpoint: {method} ")
    assert finding.description.startswith(f"HTTP {method} call ")
    assert method.lower() in finding.tags
    if method == "UNKNOWN":
        assert "get" not in finding.tags
    assert "config-method" not in json.dumps(finding.metadata)


def test_method_config_is_snapshotted_at_each_call():
    source = """
        const config={method:'POST',headers:{'X-Stage':'before'}};
        fetch('/api/before',config);
        config.method=runtimeMethod;
        fetch('/api/unknown',config);
        config.method='PATCH';
        config.headers={'X-Stage':'after'};
        fetch('/api/after',config);
    """
    original, original_context = _scan_config(source)
    assert {row.extracted_value: row.metadata["method"] for row in original} == {
        "/api/before": "POST", "/api/unknown": "UNKNOWN",
    }
    captured = "const send=fetch;" + source.replace("fetch(", "send(")
    rows, captured_context = _scan_config(captured)
    assert original_context.metadata == captured_context.metadata
    findings = {row.extracted_value: row for row in rows}
    assert {url: finding.metadata["method"] for url, finding in findings.items()} == {
        "/api/before": "POST",
        "/api/unknown": "UNKNOWN",
        # runtimeMethod can install an accessor while the previous call converts it.
        "/api/after": "UNKNOWN",
    }
    assert findings["/api/before"].metadata["request_contract"]["headers"] == {"X-Stage": "before"}
    assert findings["/api/after"].metadata["request_contract"]["headers"] == {}


def test_primitive_method_branches_and_fresh_config_restore_exact_values():
    from tests.test_rules.test_endpoint_provenance import _analyze

    source = """
        const config={method:'POST',headers:{'X-Stage':'before'}};
        fetch('/api/before',config);
        config.method=choice?'DELETE':'PUT';
        fetch('/api/branch',config);
        config.method='PATCH';
        config.headers={'X-Stage':'after'};
        fetch('/api/after',config);
    """
    findings, context = _analyze(source)
    assert {(row.extracted_value, row.metadata["method"]) for row in findings} == {
        ("/api/before", "POST"), ("/api/branch", "DELETE"),
        ("/api/branch", "PUT"), ("/api/after", "PATCH"),
    }
    assert context.metadata.get("analysis_incomplete", []) == []
    by_url = {row.extracted_value: row for row in findings}
    assert by_url["/api/before"].metadata["request_contract"]["headers"] == {"X-Stage": "before"}
    assert by_url["/api/after"].metadata["request_contract"]["headers"] == {"X-Stage": "after"}
    fresh, _ = _analyze("const send=fetch;let config={method:'POST'};mutate(config);"
                        "config={method:'PATCH'};send('/api/fresh',config);")
    assert [(row.extracted_value, row.metadata["method"]) for row in fresh] == [
        ("/api/fresh", "PATCH"),
    ]


def test_opaque_method_conversion_can_prevent_later_assignment_from_restoring_it():
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for this authored RequestInit conversion control")
    script = r"""
const calls=[];
const fetch=(url,init)=>calls.push(new Request(new URL(url,'https://example.test'),init).method);
const config={method:'POST'};
const runtimeMethod={toString(){Object.defineProperty(config,'method',{
 get(){return 'DELETE'},set(){}
});return 'PUT'}};
fetch('/before',config);
config.method=runtimeMethod;
fetch('/unknown',config);
config.method='PATCH';
fetch('/after',config);
process.stdout.write(JSON.stringify(calls));
"""
    result = subprocess.run([node, "-e", script], text=True, capture_output=True,
                            check=True, timeout=10)
    assert json.loads(result.stdout) == ["POST", "PUT", "DELETE"]
