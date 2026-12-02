"""Decoded projections cannot override a later native-authority loss."""

from __future__ import annotations

import base64
import json
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated


def _input(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "live-admission.js", "live-admission")
    return ir, AnalysisContext(ir.file_url, ir.file_hash, source)


@pytest.mark.parametrize("detector,decoded", [
    (FlagDetector, "feature_flag_checkout_000"),
    (SecretDetector, "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
])
@pytest.mark.parametrize("effect", [
    "globalThis.runtimeEffect();",
    'const side={get value(){window.atob=()=>"/custom"}};side.value;',
    'const side={};Object.defineProperty(side,"value",'
    '{get(){window.atob=()=>"/custom"}});side.value;',
])
def test_effect_uncertainty_is_not_accepted_by_other_decoders(detector, decoded, effect):
    encoded = base64.b64encode(decoded.encode()).decode()
    ir, context = _input(effect + f'atob("{encoded}");')
    analysis = public_static_analysis(ir, context)
    assert analysis.atob_candidates == ()
    assert [candidate.decoded_value for candidate in analysis._degraded_atob_candidates] == [decoded]
    assert any(event["reason"] == "static_atob_effect_authority_unresolved"
               for event in context.metadata["analysis_incomplete"])
    results = list(detector().match(ir, context))
    transformed = [result for result in results if "static-transform-atob" in result.tags]
    if detector is SecretDetector and effect == "globalThis.runtimeEffect();":
        # SEC-06 (00_WORKPLAN 2.1 P3): uncertainty that comes only from external code reports a
        # direct-literal provider credential at MEDIUM with an explicit decoder assumption. The
        # in-file getter rewrites of window.atob below stay unaccepted (P2).
        assert [
            (
                result.value_type,
                result.confidence.value,
                "static-transform-authority-assumed" in result.tags,
                result.extracted_value,
            )
            for result in transformed
        ] == [("github_pat", "medium", True, encoded)]
    else:
        assert not transformed

    control_ir, control_context = _input(f'const nativeAtob=atob;{effect}nativeAtob("{encoded}");')
    assert [candidate.decoded_value for candidate in public_static_analysis(
        control_ir, control_context,
    ).atob_candidates] == [decoded]
    assert any("static-transform-atob" in result.tags
               for result in detector().match(control_ir, control_context))


@pytest.mark.parametrize("whole_engine", [False, True], ids=["detector", "engine"])
@pytest.mark.parametrize("effect", [
    'const side={get value(){return false}};side.value;',
    'const side={};Object.defineProperty(side,"value",{get(){return false}});side.value;',
])
def test_live_native_proof_recovers_pure_getter_projection(whole_engine, effect):
    source = effect + 'fetch(atob("L2FwaS9hZG1pbi1leHBvcnQ="));'
    ir, context = _input(source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        results = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    assert [(row.extracted_value, row.confidence.value) for row in results
            if row.value_type == "api_endpoint"] == [("/api/admin-export", "high")]


@pytest.mark.parametrize("before", [True, False], ids=["captured-first", "lookup-later"])
@pytest.mark.parametrize("saved_transport", [False, True], ids=["global-fetch", "saved-fetch"])
def test_method_acquisition_precedes_argument_effects(before, saved_transport):
    effect = "globalThis.runtimeEffect()"
    argument = '"L2FwaS9hZG1pbi1leHBvcnQ="'
    source = (
        f'const nativeAtob=atob;fetch(nativeAtob.call(null,{argument},{effect}));'
        if before else f'const nativeAtob=atob;{effect};fetch(nativeAtob.call(null,{argument}));'
    )
    if saved_transport:
        source = "const send=fetch;" + source.replace("fetch(", "send(")
    ir, context = _input(source)
    analysis = public_static_analysis(ir, context)
    assert bool(analysis.atob_candidates) is before
    values = [row.extracted_value for row in authenticated(EndpointDetector().match(ir, context), context.source_content)
              if row.value_type == "api_endpoint"]
    assert values == (["/api/admin-export"] if before else ["${dynamic}"] if saved_transport else [])
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const native=value=>atob(value),context=vm.createContext({atob:native,fetch:value=>calls.push(value)});
context.runtimeEffect=()=>{context.fetch=()=>{};native.call=()=>'/method-changed'};
vm.runInContext(JSON.parse(fs.readFileSync(0,'utf8')),context,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(source), capture_output=True,
                          text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == (["/api/admin-export"] if before else ["/method-changed"] if saved_transport else [])


@pytest.mark.parametrize("detector,decoded", [
    (FlagDetector, "feature_flag_checkout_000"),
    (SecretDetector, "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
])
@pytest.mark.parametrize("template", [
    'let intrinsic=atob;function mutate(){intrinsic=v=>v}'
    'globalThis.run(mutate);intrinsic("{encoded}");',
    'let intrinsic=atob;(0,eval)("intrinsic=v=>v");intrinsic("{encoded}");',
    'let intrinsic=atob;const decode=v=>intrinsic(v);'
    'function mutate(){intrinsic=v=>v}globalThis.run(mutate);decode("{encoded}");',
], ids=["escaped-callback", "global-lexical-eval", "helper-escaped-callback"])
def test_mutable_decoder_cell_cannot_publish_stale_decoded_findings(detector, decoded, template):
    encoded = base64.b64encode(decoded.encode()).decode()
    source = template.replace("{encoded}", encoded)
    ir, context = _input(source)
    analysis = public_static_analysis(ir, context)
    assert analysis.atob_candidates == ()
    assert [candidate.decoded_value for candidate in analysis._degraded_atob_candidates] == [decoded]
    assert not any("static-transform-atob" in result.tags
                   for result in detector().match(ir, context))


_MUTABLE_INPUTS = [
    'const native=atob;function decode(v){globalThis.run(()=>v="L2FwaS9ib3R0b20=");'
    'return native(v)}{use}(decode("{encoded}"));',
    'let encoded="{encoded}";const native=atob;const decode=()=>native(encoded);'
    'globalThis.run(()=>encoded="L2FwaS9ib3R0b20=");{use}(decode());',
    'const native=atob;function decode(v){eval(\'v="L2FwaS9ib3R0b20="\');'
    'return native(v)}{use}(decode("{encoded}"));',
    'let encoded="{encoded}";const native=atob;'
    'globalThis.run(()=>encoded="L2FwaS9ib3R0b20=");{use}(native(encoded));',
]


@pytest.mark.parametrize("template", _MUTABLE_INPUTS,
                         ids=["parameter-callback", "capture-callback", "parameter-eval", "direct"])
@pytest.mark.parametrize("whole_engine", [False, True], ids=["detector", "engine"])
@pytest.mark.parametrize("saved_transport", [False, True], ids=["global-fetch", "saved-fetch"])
def test_native_decoder_does_not_recover_mutated_encoded_input(template, whole_engine, saved_transport):
    source = template.replace("{encoded}", "L2FwaS90b3A=").replace("{use}", "fetch")
    if saved_transport:
        source = "const send=fetch;" + source.replace("fetch(", "send(")
    ir, context = _input(source)
    analysis = public_static_analysis(ir, context)
    assert analysis.atob_candidates == ()
    assert analysis._degraded_atob_candidates
    assert all(not candidate.result_expression_ranges
               for candidate in analysis._degraded_atob_candidates)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        results = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        results = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    acquired_before_effect = template.startswith("const native=atob;function decode")
    assert [(row.extracted_value, row.confidence.value) for row in results
            if row.value_type == "api_endpoint"] == (
                [("${dynamic}", "low")] if acquired_before_effect or saved_transport else []
            )
    assert any(event["reason"] == "static_atob_effect_authority_unresolved"
               for event in context.metadata["analysis_incomplete"])
    script = r"""
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
const context=vm.createContext({atob,fetch:value=>calls.push(value)});
context.run=callback=>{context.fetch=()=>{};callback()};
vm.runInContext(JSON.parse(fs.readFileSync(0,'utf8')),context,{timeout:1000});
process.stdout.write(JSON.stringify(calls));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps(source), capture_output=True,
                          text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == (["/api/bottom"] if acquired_before_effect or saved_transport else [])


@pytest.mark.parametrize("template", _MUTABLE_INPUTS)
@pytest.mark.parametrize("detector,decoded", [
    (FlagDetector, "feature_flag_checkout_000"),
    (SecretDetector, "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
])
def test_mutated_encoded_input_cannot_publish_stale_other_findings(template, detector, decoded):
    encoded = base64.b64encode(decoded.encode()).decode()
    source = template.replace("{encoded}", encoded).replace("{use}", "void")
    ir, context = _input(source)
    assert public_static_analysis(ir, context).atob_candidates == ()
    assert not any("static-transform-atob" in result.tags
                   for result in detector().match(ir, context))


@pytest.mark.parametrize("body", [
    'const encoded="L2FwaS90b3A=";globalThis.run();return native(encoded)',
    'let encoded="L2FwaS90b3A=";globalThis.run();return native(encoded)',
    'globalThis.run();return native(v)',
])
def test_opaque_effect_preserves_immutable_or_unwritten_local_input(body):
    ir, context = _input(
        f'const native=atob;function decode(v){{{body}}}fetch(decode("L2FwaS90b3A="));'
    )
    assert [candidate.decoded_value
            for candidate in public_static_analysis(ir, context).atob_candidates] == ["/api/top"]
    assert [(row.extracted_value, row.confidence.value)
            for row in authenticated(EndpointDetector().match(ir, context), context.source_content)
            if row.value_type == "api_endpoint"] == [("/api/top", "high")]


@pytest.mark.parametrize("effect", [
    'atob({toString(){intrinsic=v=>v;return ""}});',
    'fetch({toString(){intrinsic=v=>v;return "/api/other"}});',
    'setTimeout(()=>{}, {valueOf(){intrinsic=v=>v;return 0}});',
    'window.addEventListener("event",()=>{}, {get capture(){intrinsic=v=>v;return false}});',
    'globalThis.run();eval("intrinsic=atob");',
])
@pytest.mark.parametrize("detector,decoded", [
    (FlagDetector, "feature_flag_checkout_000"),
    (SecretDetector, "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
])
def test_native_call_conversions_do_not_preserve_mutable_decoder_proof(effect, detector, decoded):
    encoded = base64.b64encode(decoded.encode()).decode()
    ir, context = _input(f'let intrinsic=atob;{effect}intrinsic("{encoded}");')
    assert public_static_analysis(ir, context).atob_candidates == ()
    assert not any("static-transform-atob" in result.tags
                   for result in detector().match(ir, context))


@pytest.mark.parametrize("name,expected", [
    ("before", "/api/admin-export"),
    ("after", "/api/admin-export"),
    ("restore", "/api/other"),
    ("alias", "/api/admin-export"),
    ("helper", "/api/admin-export"),
    ("dormant", "/api/other"),
    ("unrelated", "/api/other"),
    ("opaque", None),
    ("getter", None),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_argument_vector_methods_retain_preallocation_prototype_authority(name, expected, reverse):
    from tests.test_detection_quality import (
        test_static_atob_callable_method_runtime_authority as methods,
    )

    base = (
        f'const args=["{methods._ENCODED}"],invoke=atob.apply;'
        'const decode=invoke.bind(atob,null,args);'
    )
    use = f'args.fill("{methods._ENCODED_OTHER}");fetch(decode());'
    custom = 'Array.prototype.fill=function(){return this};'
    sources = {
        "before": custom + base + use,
        "after": base + custom + use,
        "restore": 'const original=Array.prototype.fill;' + custom
        + 'Array.prototype.fill=original;' + base + use,
        "alias": 'const proto=Array.prototype;proto.fill=function(){return this};' + base + use,
        "helper": 'function poison(p){p.fill=function(){return this}}poison(Array.prototype);'
        + base + use,
        "dormant": 'if(false){' + custom + '}' + base + use,
        "unrelated": 'const old=[];old.fill=function(){return this};' + base + use,
        "opaque": 'globalThis.opaque();' + base + use,
        "getter": 'Object.defineProperty(Array.prototype,"fill",'
        '{get(){return function(){return this}}});' + base + use,
    }
    source = sources[name]
    oracle_source = (
        'globalThis.opaque=()=>{Array.prototype.fill=function(){return this}};' + source
        if name == "opaque" else source
    )
    runtime_value = expected or "/api/admin-export"
    assert methods._run_node(methods._CallableCase(name, oracle_source, (), False)) == {
        "fetched": [runtime_value], "error": None,
    }
    candidates, endpoints, _potentials, events = methods._scanner_snapshot(
        source, reverse_rule_order=reverse,
    )
    if expected is not None:
        assert candidates == endpoints == (expected,)
    else:
        assert candidates == ()
        assert not any(value in {"/api/admin-export", "/api/other"} for value in endpoints)
        assert events


@pytest.mark.parametrize("case_id", ["V22", "V26"])
def test_custom_prototype_vector_method_never_decodes_the_native_mutation_result(case_id):
    from tests.test_detection_quality import (
        test_static_atob_callable_method_runtime_authority as methods,
    )

    case = next(case for case in methods._CASES if case.name.startswith(case_id))
    assert methods._run_node(case) == {"fetched": [methods._DECODED], "error": None}
    for reverse in (False, True):
        candidates, endpoints, _potentials, _events = methods._scanner_snapshot(
            case.source, reverse_rule_order=reverse,
        )
        assert candidates == endpoints == (methods._DECODED,)
