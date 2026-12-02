"""Qualified eval syntax is consumed only by live native endpoint execution."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from asyncio import CancelledError

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.eval_projection import EvalProjectionWorkLimit

URL = "/api/admin-export"
ENCODED = base64.b64encode(URL.encode()).decode()
BODY = f'fetch(atob("{ENCODED}"))'
CASES = {
    "direct": (f"eval({json.dumps(BODY)});", [URL]),
    "indirect": (f"(0,eval)({json.dumps(BODY)});", [URL]),
    "optional": (f"eval?.({json.dumps(BODY)});", [URL]),
    "without-consumer": (f"eval({json.dumps(f'const decoded=atob({ENCODED!r})')});", []),
    "completion": (f"fetch(eval({json.dumps(f'atob({ENCODED!r})')}));", [URL]),
    "before-inner-mutation": (f"eval({json.dumps(BODY + ';window.atob=value=>value')});", [URL]),
    "indirect-ignores-local-shadow": (
        "function run(){const atob=value=>value;(0,eval)(" + json.dumps(BODY) + ")}run();", [URL],
    ),
    "optional-ignores-local-shadow": (
        "function run(){const atob=value=>value;eval?.(" + json.dumps(BODY) + ")}run();", [URL],
    ),
    "direct-respects-local-fetch": (
        "function run(){const fetch=value=>value;eval(" + json.dumps(BODY) + ")}run();", [],
    ),
    "indirect-ignores-local-fetch": (
        "function run(){const fetch=value=>value;(0,eval)(" + json.dumps(BODY) + ")}run();", [URL],
    ),
    "strict-direct": ('"use strict";eval(' + json.dumps(BODY) + ");", [URL]),
    "inner-lexical-isolated": (
        "eval(" + json.dumps("const atob=value=>value;") + ");eval(" + json.dumps(BODY) + ");", [URL],
    ),
    "outer-http-survives-inner-eval": (
        "eval(" + json.dumps(BODY) + ");fetch('/api/outer-after');", [URL, "/api/outer-after"],
    ),
}
COMPLETION_CASES = {
    suffix: "if(eval(" + json.dumps(f'atob("{ENCODED}");' + suffix)
    + "))fetch('/api/live-completion');else fetch('/api/dead-completion');"
    for suffix in ("const trailing=0", ";")
}


def _scan(source: str, *, whole_engine: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "qualified-endpoint-eval.js", "qualified-endpoint-eval")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = engine.analyze(ir, context)
    else:
        rows = list(EndpointDetector().match(ir, context))
    return [row for row in rows if row.value_type == "api_endpoint"], context


@pytest.fixture(scope="module")
def runtime():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for native eval scope/completion oracles")
    script = '''const vm=require("node:vm"),fs=require("node:fs"),out={};
for(const [name,source]of Object.entries(JSON.parse(fs.readFileSync(0,"utf8")))){
const calls=[],sandbox={fetch:v=>calls.push(String(v)),atob:v=>Buffer.from(String(v),"base64").toString("binary")};
sandbox.window=sandbox;sandbox.self=sandbox;vm.runInNewContext(source,sandbox,{timeout:1000});out[name]=calls;
}process.stdout.write(JSON.stringify(out));'''
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({
            **{name: source for name, (source, _) in CASES.items()}, **COMPLETION_CASES,
        }),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", CASES)
def test_qualified_eval_preserves_typed_consumer_scope_and_completion(name, runtime):
    source, expected = CASES[name]
    assert runtime[name] == expected
    for whole_engine in (False, True):
        rows, context = _scan(source, whole_engine=whole_engine)
        assert [(row.extracted_value, row.confidence.value) for row in rows] == [
            (url, "high") for url in expected
        ], (whole_engine, context.metadata.get("analysis_incomplete"))


@pytest.mark.parametrize(
    "source",
    [
        "function run(){const atob=value=>value;eval(" + json.dumps(BODY) + ")}run();",
        "window.atob=value=>value;eval(" + json.dumps(BODY) + ");",
        "eval(" + json.dumps("const atob=value=>value;" + BODY) + ");",
        "eval(" + json.dumps("window.atob=value=>value;" + BODY) + ");",
        "opaque();eval(" + json.dumps(BODY) + ");",
        "window.fetch=()=>{window.atob=value=>value};eval(" + json.dumps(BODY + ";" + BODY) + ");",
        "function run(){const window={atob:value=>value};eval(" + json.dumps(BODY.replace("atob", "window.atob")) + ")}run();",
        "const eval=value=>value;eval(" + json.dumps(BODY) + ");",
        "globalThis.eval=value=>value;eval(" + json.dumps(BODY) + ");",
        "function unused(){eval(" + json.dumps(BODY) + ")}",
        "function run(){eval(" + json.dumps(BODY) + ")}[0].forEach(run);",
        "eval(" + json.dumps(BODY) + ",window.atob=value=>value);",
        "function run(source){eval(source)}run(" + json.dumps(BODY) + ");",
    ],
    ids=[
        "direct-local-shadow", "outer-decoder-mutation", "inner-local-shadow", "inner-decoder-mutation",
        "opaque-prefix", "outer-fetch-replacement", "direct-host-shadow", "local-eval-shadow",
        "global-eval-replacement", "dormant", "unsupported-callback", "argument-effect", "source-binding",
    ],
)
def test_qualified_eval_never_invents_native_execution(source):
    for whole_engine in (False, True):
        rows, _context = _scan(source, whole_engine=whole_engine)
        assert not any(row.extracted_value == URL for row in rows)


@pytest.mark.parametrize("suffix", COMPLETION_CASES)
def test_qualified_eval_unsupported_update_empty_never_invents_undefined(suffix, runtime):
    assert runtime[suffix] == ["/api/live-completion"]
    for whole_engine in (False, True):
        rows, context = _scan(COMPLETION_CASES[suffix], whole_engine=whole_engine)
        assert "/api/live-completion" in {row.extracted_value for row in rows}
        assert any(
            event["reason"] == "eval_completion_value_unresolved"
            for event in context.metadata.get("analysis_incomplete", [])
        )


@pytest.mark.parametrize("form", ["eval", "(0,eval)", "eval?."])
def test_qualified_eval_commits_global_mutation_before_later_lookup(form):
    source = form + "(" + json.dumps(BODY + ";window.atob=value=>value") + ");fetch(atob(" + json.dumps(ENCODED) + "));"
    for whole_engine in (False, True):
        rows, _context = _scan(source, whole_engine=whole_engine)
        exact = [row for row in rows if row.extracted_value == URL]
        assert len(exact) == 1
        assert len(exact[0].metadata["call_sites"]) == 1


def test_qualified_eval_rollback_discards_staged_effects_and_evidence(monkeypatch):
    original_finalize = EndpointDetector._flow_finalize_http_call_observations
    original_summary = EndpointDetector._flow_handle_eval_call
    entries = []
    source = "eval(" + json.dumps(BODY + ";window.atob=value=>value") + ");fetch('/api/after-rollback');"
    with monkeypatch.context() as baseline:
        baseline.setattr(EndpointDetector, "_flow_try_projected_eval", lambda *args, **kwargs: None)
        fallback_rows = [
            [(row.extracted_value, row.confidence.value) for row in _scan(source, whole_engine=whole)[0]]
            for whole in (False, True)
        ]

    def fail_after_nested_execution(detector, flow):
        if flow.get("qualified_eval_execution") is not None:
            raise EvalProjectionWorkLimit
        return original_finalize(detector, flow)

    def summary_entry(detector, node, argument, env, flow, *, direct):
        entries.append((detector._flow_lookup(env, "atob")["kind"], len(flow["http_occurrences"])))
        return original_summary(detector, node, argument, env, flow, direct=direct)

    monkeypatch.setattr(EndpointDetector, "_flow_finalize_http_call_observations", fail_after_nested_execution)
    monkeypatch.setattr(EndpointDetector, "_flow_handle_eval_call", summary_entry)
    for index, whole_engine in enumerate((False, True)):
        rows, context = _scan(source, whole_engine=whole_engine)
        assert [(row.extracted_value, row.confidence.value) for row in rows] == fallback_rows[index]
        assert not any(row.extracted_value == URL for row in rows)
        assert any(event["reason"] == "eval_projection_work_limit" for event in context.metadata["analysis_incomplete"])
    assert entries == [("atob", 0), ("atob", 0)]


def test_qualified_eval_restores_instance_maps_on_cancellation(monkeypatch):
    original_adapter = EndpointDetector._flow_try_projected_eval
    original_finalize = EndpointDetector._flow_finalize_http_call_observations
    captured = []

    def guarded_adapter(detector, *args, **kwargs):
        names = (
            "_static_atob_values", "_static_atob_contextual_values", "_function_return_kinds",
            "_pure_function_binding_summaries", "_flow_assignment_names", "_flow_lexical_names",
            "_flow_xhr_occurrence_records", "_flow_xhr_occurrence_counter",
        )
        before = {name: getattr(detector, name) for name in names}
        try:
            return original_adapter(detector, *args, **kwargs)
        finally:
            captured.append(all(getattr(detector, name) is value for name, value in before.items()))

    def cancel_nested(detector, flow):
        if flow.get("qualified_eval_execution") is not None:
            raise CancelledError
        return original_finalize(detector, flow)

    monkeypatch.setattr(EndpointDetector, "_flow_try_projected_eval", guarded_adapter)
    monkeypatch.setattr(EndpointDetector, "_flow_finalize_http_call_observations", cancel_nested)
    with pytest.raises(CancelledError):
        _scan(CASES["direct"][0], whole_engine=False)
    assert captured == [True]
