"""Discarded callee snapshots must not change endpoint evaluation semantics."""

from __future__ import annotations

import hashlib
import inspect
from dataclasses import asdict

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from tests.fixtures.wpa_lane_support import authenticated

# Full RuleResult goldens captured before the callee change, endpoint source SHA256:
# b1e5acb915664cefb13a529c1d1cc0ce50c994e21d2de2d9c93ed44937fab760.
_CASES = (
    (
        "identifier",
        'fetch("/direct",{method:"POST",headers:{"X-Test":"direct"}});',
        "c823b636c6eb4b3a2870c87c09f99988cae18d04e12c68fe3ea68a0592f0c075",
    ),
    (
        "legacy-helper",
        'let url="/before";function run(){url="/after";fetch(url)}run();fetch(url);',
        "98a94b23af5d4548f46793748d5766a5eb72273b94ec0308011ffaa271c8ab3a",
    ),
    (
        "abrupt-callee",
        'try{(fetch("/prefix"),future)(fetch("/dead-argument"))}catch{fetch("/caught")}'
        'const future=()=>{};fetch("/suffix");',
        "40a85a86b451d605e31adec00bc4ac51ea8fc55653ada02012b338cbb02ef06a",
    ),
    (
        "conditional-callee",
        'function local(url){fetch("/local")}const run=globalThis.flag?fetch:local;'
        'run("/conditional");fetch("/suffix");',
        "9c96295584469706c4c67cb24537a9142a5f049a09d2e5622abeeebfb1ed7e78",
    ),
    (
        "optional-callee",
        'const absent=null;absent?.(fetch("/dead"));'
        'const run=globalThis.flag?fetch:null;run?.("/optional");fetch("/suffix");',
        "8bf3ce2fd441ed4acd4554d5d2f3a35adbfaebe5dffaa896a590ed9b2d921f01",
    ),
    (
        "constructor",
        'function Box(){this.send=fetch}const box=new Box();box.send("/constructed");',
        "d81c5828e4623d4a304f9c5d7fb509a4404d8605d610f8c46608ab810203c99a",
    ),
)


def _snapshot(source: str) -> dict:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    source_url = "file:///callee-copy-fixture.js"
    ir = build_ir(parsed.ast, source_url, file_hash)
    context = AnalysisContext(source_url, file_hash, source)
    rows = [asdict(row) for row in authenticated(module.EndpointDetector().match(ir, context), context.source_content)]
    return {"rows": rows, "metadata": context.metadata}


def _callee_snapshot_counter(monkeypatch, name: str) -> list[object]:
    copied = []
    native_clone = module.EndpointDetector._flow_clone_env_with_binding
    native_result = module.EndpointDetector._flow_eval_expr_result

    def clone(detector, env, binding):
        frame = inspect.currentframe()
        caller = frame.f_back if frame is not None else None
        try:
            if caller is not None and caller.f_code is native_result.__code__:
                node = caller.f_locals.get("node")
                if isinstance(node, dict) and node.get("type") == "Identifier":
                    if node.get("name") == name:
                        copied.append(binding.get("kind"))
        finally:
            del frame, caller
        return native_clone(detector, env, binding)

    monkeypatch.setattr(module.EndpointDetector, "_flow_clone_env_with_binding", clone)
    return copied


@pytest.mark.parametrize(
    ("source", "callee"),
    (
        ('fetch("/direct");', "fetch"),
        ('function run(){fetch("/helper")}run();', "run"),
    ),
    ids=("native-identifier", "legacy-helper"),
)
def test_plain_callee_does_not_copy_unused_fallback(monkeypatch, source, callee):
    copied = _callee_snapshot_counter(monkeypatch, callee)
    _snapshot(source)
    assert copied == []


def test_constructor_keeps_owned_callee_exit(monkeypatch):
    copied = _callee_snapshot_counter(monkeypatch, "Box")
    _snapshot('function Box(){fetch("/constructor")}new Box();')
    assert copied == ["legacy_function"]


@pytest.mark.parametrize(("case_id", "source", "_historical_hash"), _CASES, ids=[case[0] for case in _CASES])
def test_complete_callee_rule_results_match_materialized_copy(monkeypatch, case_id, source, _historical_hash):
    optimized = _snapshot(source)
    native = module.EndpointDetector._flow_eval_expr_result

    def materialize(self, node, env, flow, *, depth, retain_fallback_exits=True):
        return native(self, node, env, flow, depth=depth, retain_fallback_exits=True)

    monkeypatch.setattr(module.EndpointDetector, "_flow_eval_expr_result", materialize)
    assert optimized == _snapshot(source)
    expected = {
        "identifier": {"/direct"}, "legacy-helper": {"/after"},
        "abrupt-callee": {"/prefix", "/caught", "/suffix"},
        "conditional-callee": set(), "optional-callee": set(),
        "constructor": {"/constructed"},
    }
    # A callee that is `fetch` on one side of an unrelated test is a candidate, never a request.
    candidates = {"conditional-callee": {"/conditional"}, "optional-callee": {"/optional"}}
    unproven = [row for row in optimized["rows"] if row["value_type"] == "request_site_candidate"]
    assert {row["extracted_value"] for row in unproven} == candidates.get(case_id, set())
    assert all(
        row["metadata"]["projection_assumptions"] == ["callee_replacement_unverified"] for row in unproven
    )
    assert {row["extracted_value"] for row in optimized["rows"] if row not in unproven} == expected[case_id]
    if case_id in {"conditional-callee", "optional-callee"}:
        assert "ambient_property_read_unresolved" in {
            event["reason"] for event in optimized["metadata"]["analysis_incomplete"]
        }
    else:
        assert not optimized["metadata"].get("analysis_incomplete")
