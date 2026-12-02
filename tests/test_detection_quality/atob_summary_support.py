"""Keep callback write-summary fixtures independent of ambient global writes."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import PublicStaticAnalysis, StaticAtobCandidate

ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


def opaque_callback_source(body: str, *, parameters: str = "") -> str:
    # An opaque global call may replace fetch or reach script-global bindings.
    # Only the supplied callback can reach this activation's decoder cell.
    return (
        "(()=>{const nativeFetch=fetch;let intrinsic=atob;"
        "const decode=value=>intrinsic(value);"
        f"function mutate({parameters}){{{body}}}"
        "globalThis.run(mutate);window.atob=value=>value;"
        f'nativeFetch(decode("{ENCODED}"));}})();'
    )


def source_owned_atob_facts(analysis: PublicStaticAnalysis) -> tuple[StaticAtobCandidate, ...]:
    # These tests exercise the endpoint interpreter's independent cell-write
    # proof. A degraded literal fact is not an accepted public decoder result.
    return (*analysis.atob_candidates, *analysis._degraded_atob_candidates)


def summary_events(context: AnalysisContext) -> list[dict[str, object]]:
    """Pin summary diagnostics while validating the opaque wrapper's markers."""
    wrapper_reasons = {
        "static_atob_effect_authority_unresolved", "escaped_callback_graph_unresolved",
        "dynamic_caller_arguments_unresolved", "exposed_array_state_unresolved",
        "exposed_callable_capture_unresolved", "implicit_coercion_unresolved",
        "implicit_iteration_unresolved", "member_update_semantics_unresolved",
        "scalar_write_value_unresolved",
        "ambient_property_read_unresolved",
        "partial_recovery_graph_budget_exhausted",
    }
    summaries = []
    for event in context.metadata.get("analysis_incomplete", []):
        assert isinstance(event, dict)
        assert event["partial_results"] is True
        reason = event["reason"]
        if reason.startswith("callable_summary_"):
            summaries.append(dict(event))
        else:
            assert reason in wrapper_reasons, event
            assert event["component"] in {"public_config_detector", "endpoint_detector"}
            assert event["limit"] >= 0
            if reason in {"ambient_property_read_unresolved", "partial_recovery_graph_budget_exhausted"}:
                assert event == {
                    "component": "endpoint_detector", "rule_id": "endpoint-detector",
                    "phase": "http_provenance", "reason": reason,
                    "partial_results": True,
                    "limit": 512 if reason == "partial_recovery_graph_budget_exhausted" else 0,
                    "coverage_preserved": True,
                }
    return summaries


def assert_callback_oracles(cases: list[tuple[str, str, bool]]) -> None:
    """Execute authored fixtures only; no corpus or external JavaScript."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored callback oracle")
    script = r"""
const vm=require('node:vm'),fs=require('node:fs');
const results=JSON.parse(fs.readFileSync(0,'utf8')).map(([source,setup])=>{
  const calls=[],sandbox={fetch:x=>calls.push(String(x)),atob:x=>Buffer.from(x,'base64').toString('binary')};
  sandbox.window=sandbox;const context=vm.createContext(sandbox);
  vm.runInContext(setup,context,{timeout:1000});
  vm.runInContext(source,context,{timeout:1000});return calls;
});process.stdout.write(JSON.stringify(results));
"""
    result = subprocess.run(
        [node, "-e", script], input=json.dumps([(source, setup) for source, setup, _ in cases]),
        text=True, capture_output=True, check=True, timeout=30,
    )
    assert json.loads(result.stdout) == [
        [ENCODED if writes else "/api/admin-export"] for _, _, writes in cases
    ]
