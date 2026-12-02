"""Successor dependency and path-correlation authority for EndpointDetector."""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from dataclasses import dataclass, replace
from typing import TypeAlias

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_SAFE = "/api/safe"
_PATH_LIMIT = 32

_JsonScalar: TypeAlias = bool | int | str | None
_EndpointRow: TypeAlias = tuple[str, str]


@dataclass(frozen=True, slots=True)
class _Scenario:
    globals: tuple[tuple[str, _JsonScalar], ...]
    requests: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str
    expected_endpoints: tuple[_EndpointRow, ...]
    scenarios: tuple[_Scenario, ...]
    budget_event: bool = False


def _scenario(
    *requests: str,
    globals: tuple[tuple[str, _JsonScalar], ...] = (),
) -> _Scenario:
    return _Scenario(globals=globals, requests=requests)


def _choice_source(path_count: int, *, reverse: bool) -> str:
    case_indexes = list(range(path_count - 1))
    if reverse:
        case_indexes.reverse()
    cases = "".join(
        f'case {index}:a[0]="/api/safe-{index}";useArray=false;break;' for index in case_indexes
    )
    return (
        f'const endpoint=atob("{_ENCODED}");'
        "const a=[endpoint];let useArray=true;"
        f"switch(globalThis.pick){{{cases}default:break;}}"
        "fetch(useArray?a[0]:endpoint);"
    )


def _choice_scenarios(path_count: int) -> tuple[_Scenario, ...]:
    last_case = path_count - 2
    return (
        _scenario(_DECODED, globals=(("pick", 0),)),
        _scenario(_DECODED, globals=(("pick", last_case // 2),)),
        _scenario(_DECODED, globals=(("pick", last_case),)),
        _scenario(_DECODED, globals=(("pick", path_count + 10),)),
    )


def _uninvoked_nested_source() -> str:
    branches = "".join(
        (
            f'if(globalThis.f{index}){{a[0]="/api/noise-{index}";'
            f"useArray={str(index % 2 == 0).lower()};}}"
        )
        for index in range(8)
    )
    return (
        f'const endpoint=atob("{_ENCODED}");'
        "const a=[endpoint];let useArray=true;"
        f"{branches}"
        "function outer(){function dormant(){return useArray?a[0]:endpoint}return dormant}"
        'fetch("/api/live");'
    )


_OUTER_INNER = tuple(
    (("outer", outer), ("inner", inner)) for outer in (False, True) for inner in (False, True)
)
_INDEPENDENT_CHOICES = tuple(
    (("first", first), ("second", second)) for first in (False, True) for second in (False, True)
)
_ALL_NOISE_TRUE = tuple((f"f{index}", True) for index in range(8))

_CASES = (
    _Case(
        "ct-residual-array-unrelated-used-scalar",
        "residual",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let noise=0;\n"
        "if(globalThis.flag){a[0]=globalThis.safe;noise=1}else{noise=2}\n"
        "fetch((void noise,a[0])||globalThis.safe);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_SAFE, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "ct-residual-nested-conditional-helper",
        "residual",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer?(globalThis.inner?"
        "(a[0]=globalThis.safe,useArray=false):0):0;\n"
        "send();",
        ((_DECODED, "high"),),
        tuple(_scenario(_DECODED, globals=values) for values in _OUTER_INNER),
    ),
    _Case(
        "ct-residual-nested-logical-helper",
        "residual",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer&&(globalThis.inner?"
        "(a[0]=globalThis.safe,useArray=false):0);\n"
        "send();",
        ((_DECODED, "high"),),
        tuple(_scenario(_DECODED, globals=values) for values in _OUTER_INNER),
    ),
    _Case(
        "ct-residual-logical-unknown-catch-state",
        "residual",
        'let x=globalThis.x,u="/before";'
        'try{x&&=((u="/bad"),(()=>{throw 1})())}'
        'catch{u="/caught"}fetch(u);',
        (("/before", "high"), ("/caught", "high")),
        (
            _scenario("/before", globals=(("x", False),)),
            _scenario("/caught", globals=(("x", True),)),
        ),
    ),
    _Case(
        "ct-residual-optional-unknown-normal-state",
        "residual",
        'let u="/before";globalThis.maybe?.(u="/called");fetch(u);',
        (("/before", "high"), ("/called", "high")),
        (
            _scenario("/before"),
            _scenario("/called", globals=(("maybe", "__callable__"),)),
        ),
    ),
    _Case(
        "ct-control-direct-value-read-correlation",
        "value-effect",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let noise=0;'
        "if(globalThis.flag){a[0]=globalThis.safe;noise=1}else{noise=2}"
        "fetch(noise===1?endpoint:a[0]);",
        ((_DECODED, "high"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_DECODED, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "ct-control-separated-unrelated-effect",
        "value-effect",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let noise=0;'
        "if(globalThis.flag){a[0]=globalThis.safe;noise=1}else{noise=2}"
        "void noise;fetch(a[0]||globalThis.safe);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_SAFE, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "ct-derived-transitive-helper-free-read-cycle",
        "transitive",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "function send(){fetch(useArray?a[0]:endpoint)}"
        "function first(n){if(n)return second(0);return send()}"
        "function second(n){if(n)return first(0);return send()}"
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}first(1);",
        ((_DECODED, "high"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_DECODED, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "ct-control-transitive-cycle-parameter-local-shadows",
        "lexical",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "function send(a){let useArray=true;"
        'fetch(useArray?a[0]:"/api/shadow-fallback")} '
        'function first(n){if(n)return second(0);return send(["/api/local"])}'
        'function second(n){if(n)return first(0);return send(["/api/local"])}'
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}first(1);",
        (("/api/local", "high"),),
        (
            _scenario("/api/local", globals=(("flag", False),)),
            _scenario("/api/local", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "ct-control-uninvoked-nested-body-no-dependency",
        "lexical",
        _uninvoked_nested_source(),
        (("/api/live", "high"),),
        (
            _scenario("/api/live"),
            _scenario("/api/live", globals=_ALL_NOISE_TRUE),
        ),
    ),
    _Case(
        "ct-control-independent-choice-owners",
        "choice",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "if(globalThis.first){a[0]=globalThis.safe}"
        "if(globalThis.second){useArray=false}"
        "fetch(useArray?a[0]:endpoint);",
        ((_DYNAMIC, "low"),),
        tuple(
            _scenario(
                _SAFE if values == (("first", True), ("second", False)) else _DECODED,
                globals=values,
            )
            for values in _INDEPENDENT_CHOICES
        ),
    ),
    _Case(
        "ct-derived-same-choice-exact-32-forward",
        "cap",
        _choice_source(32, reverse=False),
        ((_DECODED, "high"),),
        _choice_scenarios(32),
    ),
    _Case(
        "ct-derived-same-choice-exact-32-reverse",
        "cap",
        _choice_source(32, reverse=True),
        ((_DECODED, "high"),),
        _choice_scenarios(32),
    ),
    _Case(
        "ct-control-same-choice-over-33-forward-fail-closed",
        "cap",
        _choice_source(33, reverse=False),
        ((_DYNAMIC, "low"),),
        _choice_scenarios(33),
        budget_event=True,
    ),
    _Case(
        "ct-control-same-choice-over-33-reverse-fail-closed",
        "cap",
        _choice_source(33, reverse=True),
        ((_DYNAMIC, "low"),),
        _choice_scenarios(33),
        budget_event=True,
    ),
)


# Keep the unmodified ambient-property fixtures as negative authority controls.
# Saving the native callee isolates successor correlation from global getters.
_ORIGINAL_CASES = _CASES


def _saved_native_case(case: _Case) -> _Case:
    return replace(
        case,
        source="const observedFetch=fetch;" + case.source.replace("fetch(", "observedFetch("),
    )


_CASES = tuple(_saved_native_case(case) for case in _ORIGINAL_CASES)


def _event(reason: str, limit: int = 0) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": reason,
        "partial_results": True,
        "limit": limit,
        "coverage_preserved": True,
    }


def _expected_events(case: _Case, *, original: bool = False) -> tuple[dict[str, object], ...]:
    events = [_event("ambient_property_read_unresolved")]
    if original and case.case_id in {
        "ct-residual-nested-conditional-helper",
        "ct-residual-nested-logical-helper",
        "ct-derived-transitive-helper-free-read-cycle",
        "ct-control-transitive-cycle-parameter-local-shadows",
    }:
        events.extend((
            _event("escaped_callback_graph_unresolved"),
            _event("exposed_array_state_unresolved"),
        ))
    if case.case_id == "ct-control-uninvoked-nested-body-no-dependency":
        events.append(_event("member_update_semantics_unresolved"))
    if case.budget_event:
        events.append(_event("provenance_budget_exhausted", _PATH_LIMIT))
    if not original and case.expected_endpoints == ((_DYNAMIC, "low"),):
        events.append(_event("implicit_coercion_unresolved"))
    return tuple(events)


def _scanner_snapshot(
    source: str,
) -> tuple[tuple[_EndpointRow, ...], tuple[dict[str, object], ...]]:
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
    findings = [
        finding
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    rows: list[_EndpointRow] = []
    for finding in findings:
        contract = finding.metadata.get("request_contract")
        assert isinstance(contract, dict)
        assert contract.get("url") == finding.extracted_value
        assert contract.get("confidence") == finding.confidence.value
        rows.append((finding.extracted_value, finding.confidence.value))
    assert len(rows) == len(set(rows))

    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert all(isinstance(event, dict) for event in raw_events)
    events = tuple(dict(event) for event in raw_events)
    return tuple(sorted(rows)), events


_NODE_DRIVER = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const traces = [];
for (const scenario of payload.scenarios) {
  const hits = [];
  const sandbox = {
    safe: "/api/safe",
    atob: value => Buffer.from(String(value), "base64").toString("binary"),
    fetch: value => {
      hits.push(String(value));
      return Promise.resolve();
    },
  };
  for (const [name, value] of Object.entries(scenario.globals)) {
    sandbox[name] = value === "__callable__" ? (() => undefined) : value;
  }
  if (payload.getterReplacesFetch) {
    const names = new Set(Array.from(payload.source.matchAll(/globalThis\.(\w+)/g), m => m[1]));
    for (const name of names) {
      const value = sandbox[name];
      Object.defineProperty(sandbox, name, {get() {
        sandbox.fetch = () => Promise.resolve();
        return value;
      }});
    }
  }
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  vm.runInNewContext(payload.source, sandbox, {timeout: 500});
  traces.push(hits);
}
process.stdout.write(JSON.stringify(traces));
"""


def _runtime_traces(
    case: _Case, *, getter_replaces_fetch: bool = False,
) -> tuple[tuple[str, ...], ...]:
    payload = {
        "source": case.source,
        "getterReplacesFetch": getter_replaces_fetch,
        "scenarios": [{"globals": dict(scenario.globals)} for scenario in case.scenarios],
    }
    completed = subprocess.run(
        ["node", "-e", _NODE_DRIVER],
        input=json.dumps(payload, allow_nan=False, separators=(",", ":")),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    decoded = json.loads(completed.stdout)
    assert isinstance(decoded, list)
    assert all(isinstance(trace, list) for trace in decoded)
    return tuple(tuple(str(value) for value in trace) for trace in decoded)


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_successor_correlation_semantics(case: _Case) -> None:
    expected_traces = tuple(scenario.requests for scenario in case.scenarios)
    assert _runtime_traces(case) == expected_traces
    assert _runtime_traces(case, getter_replaces_fetch=True) == expected_traces

    endpoints, events = _scanner_snapshot(case.source)
    assert endpoints == tuple(sorted(case.expected_endpoints))
    assert events == _expected_events(case)

    serialized_events = json.dumps(
        events,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    assert len(serialized_events.encode("utf-8")) < 1_024
    assert all(len(json.dumps(event).encode("utf-8")) < 256 for event in events)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert case.case_id not in serialized_events


def test_successor_correlation_manifest_is_bounded_and_complete() -> None:
    assert len(_CASES) == 15
    assert Counter(case.family for case in _CASES) == {
        "residual": 5,
        "value-effect": 2,
        "transitive": 1,
        "lexical": 2,
        "choice": 1,
        "cap": 4,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert len({case.source for case in _CASES}) == len(_CASES)
    assert all(case.case_id.isascii() and case.source.isascii() for case in _CASES)
    assert all(len(case.source.encode("utf-8")) <= 4_096 for case in _CASES)
    assert sum(case.budget_event for case in _CASES) == 2
    assert sum(case.family == "cap" for case in _CASES) == 4
    assert all(len(case.scenarios) >= 2 for case in _CASES)


def test_successor_correlation_repeat_and_reverse_determinism() -> None:
    forward = {case.case_id: _scanner_snapshot(case.source) for case in _CASES}
    repeated = {case.case_id: _scanner_snapshot(case.source) for case in _CASES}
    reverse = {case.case_id: _scanner_snapshot(case.source) for case in reversed(_CASES)}
    assert repeated == forward
    assert reverse == forward


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _ORIGINAL_CASES])
def test_original_ambient_getter_can_replace_transport(case: _Case) -> None:
    assert _runtime_traces(case) == tuple(scenario.requests for scenario in case.scenarios)
    assert _runtime_traces(case, getter_replaces_fetch=True) == tuple(() for _ in case.scenarios)
    assert _scanner_snapshot(case.source) == ((), _expected_events(case, original=True))
