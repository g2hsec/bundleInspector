"""Derived array reconvergence and invocation-identity regression contracts."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_SAFE = "/api/safe"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_ARRAY_LIMIT = 4_096
_SOURCE_DIGEST = "3694951EAC5DC03F5D0C04F84E46331CC6E19F86C51845D9F6D98390FE0A0C13"

_PROVENANCE_KILL_NOTE = "URL remained dynamic after a provenance-killing reassignment"
_BOUNDED_NOTE = "URL remained dynamic after bounded static resolution"
_SOURCE_ORDER_NOTE = "URL remained dynamic after source-ordered lexical resolution"
_CONDITIONAL_TRANSPORT_NOTE = "HTTP transport is conditional on a path-dependent callable identity"

_NodeRequest = tuple[str, str, tuple[tuple[str, str], ...]]


@dataclass(frozen=True, slots=True)
class _Scenario:
    globals: tuple[tuple[str, bool], ...]
    expected_requests: tuple[_NodeRequest, ...]


@dataclass(frozen=True, slots=True)
class _ExpectedEndpoint:
    value: str
    confidence: str
    line: int
    column: int
    headers: tuple[tuple[str, str], ...] = ()
    notes: tuple[str, ...] = ()
    variant_notes: tuple[tuple[str, ...], ...] | None = None


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str
    public_ownership: tuple[int, int]
    endpoints: tuple[_ExpectedEndpoint, ...]
    scenarios: tuple[_Scenario, ...]


@dataclass(frozen=True, slots=True)
class _EndpointRow:
    value: str
    confidence: str
    line: int
    column: int
    call_sites: tuple[tuple[int, int], ...]
    request_contract: str
    request_contract_variants: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _PublicCandidate:
    decoded_value: str
    line: int
    column: int
    expression_range: tuple[int, int]
    result_expression_ranges: tuple[tuple[int, int], ...]
    source_start: int
    source_end: int
    composed: bool
    source_file_hash: str | None


def _request(
    url: str,
    *,
    headers: tuple[tuple[str, str], ...] = (),
) -> _NodeRequest:
    return "GET", url, tuple(sorted(headers))


def _scenario(
    *requests: _NodeRequest,
    globals: tuple[tuple[str, bool], ...] = (),
) -> _Scenario:
    return _Scenario(globals=globals, expected_requests=requests)


def _endpoint(
    value: str,
    confidence: str,
    line: int,
    column: int,
    *,
    headers: tuple[tuple[str, str], ...] = (),
    notes: tuple[str, ...] = (),
    variant_notes: tuple[tuple[str, ...], ...] | None = None,
) -> _ExpectedEndpoint:
    return _ExpectedEndpoint(
        value=value,
        confidence=confidence,
        line=line,
        column=column,
        headers=headers,
        notes=notes,
        variant_notes=variant_notes,
    )


_DECODED_REQUEST = _request(_DECODED)
_SAFE_REQUEST = _request(_SAFE)
_FLAG_FALSE = (("flag", False),)
_FLAG_TRUE = (("flag", True),)
_OUTER_INNER = (
    (("outer", False), ("inner", False)),
    (("outer", False), ("inner", True)),
    (("outer", True), ("inner", False)),
    (("outer", True), ("inner", True)),
)
_A_DYNAMIC_NOTES = (_PROVENANCE_KILL_NOTE, _BOUNDED_NOTE)
_A_DYNAMIC_VARIANTS = ((_PROVENANCE_KILL_NOTE,), (_BOUNDED_NOTE,))
_N_DYNAMIC_NOTES = (_BOUNDED_NOTE, _SOURCE_ORDER_NOTE)
_N_DYNAMIC_VARIANTS = ((_BOUNDED_NOTE,), (_SOURCE_ORDER_NOTE,))

_CASES = (
    _Case(
        "d6r1-loop-while-state-backedge",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\n'
        "let keep=true;\n"
        "while(keep){keep=false}\n"
        "fetch(endpoint);",
        (1, 1),
        (_endpoint(_DECODED, "high", 4, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-loop-for-two-backedge",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\nfor(let i=0;i<2;i++){{void i}}\nfetch(endpoint);',
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-loop-zero-control",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\nwhile(false){{void 0}}\nfetch(endpoint);',
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-loop-one-control",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\nfor(let i=0;i<1;i++){{void i}}\nfetch(endpoint);',
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-loop-break-control",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\nwhile(true){{break}}\nfetch(endpoint);',
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-loop-caught-abrupt-control",
        "loop",
        f'const endpoint=atob("{_ENCODED}");\n'
        "try{while(true){throw 0}}catch{}\n"
        "fetch(endpoint);",
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 0),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-array-unrelated-used-scalar",
        "correlation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let noise=0;\n"
        "if(globalThis.flag){a[0]=globalThis.safe;noise=1}else{noise=2}\n"
        "fetch((void noise,a[0])||globalThis.safe);",
        (1, 1),
        (
            _endpoint(
                _DYNAMIC,
                "low",
                5,
                0,
                notes=_A_DYNAMIC_NOTES,
                variant_notes=_A_DYNAMIC_VARIANTS,
            ),
        ),
        (
            _scenario(_DECODED_REQUEST, globals=_FLAG_FALSE),
            _scenario(_SAFE_REQUEST, globals=_FLAG_TRUE),
        ),
    ),
    _Case(
        "d6r1-array-unrelated-unused-scalar-control",
        "correlation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let noise=0;\n"
        "if(globalThis.flag){a[0]=globalThis.safe;noise=1}else{noise=2}\n"
        "fetch(a[0]||globalThis.safe);",
        (1, 1),
        (
            _endpoint(
                _DYNAMIC,
                "low",
                5,
                0,
                notes=_A_DYNAMIC_NOTES,
                variant_notes=_A_DYNAMIC_VARIANTS,
            ),
        ),
        (
            _scenario(_DECODED_REQUEST, globals=_FLAG_FALSE),
            _scenario(_SAFE_REQUEST, globals=_FLAG_TRUE),
        ),
    ),
    _Case(
        "d6r1-array-true-correlation-control",
        "correlation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}\n"
        "fetch(useArray?a[0]:endpoint);",
        (1, 1),
        (_endpoint(_DECODED, "high", 5, 0),),
        (
            _scenario(_DECODED_REQUEST, globals=_FLAG_FALSE),
            _scenario(_DECODED_REQUEST, globals=_FLAG_TRUE),
        ),
    ),
    _Case(
        "d6r1-array-distinct-allocation-control",
        "correlation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint],b=[endpoint];\n"
        "let noise=0;\n"
        "if(globalThis.flag){b[0]=globalThis.safe;noise=1}else{noise=2}\n"
        "fetch((void noise,a[0])||globalThis.safe);",
        (1, 1),
        (_endpoint(_DECODED, "high", 5, 0),),
        (
            _scenario(_DECODED_REQUEST, globals=_FLAG_FALSE),
            _scenario(_DECODED_REQUEST, globals=_FLAG_TRUE),
        ),
    ),
    _Case(
        "d6r1-path-nested-conditional-exact",
        "nested-path",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer?(globalThis.inner?"
        "(a[0]=globalThis.safe,useArray=false):0):0;\n"
        "send();",
        (1, 1),
        (_endpoint(_DECODED, "high", 4, 16),),
        tuple(_scenario(_DECODED_REQUEST, globals=values) for values in _OUTER_INNER),
    ),
    _Case(
        "d6r1-path-nested-logical-exact",
        "nested-path",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer&&(globalThis.inner?"
        "(a[0]=globalThis.safe,useArray=false):0);\n"
        "send();",
        (1, 1),
        (_endpoint(_DECODED, "high", 4, 16),),
        tuple(_scenario(_DECODED_REQUEST, globals=values) for values in _OUTER_INNER),
    ),
    _Case(
        "d6r1-path-nested-conditional-dynamic-control",
        "nested-path",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer?(globalThis.inner?(a[0]=globalThis.safe):0):0;\n"
        "send();",
        (1, 1),
        (
            _endpoint(
                _DYNAMIC,
                "low",
                4,
                16,
                notes=_N_DYNAMIC_NOTES,
                variant_notes=_N_DYNAMIC_VARIANTS,
            ),
        ),
        tuple(
            _scenario(
                _SAFE_REQUEST if values == _OUTER_INNER[-1] else _DECODED_REQUEST,
                globals=values,
            )
            for values in _OUTER_INNER
        ),
    ),
    _Case(
        "d6r1-path-nested-logical-dynamic-control",
        "nested-path",
        f'const endpoint=atob("{_ENCODED}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){fetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer&&(globalThis.inner?(a[0]=globalThis.safe):0);\n"
        "send();",
        (1, 1),
        (
            _endpoint(
                _DYNAMIC,
                "low",
                4,
                16,
                notes=_N_DYNAMIC_NOTES,
                variant_notes=_N_DYNAMIC_VARIANTS,
            ),
        ),
        tuple(
            _scenario(
                _SAFE_REQUEST if values == _OUTER_INNER[-1] else _DECODED_REQUEST,
                globals=values,
            )
            for values in _OUTER_INNER
        ),
    ),
    _Case(
        "d6r1-invocation-nested-all-native-control",
        "invocation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "function send(transport){transport(endpoint);}\n"
        "globalThis.outer?(globalThis.inner?send(fetch):send(window.fetch)):"
        "send(globalThis.fetch);",
        (1, 1),
        (_endpoint(_DECODED, "high", 2, 25),),
        tuple(_scenario(_DECODED_REQUEST, globals=values) for values in _OUTER_INNER),
    ),
    _Case(
        "d6r1-invocation-nested-native-custom-control",
        "invocation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "function custom(value){return value;}\n"
        "function send(transport){transport(endpoint);}\n"
        "globalThis.outer?(globalThis.inner?send(fetch):send(custom)):send(window.fetch);",
        (1, 1),
        (
            _endpoint(
                _DECODED,
                "medium",
                3,
                25,
                notes=(_CONDITIONAL_TRANSPORT_NOTE,),
            ),
        ),
        tuple(
            _scenario(
                *(() if values == _OUTER_INNER[2] else (_DECODED_REQUEST,)),
                globals=values,
            )
            for values in _OUTER_INNER
        ),
    ),
    _Case(
        "d6r1-invocation-http-then-custom",
        "invocation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "function custom(value){return value;}\n"
        "function send(transport,value){transport(value);}\n"
        "send(fetch,endpoint);\n"
        "send(custom,globalThis.safe);",
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 31),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-invocation-custom-then-http",
        "invocation",
        f'const endpoint=atob("{_ENCODED}");\n'
        "function custom(value){return value;}\n"
        "function send(transport,value){transport(value);}\n"
        "send(custom,globalThis.safe);\n"
        "send(fetch,endpoint);",
        (1, 1),
        (_endpoint(_DECODED, "high", 3, 31),),
        (_scenario(_DECODED_REQUEST),),
    ),
    _Case(
        "d6r1-header-distinct-helper",
        "header",
        "const axios=globalThis.axios;\n"
        'const clientA=axios.create({headers:{"X-Invocation":"A"}});\n'
        'const clientB=axios.create({headers:{"X-Invocation":"B"}});\n'
        "function send(client,url){client.get(url);}\n"
        'send(clientB,"/api/one");\n'
        'send(clientA,"/api/two");',
        (0, 0),
        (
            _endpoint(
                "/api/one",
                "high",
                4,
                26,
                headers=(("X-Invocation", "B"),),
            ),
            _endpoint(
                "/api/two",
                "high",
                4,
                26,
                headers=(("X-Invocation", "A"),),
            ),
        ),
        (
            _scenario(
                _request("/api/one", headers=(("X-Invocation", "B"),)),
                _request("/api/two", headers=(("X-Invocation", "A"),)),
            ),
        ),
    ),
    _Case(
        "d6r1-header-same-helper-control",
        "header",
        "const axios=globalThis.axios;\n"
        'const clientA=axios.create({headers:{"X-Invocation":"A"}});\n'
        "function send(client,url){client.get(url);}\n"
        'send(clientA,"/api/one");\n'
        'send(clientA,"/api/two");',
        (0, 0),
        (
            _endpoint(
                "/api/one",
                "high",
                3,
                26,
                headers=(("X-Invocation", "A"),),
            ),
            _endpoint(
                "/api/two",
                "high",
                3,
                26,
                headers=(("X-Invocation", "A"),),
            ),
        ),
        (
            _scenario(
                _request("/api/one", headers=(("X-Invocation", "A"),)),
                _request("/api/two", headers=(("X-Invocation", "A"),)),
            ),
        ),
    ),
    _Case(
        "d6r1-header-distinct-direct-control",
        "header",
        "const axios=globalThis.axios;\n"
        'const clientA=axios.create({headers:{"X-Invocation":"A"}});\n'
        'const clientB=axios.create({headers:{"X-Invocation":"B"}});\n'
        'clientA.get("/api/one");\n'
        'clientB.get("/api/two");',
        (0, 0),
        (
            _endpoint(
                "/api/one",
                "high",
                4,
                0,
                headers=(("X-Invocation", "A"),),
            ),
            _endpoint(
                "/api/two",
                "high",
                5,
                0,
                headers=(("X-Invocation", "B"),),
            ),
        ),
        (
            _scenario(
                _request("/api/one", headers=(("X-Invocation", "A"),)),
                _request("/api/two", headers=(("X-Invocation", "B"),)),
            ),
        ),
    ),
)


def _canonical(value: object) -> str:
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _contract(
    value: str,
    confidence: str,
    headers: tuple[tuple[str, str], ...],
    notes: tuple[str, ...],
) -> dict[str, object]:
    return {
        "method": "GET",
        "url": value,
        "query_params": {},
        "headers": dict(headers),
        "body": {"kind": "none", "shape": {}, "raw_preview": None},
        "content_type": None,
        "auth": None,
        "confidence": confidence,
        "notes": list(notes),
    }


def _expected_rows(case: _Case) -> tuple[_EndpointRow, ...]:
    rows: list[_EndpointRow] = []
    for endpoint in case.endpoints:
        contract = _contract(
            endpoint.value,
            endpoint.confidence,
            endpoint.headers,
            endpoint.notes,
        )
        variant_notes = endpoint.variant_notes or (endpoint.notes,)
        variants = tuple(
            _canonical(
                _contract(
                    endpoint.value,
                    endpoint.confidence,
                    endpoint.headers,
                    notes,
                )
            )
            for notes in variant_notes
        )
        rows.append(
            _EndpointRow(
                value=endpoint.value,
                confidence=endpoint.confidence,
                line=endpoint.line,
                column=endpoint.column,
                call_sites=((endpoint.line, endpoint.column),),
                request_contract=_canonical(contract),
                request_contract_variants=variants,
            )
        )
    return tuple(rows)


_DIRECT_PUBLIC_CANDIDATE = _PublicCandidate(
    decoded_value=_DECODED,
    line=1,
    column=20,
    expression_range=(15, 47),
    result_expression_ranges=((15, 47),),
    source_start=20,
    source_end=46,
    composed=False,
    source_file_hash="fixture-hash",
)


def _expected_public_candidates(case: _Case) -> tuple[_PublicCandidate, ...]:
    return () if case.family == "header" else (_DIRECT_PUBLIC_CANDIDATE,)


def _snapshot(
    source: str,
) -> tuple[
    tuple[_PublicCandidate, ...],
    tuple[_EndpointRow, ...],
    tuple[dict[str, object], ...],
]:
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
    public_candidates = tuple(
        _PublicCandidate(
            decoded_value=candidate.decoded_value,
            line=candidate.line,
            column=candidate.column,
            expression_range=candidate.expression_range,
            result_expression_ranges=candidate.result_expression_ranges,
            source_start=candidate.source_start,
            source_end=candidate.source_end,
            composed=candidate.composed,
            source_file_hash=candidate.source_file_hash,
        )
        for candidate in public_static_analysis(ir, context).atob_candidates
    )
    rows: list[_EndpointRow] = []
    for finding in authenticated(EndpointDetector().match(ir, context), context.source_content):
        if finding.value_type != "api_endpoint":
            continue
        call_sites = finding.metadata.get("call_sites")
        contract = finding.metadata.get("request_contract")
        variants = finding.metadata.get("request_contract_variants")
        assert isinstance(call_sites, list)
        assert all(
            isinstance(site, (list, tuple))
            and len(site) == 2
            and all(type(coordinate) is int for coordinate in site)
            for site in call_sites
        )
        assert isinstance(contract, dict)
        assert isinstance(variants, list)
        assert all(isinstance(variant, dict) for variant in variants)
        rows.append(
            _EndpointRow(
                value=finding.extracted_value,
                confidence=finding.confidence.value,
                line=finding.line,
                column=finding.column,
                call_sites=tuple((int(site[0]), int(site[1])) for site in call_sites),
                request_contract=_canonical(contract),
                request_contract_variants=tuple(_canonical(variant) for variant in variants),
            )
        )
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert all(isinstance(event, dict) for event in raw_events)
    events = tuple(dict(event) for event in raw_events)
    return public_candidates, tuple(rows), events


_NODE_DRIVER = r"""
const vm = require("node:vm");
const source = process.argv[1];
const scenarios = JSON.parse(process.argv[2]);
const traces = [];
for (const scenario of scenarios) {
  const hits = [];
  const sandbox = {
    safe: "/api/safe",
    atob: value => Buffer.from(String(value), "base64").toString("binary"),
    fetch: value => {
      hits.push(["GET", String(value), []]);
      return Promise.resolve();
    },
    axios: {
      create: config => {
        const headers = {...((config && config.headers) || {})};
        return {
          get: url => {
            hits.push(["GET", String(url), Object.entries(headers).sort()]);
            return Promise.resolve();
          },
        };
      },
    },
  };
  sandbox.window = sandbox;
  Object.assign(sandbox, scenario);
  vm.runInNewContext(source, sandbox, {filename: "fixture.js", timeout: 2000});
  traces.push(hits);
}
process.stdout.write(JSON.stringify(traces));
"""


def _node_traces(case: _Case) -> tuple[tuple[_NodeRequest, ...], ...]:
    scenario_globals = [dict(scenario.globals) for scenario in case.scenarios]
    try:
        completed = subprocess.run(
            ["node", "-e", _NODE_DRIVER, case.source, json.dumps(scenario_globals)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js is required for the Endpoint runtime oracle")
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert isinstance(result, list)
    return tuple(
        tuple(
            (
                str(request[0]),
                str(request[1]),
                tuple((str(header[0]), str(header[1])) for header in request[2]),
            )
            for request in trace
        )
        for trace in result
    )


_CAPTURE_PREFIX = "const probe=fetch;\n"


def _captured_case(case: _Case) -> _Case:
    if case.family == "header":
        source = case.source.replace("const axios=globalThis.axios;", "import axios from 'axios';")
        return replace(case, source=source)
    source = case.source
    for name in ("globalThis.fetch", "window.fetch", "fetch"):
        source = re.sub(r"(?<![\w$.])" + re.escape(name) + r"\b", "probe" + " " * (len(name) - 5), source)
    endpoints = tuple(replace(endpoint, line=endpoint.line + 1) for endpoint in case.endpoints)
    if case.case_id.startswith("d6r1-array-unrelated"):
        endpoints = tuple(replace(endpoint, notes=_N_DYNAMIC_NOTES, variant_notes=_N_DYNAMIC_VARIANTS) for endpoint in endpoints)
    return replace(case, source=_CAPTURE_PREFIX + source, endpoints=endpoints)


def _expected_events(case: _Case, *, captured: bool):
    if case.family == "loop":
        return ()
    reasons = ["ambient_property_read_unresolved"]
    if captured:
        if case.endpoints and case.endpoints[0].value == _DYNAMIC:
            reasons.append("implicit_coercion_unresolved")
            if case.family == "nested-path":
                reasons.extend(["escaped_callback_graph_unresolved", "exposed_array_state_unresolved"])
    elif case.family == "nested-path":
        reasons.extend(["escaped_callback_graph_unresolved", "exposed_array_state_unresolved"])
    elif case.family == "header" and "helper" in case.case_id or case.family == "invocation" and "http-then-custom" not in case.case_id:
        reasons.append("escaped_callback_graph_unresolved")
    return tuple({
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in reasons)


def _original_expected_rows(case: _Case):
    if case.family in {"correlation", "nested-path"} or case.family == "invocation" and "http-then-custom" not in case.case_id:
        return ()
    rows = _expected_rows(case)
    if case.case_id == "d6r1-header-same-helper-control":
        return rows[:1]
    return rows


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_array_reconvergence_semantics(case: _Case) -> None:
    public_candidates, rows, events = _snapshot(case.source)

    assert (
        len(public_candidates),
        sum(candidate.decoded_value == _DECODED for candidate in public_candidates),
    ) == case.public_ownership
    assert public_candidates == _expected_public_candidates(case)
    assert _ENCODED not in repr(public_candidates)
    assert case.source not in repr(public_candidates)
    assert rows == _original_expected_rows(case)
    assert events == _expected_events(case, captured=False)
    serialized_events = _canonical(events)
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert case.case_id not in serialized_events
    assert case.source not in serialized_events


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_array_reconvergence_fresh_node_oracle(case: _Case) -> None:
    expected = tuple(scenario.expected_requests for scenario in case.scenarios)

    assert _node_traces(case) == expected


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_array_reconvergence_with_acquired_transport(case: _Case) -> None:
    controlled = _captured_case(case)
    candidates, rows, events = _snapshot(controlled.source)
    expected_candidates = _expected_public_candidates(case)
    if case.family != "header":
        delta = len(_CAPTURE_PREFIX)
        expected_candidates = tuple(replace(
            candidate, line=candidate.line + 1,
            expression_range=tuple(value + delta for value in candidate.expression_range),
            result_expression_ranges=tuple(tuple(value + delta for value in span) for span in candidate.result_expression_ranges),
            source_start=candidate.source_start + delta, source_end=candidate.source_end + delta,
        ) for candidate in expected_candidates)
    assert candidates == expected_candidates
    assert rows == _expected_rows(controlled)
    assert events == _expected_events(case, captured=True)
    runtime_case = replace(controlled, source=controlled.source.replace(
        "import axios from 'axios';", "const axios=globalThis.axios;",
    ))
    assert _node_traces(runtime_case) == tuple(scenario.expected_requests for scenario in case.scenarios)


def test_array_reconvergence_identity_contract() -> None:
    assert len(_CASES) == 21
    assert Counter(case.family for case in _CASES) == {
        "loop": 6,
        "correlation": 4,
        "nested-path": 4,
        "invocation": 4,
        "header": 3,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    source_hashes = [hashlib.sha256(case.source.encode("utf-8")).hexdigest() for case in _CASES]
    assert len(set(source_hashes)) == len(_CASES)
    identity_payload = [
        [case.case_id, source_hash] for case, source_hash in zip(_CASES, source_hashes, strict=True)
    ]
    digest = hashlib.sha256(
        json.dumps(identity_payload, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert digest.upper() == _SOURCE_DIGEST
    assert all("\r" not in case.source for case in _CASES)
    assert all(
        not line.endswith((" ", "\t")) for case in _CASES for line in case.source.splitlines()
    )
    assert sum(case.public_ownership == (1, 1) for case in _CASES) == 18
    assert sum(len(case.endpoints) for case in _CASES) == 24


def test_array_reconvergence_repeat_and_reverse_determinism() -> None:
    forward = {case.case_id: _snapshot(case.source) for case in _CASES}
    repeated = {case.case_id: _snapshot(case.source) for case in _CASES}
    reverse = {case.case_id: _snapshot(case.source) for case in reversed(_CASES)}

    assert repeated == forward
    assert reverse == forward


@dataclass(frozen=True, slots=True)
class _GraphCase:
    case_id: str
    scalar_count: int
    null_leaf_count: int
    decoded_position: str
    expected_visited_nodes: int | None
    mapping_expected: bool
    event_expected: bool


_GRAPH_CASES = (
    _GraphCase(
        "d6r1-graph-exact-4096-late-decoded",
        2_045,
        1,
        "late",
        4_096,
        True,
        False,
    ),
    _GraphCase(
        "d6r1-graph-4097-array-only-fail-closed",
        2_045,
        2,
        "late",
        4_097,
        False,
        True,
    ),
    _GraphCase(
        "d6r1-graph-4100-early-decoded-control",
        4_100,
        0,
        "early",
        None,
        False,
        True,
    ),
    _GraphCase(
        "d6r1-graph-4100-late-decoded-preservation",
        4_100,
        0,
        "late",
        None,
        False,
        True,
    ),
)


def _budget_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": _ARRAY_LIMIT,
        "coverage_preserved": True,
    }


def _detector_context() -> tuple[EndpointDetector, AnalysisContext]:
    detector = EndpointDetector()
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content="",
    )
    detector._analysis_context = context
    detector._flow_has_static_arrays = True
    return detector, context


def _graph_env(
    detector: EndpointDetector,
    scalar_count: int,
    array_value: int,
    *,
    null_leaf_count: int,
    allocation: Any | None = None,
    decoded_position: str,
) -> tuple[list[dict[str, dict[str, Any]]], dict[str, Any]]:
    assert decoded_position in {"early", "late"}
    array = detector._flow_static_array(
        {"type": "ArrayExpression", "elements": []},
        [detector._flow_static_number(array_value)],
    )
    state = array.get("state")
    assert isinstance(state, dict)
    if allocation is not None:
        state[detector._FLOW_ARRAY_ALLOCATION_SLOT] = allocation
    scope: dict[str, dict[str, Any]] = {"array": array, "array_alias": array}
    if decoded_position == "early":
        scope["decoded"] = detector._flow_static_atob_string(_DECODED, None)
    scope.update(
        {f"scalar_{index}": detector._flow_static_number(0) for index in range(scalar_count)}
    )
    scope.update(
        {f"null_leaf_{index}": detector._flow_static_null() for index in range(null_leaf_count)}
    )
    if decoded_position == "late":
        scope["decoded"] = detector._flow_static_atob_string(_DECODED, None)
    return [scope], array


def _graph_member(binding_name: str) -> dict[str, Any]:
    return {
        "type": "MemberExpression",
        "object": {"type": "Identifier", "name": binding_name},
        "property": {"type": "Literal", "value": 0, "raw": "0"},
        "computed": True,
        "optional": False,
    }


def _graph_leaf_alternatives(
    detector: EndpointDetector,
    binding: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    leaves: list[dict[str, Any]] = []
    pending = [binding]
    seen: set[int] = set()
    while pending:
        candidate = pending.pop()
        identity = id(candidate)
        assert identity not in seen
        seen.add(identity)
        if candidate.get("kind") == "path_union":
            alternatives = detector._flow_path_alternatives(candidate)
            assert alternatives
            pending.extend(reversed(alternatives))
        else:
            leaves.append(candidate)
    assert leaves
    return tuple(leaves)


def _assert_graph_read_is_dynamic_low(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    binding_name: str,
) -> dict[str, Any]:
    projected_env = detector._flow_clone_env(exit_.env)
    array_binding = detector._flow_lookup(projected_env, binding_name)
    read, _receiver = detector._flow_eval_array_index_read_result(
        array_binding,
        0,
        projected_env,
        {},
        depth=0,
    )
    member = _graph_member(binding_name)
    assert read.outcomes == frozenset({"normal"})
    assert read.binding.get("block_flat_resolution") is True
    assert detector._flow_static_value(read.binding) is None
    assert not detector._flow_binding_is_definitely_nullish(read.binding)
    assert not detector._flow_binding_is_definitely_nonnullish(read.binding)
    assert detector._flow_binding_truthiness(read.binding) is None
    assert detector._flow_blocks_flat_expr(member, read.binding)
    assert detector._flow_url_details(member, read.binding) == {
        "url": _DYNAMIC,
        "url_confidence": "low",
        "notes": ["URL remained dynamic after source-ordered lexical resolution"],
    }
    for alternative in _graph_leaf_alternatives(detector, read.binding):
        assert alternative.get("block_flat_resolution") is True
        assert detector._flow_static_value(alternative) is None
        assert not detector._flow_binding_is_definitely_nullish(alternative)
        assert not detector._flow_binding_is_definitely_nonnullish(alternative)
        assert detector._flow_binding_truthiness(alternative) is None
    return read.binding


def _assert_graph_scope_preserved(
    detector: EndpointDetector,
    original_envs: tuple[list[dict[str, dict[str, Any]]], ...],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> None:
    assert len(projected) == len(original_envs)
    for original_env, projected_exit in zip(original_envs, projected, strict=True):
        assert len(projected_exit.env) == len(original_env)
        for original_scope, projected_scope in zip(
            original_env,
            projected_exit.env,
            strict=True,
        ):
            assert tuple(projected_scope) == tuple(original_scope)
            assert len(projected_scope) == len(original_scope)
            for name, original_binding in original_scope.items():
                if name in {"array", "array_alias"}:
                    continue
                assert detector._flow_states_equal(projected_scope[name], original_binding)


def _assert_graph_alias_topology(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    original_allocation: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scope = exit_.env[0]
    main = scope["array"]
    alias = scope["array_alias"]
    main_state = main.get("state")
    alias_state = alias.get("state")
    assert isinstance(main_state, dict)
    assert isinstance(alias_state, dict)
    assert main_state is alias_state
    assert main_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is original_allocation
    assert alias_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is original_allocation
    return main_state, alias_state


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _GRAPH_CASES])
def test_array_reconvergence_allocation_local_graph_cap(case: _GraphCase) -> None:
    if case.expected_visited_nodes is not None:
        assert 3 + case.scalar_count * 2 + 2 + case.null_leaf_count == case.expected_visited_nodes
    else:
        assert case.scalar_count == 4_100

    detector, context = _detector_context()
    left_env, left_array = _graph_env(
        detector,
        case.scalar_count,
        1,
        null_leaf_count=case.null_leaf_count,
        decoded_position=case.decoded_position,
    )
    left_state = left_array.get("state")
    assert isinstance(left_state, dict)
    assert left_env[0]["array_alias"] is left_array
    allocation = left_state[detector._FLOW_ARRAY_ALLOCATION_SLOT]
    right_env, right_array = _graph_env(
        detector,
        case.scalar_count,
        2,
        null_leaf_count=case.null_leaf_count,
        allocation=allocation,
        decoded_position=case.decoded_position,
    )
    assert right_env[0]["array_alias"] is right_array
    mappings = tuple(
        detector._flow_array_states_by_allocation(env) is not None for env in (left_env, right_env)
    )
    assert mappings == (case.mapping_expected, case.mapping_expected)

    exits = (
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, left_env),
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, right_env),
    )
    projected = detector._flow_meet_static_arrays(exits)
    _assert_graph_scope_preserved(detector, (left_env, right_env), projected)
    projected_states = tuple(
        _assert_graph_alias_topology(detector, projected_exit, allocation)
        for projected_exit in projected
    )
    for projected_exit in projected:
        decoded = detector._flow_lookup(projected_exit.env, "decoded")
        assert decoded.get("kind") == "static_string"
        assert detector._flow_static_value(decoded) == _DECODED

    read_bindings: list[dict[str, Any]] = []
    for projected_exit in projected:
        main_read = _assert_graph_read_is_dynamic_low(detector, projected_exit, "array")
        alias_read = _assert_graph_read_is_dynamic_low(detector, projected_exit, "array_alias")
        assert detector._flow_states_equal(main_read, alias_read)
        read_bindings.extend((main_read, alias_read))
    assert all(
        detector._flow_states_equal(read_bindings[0], binding) for binding in read_bindings[1:]
    )
    assert detector._flow_states_equal(projected_states[0][0], projected_states[1][0])
    assert detector._flow_states_equal(projected_states[0][1], projected_states[1][1])

    expected_events = (_budget_event(),) if case.event_expected else ()
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert all(isinstance(event, dict) for event in raw_events)
    events = tuple(dict(event) for event in raw_events)
    assert events == expected_events
    serialized_events = _canonical(events)
    assert len(serialized_events.encode("utf-8")) < 256
    assert _ENCODED not in serialized_events
    assert _DECODED not in serialized_events
    assert case.case_id not in serialized_events


_GRAPH_SUBPROCESS_WORKER = r"""
import json
import sys

from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector

DECODED = "/api/admin-export"
LIMIT = 4096

def build_env(detector, position, value, allocation=None):
    array = detector._flow_static_array(
        {"type": "ArrayExpression", "elements": []},
        [detector._flow_static_number(value)],
    )
    state = array["state"]
    if allocation is not None:
        state[detector._FLOW_ARRAY_ALLOCATION_SLOT] = allocation
    scope = {"array": array, "array_alias": array}
    if position == "early":
        scope["decoded"] = detector._flow_static_atob_string(DECODED, None)
    scope.update({f"scalar_{index}": detector._flow_static_number(0) for index in range(4100)})
    if position == "late":
        scope["decoded"] = detector._flow_static_atob_string(DECODED, None)
    return [scope], array

def member(name):
    return {
        "type": "MemberExpression",
        "object": {"type": "Identifier", "name": name},
        "property": {"type": "Literal", "value": 0, "raw": "0"},
        "computed": True,
        "optional": False,
    }

def leaves(detector, binding):
    result = []
    pending = [binding]
    seen = set()
    while pending:
        candidate = pending.pop()
        identity = id(candidate)
        assert identity not in seen
        seen.add(identity)
        if candidate.get("kind") == "path_union":
            alternatives = detector._flow_path_alternatives(candidate)
            assert alternatives
            pending.extend(reversed(alternatives))
        else:
            result.append(candidate)
    assert result
    return result

def assert_read(detector, projected_exit, name):
    binding = detector._flow_lookup(projected_exit.env, name)
    read, _ = detector._flow_eval_array_index_read_result(
        binding, 0, projected_exit.env, {}, depth=0
    )
    expression = member(name)
    assert read.outcomes == frozenset({"normal"})
    assert read.binding.get("block_flat_resolution") is True
    assert detector._flow_static_value(read.binding) is None
    assert not detector._flow_binding_is_definitely_nullish(read.binding)
    assert not detector._flow_binding_is_definitely_nonnullish(read.binding)
    assert detector._flow_binding_truthiness(read.binding) is None
    assert detector._flow_blocks_flat_expr(expression, read.binding)
    assert detector._flow_url_details(expression, read.binding) == {
        "url": "${dynamic}",
        "url_confidence": "low",
        "notes": ["URL remained dynamic after source-ordered lexical resolution"],
    }
    for alternative in leaves(detector, read.binding):
        assert alternative.get("block_flat_resolution") is True
        assert detector._flow_static_value(alternative) is None
        assert not detector._flow_binding_is_definitely_nullish(alternative)
        assert not detector._flow_binding_is_definitely_nonnullish(alternative)
        assert detector._flow_binding_truthiness(alternative) is None
    return read.binding

counts = []
for position in ("early", "late"):
    detector = EndpointDetector()
    context = AnalysisContext(file_url="fixture.js", file_hash="fixture-hash", source_content="")
    detector._analysis_context = context
    detector._flow_has_static_arrays = True
    left, array = build_env(detector, position, 1)
    assert left[0]["array_alias"] is array
    allocation = array["state"][detector._FLOW_ARRAY_ALLOCATION_SLOT]
    right, right_array = build_env(detector, position, 2, allocation)
    assert right[0]["array_alias"] is right_array
    exits = (
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, left),
        endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, right),
    )
    projected = detector._flow_meet_static_arrays(exits)
    assert len(projected) == 2
    for original_env, projected_exit in zip((left, right), projected, strict=True):
        assert len(projected_exit.env) == len(original_env)
        for original_scope, projected_scope in zip(
            original_env, projected_exit.env, strict=True
        ):
            assert tuple(projected_scope) == tuple(original_scope)
            assert len(projected_scope) == len(original_scope)
            for name, original_binding in original_scope.items():
                if name not in {"array", "array_alias"}:
                    assert detector._flow_states_equal(
                        projected_scope[name], original_binding
                    )
        scope = projected_exit.env[0]
        main_state = scope["array"]["state"]
        alias_state = scope["array_alias"]["state"]
        assert main_state is alias_state
        assert main_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is allocation
        assert alias_state[detector._FLOW_ARRAY_ALLOCATION_SLOT] is allocation
        decoded = detector._flow_lookup(projected_exit.env, "decoded")
        assert decoded.get("kind") == "static_string"
        assert detector._flow_static_value(decoded) == DECODED
        main_read = assert_read(detector, projected_exit, "array")
        alias_read = assert_read(detector, projected_exit, "array_alias")
        assert detector._flow_states_equal(main_read, alias_read)
    assert detector._flow_states_equal(
        projected[0].env[0]["array"]["state"],
        projected[1].env[0]["array"]["state"],
    )
    events = context.metadata.get("analysis_incomplete", [])
    expected = [{
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": LIMIT,
        "coverage_preserved": True,
    }]
    assert events == expected
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert len(serialized.encode("utf-8")) < 256
    assert DECODED not in serialized
    counts.append([len(projected), len(events)])
sys.stdout.write(json.dumps({"completed": len(counts), "counts": counts}, sort_keys=True))
"""


def test_array_reconvergence_graph_cap_clean_subprocess() -> None:
    completed = subprocess.run(
        [sys.executable, "-c", _GRAPH_SUBPROCESS_WORKER],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert len(completed.stdout.encode("utf-8")) < 2_048
    assert json.loads(completed.stdout) == {
        "completed": 2,
        "counts": [[2, 1], [2, 1]],
    }
    assert _ENCODED not in completed.stdout
    assert _DECODED not in completed.stdout
    for graph_case in _GRAPH_CASES:
        assert graph_case.case_id not in completed.stdout
    for source_case in _CASES:
        assert source_case.case_id not in completed.stdout
        assert source_case.source not in completed.stdout
