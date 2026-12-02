"""Invocation-local Endpoint evidence and HTTP occurrence-cap authority."""

from __future__ import annotations

import base64
import json
import subprocess
from dataclasses import dataclass, replace
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_ENCODED = base64.b64encode(_DECODED.encode("ascii")).decode("ascii")
_CONDITIONAL_NOTE = "HTTP transport is conditional on a path-dependent callable identity"
_OCCURRENCE_LIMIT = 4_096

_RuntimeEvent = tuple[str, str, tuple[tuple[str, str], ...]]


@dataclass(frozen=True, order=True, slots=True)
class _HttpRow:
    value: str
    confidence: str
    line: int
    column: int
    function: str
    call_sites: tuple[tuple[int, int], ...]
    request_contract: str
    request_contract_variants: tuple[str, ...]


@dataclass(frozen=True, order=True, slots=True)
class _GraphqlRow:
    value: str
    confidence: str
    line: int
    column: int
    operation_name: str
    operation_type: str
    fields: tuple[str, ...]
    source: str


@dataclass(frozen=True, slots=True)
class _Snapshot:
    http: tuple[_HttpRow, ...]
    graphql: tuple[_GraphqlRow, ...]
    events: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Scenario:
    globals: tuple[tuple[str, bool], ...]
    events: tuple[_RuntimeEvent, ...]


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str
    http: tuple[_HttpRow, ...]
    graphql: tuple[_GraphqlRow, ...]
    scenarios: tuple[_Scenario, ...]


def _canonical(value: object) -> str:
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _request_contract(
    value: str,
    confidence: str,
    *,
    headers: tuple[tuple[str, str], ...] = (),
    notes: tuple[str, ...] = (),
) -> dict[str, object]:
    return {
        "method": "GET",
        "url": value,
        "headers": dict(headers),
        "auth": None,
        "query_params": {},
        "body": {"kind": "none", "shape": {}, "raw_preview": None},
        "content_type": None,
        "confidence": confidence,
        "notes": list(notes),
    }


def _http(
    value: str,
    confidence: str,
    line: int,
    column: int,
    function: str,
    *,
    headers: tuple[tuple[str, str], ...] = (),
    notes: tuple[str, ...] = (),
) -> _HttpRow:
    contract = _canonical(_request_contract(value, confidence, headers=headers, notes=notes))
    return _HttpRow(
        value=value,
        confidence=confidence,
        line=line,
        column=column,
        function=function,
        call_sites=((line, column),),
        request_contract=contract,
        request_contract_variants=(contract,),
    )


def _graphql(
    value: str,
    line: int,
    column: int,
    *,
    name: str,
    fields: tuple[str, ...],
) -> _GraphqlRow:
    return _GraphqlRow(
        value=value,
        confidence="high",
        line=line,
        column=column,
        operation_name=name,
        operation_type="query",
        fields=fields,
        source="graphql_client",
    )


def _runtime(
    kind: str,
    value: str,
    *,
    headers: tuple[tuple[str, str], ...] = (),
) -> _RuntimeEvent:
    return kind, value, tuple(sorted(headers))


def _scenario(
    *events: _RuntimeEvent,
    globals: tuple[tuple[str, bool], ...] = (),
) -> _Scenario:
    return _Scenario(globals=globals, events=events)


_HTTP_THEN_CUSTOM = (
    f'const endpoint=atob("{_ENCODED}");\n'
    "function custom(value){return value;}\n"
    "function send(transport,value){transport(value);}\n"
    "send(fetch,endpoint);\n"
    "send(custom,globalThis.safe);"
)
_CUSTOM_THEN_HTTP = (
    f'const endpoint=atob("{_ENCODED}");\n'
    "function custom(value){return value;}\n"
    "function send(transport,value){transport(value);}\n"
    "send(custom,globalThis.safe);\n"
    "send(fetch,endpoint);"
)
_HEADERS_DISTINCT = (
    "const axios=globalThis.axios;\n"
    'const clientA=axios.create({headers:{"X-Invocation":"A"}});\n'
    'const clientB=axios.create({headers:{"X-Invocation":"B"}});\n'
    "function send(client,url){client.get(url);}\n"
    'send(clientB,"/api/one");\n'
    'send(clientA,"/api/two");'
)
_HEADERS_SHARED_URL = (
    "const axios=globalThis.axios;\n"
    'const clientA=axios.create({headers:{"X-Invocation":"A"}});\n'
    'const clientB=axios.create({headers:{"X-Invocation":"B"}});\n'
    "function send(client,url){client.get(url);}\n"
    'send(clientB,"/api/shared");\n'
    'send(clientA,"/api/shared");'
)
_REPEATED_FETCH = (
    "function send(transport,url){transport(url);}\n"
    'send(fetch,"/api/one");\n'
    'send(fetch,"/api/two");'
)
_IDENTICAL_HEADERS = (
    "const axios=globalThis.axios;\n"
    'const client=axios.create({headers:{"X-Invocation":"A"}});\n'
    "function send(client,url){client.get(url);}\n"
    'send(client,"/api/shared");\n'
    'send(client,"/api/shared");'
)
_ALTERNATIVE_TRANSPORT = (
    "function custom(value){return value;}\n"
    "function send(transport,url){transport(url);}\n"
    'send(globalThis.flag?fetch:custom,"/api/maybe");\n'
    'send(fetch,"/api/exact");'
)
_GRAPHQL_CLIENT_CUSTOM = (
    'const {ApolloClient}=require("@apollo/client");\n'
    "const client=new ApolloClient({});\n"
    "const custom={query(value){return value;}};\n"
    "function send(receiver,document){receiver.query({query:document});}\n"
    'send(client,"query One { viewer { id } }");\n'
    'send(custom,"query Two { me { id } }");'
)
_GRAPHQL_CUSTOM_CLIENT = (
    'const {ApolloClient}=require("@apollo/client");\n'
    "const client=new ApolloClient({});\n"
    "const custom={query(value){return value;}};\n"
    "function send(receiver,document){receiver.query({query:document});}\n"
    'send(custom,"query Two { me { id } }");\n'
    'send(client,"query One { viewer { id } }");'
)
_GRAPHQL_TWO_CLIENTS = (
    'const {ApolloClient}=require("@apollo/client");\n'
    "const clientA=new ApolloClient({});\n"
    "const clientB=new ApolloClient({});\n"
    "function send(receiver,document){receiver.query({query:document});}\n"
    'send(clientA,"query One { viewer { id } }");\n'
    'send(clientB,"query Two { me { id } }");'
)
_CALL_INFO_COLLISION = (
    "const axios=globalThis.axios;\n"
    'fetch.bind(null)("/api/bound-fetch");\n'
    'axios.create({headers:{"X-Collision":"yes"}}).get("/api/bound-axios");'
)

_CASES = (
    _Case(
        "http-then-custom",
        "activation",
        _HTTP_THEN_CUSTOM,
        (_http(_DECODED, "high", 3, 31, "transport"),),
        (),
        (_scenario(_runtime("HTTP", _DECODED)),),
    ),
    _Case(
        "custom-then-http",
        "activation",
        _CUSTOM_THEN_HTTP,
        (_http(_DECODED, "high", 3, 31, "transport"),),
        (),
        (_scenario(_runtime("HTTP", _DECODED)),),
    ),
    _Case(
        "headers-distinct-url",
        "request-ordinal",
        _HEADERS_DISTINCT,
        (
            _http(
                "/api/one",
                "high",
                4,
                26,
                "client.get",
                headers=(("X-Invocation", "B"),),
            ),
            _http(
                "/api/two",
                "high",
                4,
                26,
                "client.get",
                headers=(("X-Invocation", "A"),),
            ),
        ),
        (),
        (
            _scenario(
                _runtime("HTTP", "/api/one", headers=(("X-Invocation", "B"),)),
                _runtime("HTTP", "/api/two", headers=(("X-Invocation", "A"),)),
            ),
        ),
    ),
    _Case(
        "headers-shared-url",
        "request-ordinal",
        _HEADERS_SHARED_URL,
        (
            _http(
                "/api/shared",
                "high",
                4,
                26,
                "client.get",
                headers=(("X-Invocation", "A"),),
            ),
            _http(
                "/api/shared",
                "high",
                4,
                26,
                "client.get",
                headers=(("X-Invocation", "B"),),
            ),
        ),
        (),
        (
            _scenario(
                _runtime("HTTP", "/api/shared", headers=(("X-Invocation", "B"),)),
                _runtime("HTTP", "/api/shared", headers=(("X-Invocation", "A"),)),
            ),
        ),
    ),
    _Case(
        "repeated-fetch",
        "activation-control",
        _REPEATED_FETCH,
        (
            _http("/api/one", "high", 1, 29, "transport"),
            _http("/api/two", "high", 1, 29, "transport"),
        ),
        (),
        (_scenario(_runtime("HTTP", "/api/one"), _runtime("HTTP", "/api/two")),),
    ),
    _Case(
        "identical-completed-dedup",
        "activation-control",
        _IDENTICAL_HEADERS,
        (
            _http(
                "/api/shared",
                "high",
                3,
                26,
                "client.get",
                headers=(("X-Invocation", "A"),),
            ),
        ),
        (),
        (
            _scenario(
                _runtime("HTTP", "/api/shared", headers=(("X-Invocation", "A"),)),
                _runtime("HTTP", "/api/shared", headers=(("X-Invocation", "A"),)),
            ),
        ),
    ),
    _Case(
        "conditional-alternative-family",
        "alternative-control",
        _ALTERNATIVE_TRANSPORT,
        (
            _http("/api/exact", "high", 2, 29, "transport"),
            _http(
                "/api/maybe",
                "medium",
                2,
                29,
                "transport",
                notes=(_CONDITIONAL_NOTE,),
            ),
        ),
        (),
        (
            _scenario(
                _runtime("HTTP", "/api/maybe"),
                _runtime("HTTP", "/api/exact"),
                globals=(("flag", True),),
            ),
            _scenario(_runtime("HTTP", "/api/exact"), globals=(("flag", False),)),
        ),
    ),
    _Case(
        "graphql-client-then-custom",
        "graphql-activation",
        _GRAPHQL_CLIENT_CUSTOM,
        (),
        (_graphql("query One", 4, 33, name="One", fields=("viewer",)),),
        (_scenario(_runtime("GRAPHQL", "query One { viewer { id } }")),),
    ),
    _Case(
        "graphql-custom-then-client",
        "graphql-activation",
        _GRAPHQL_CUSTOM_CLIENT,
        (),
        (_graphql("query One", 4, 33, name="One", fields=("viewer",)),),
        (_scenario(_runtime("GRAPHQL", "query One { viewer { id } }")),),
    ),
    _Case(
        "graphql-two-clients",
        "graphql-control",
        _GRAPHQL_TWO_CLIENTS,
        (),
        (
            _graphql("query One", 4, 33, name="One", fields=("viewer",)),
            _graphql("query Two", 4, 33, name="Two", fields=("me",)),
        ),
        (
            _scenario(
                _runtime("GRAPHQL", "query One { viewer { id } }"),
                _runtime("GRAPHQL", "query Two { me { id } }"),
            ),
        ),
    ),
    _Case(
        "call-info-nested-coordinate-collision",
        "call-info-control",
        _CALL_INFO_COLLISION,
        (
            _http(
                "/api/bound-axios", "high", 3, 0, "global.get", headers=(("X-Collision", "yes"),)
            ),
            _http("/api/bound-fetch", "high", 2, 0, "global.fetch"),
        ),
        (),
        (
            _scenario(
                _runtime("HTTP", "/api/bound-fetch"),
                _runtime("HTTP", "/api/bound-axios", headers=(("X-Collision", "yes"),)),
            ),
        ),
    ),
)


def _snapshot(source: str, detector: EndpointDetector | None = None) -> _Snapshot:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "activation-fixture.js", "activation-fixture-hash")
    context = AnalysisContext(
        file_url="activation-fixture.js",
        file_hash="activation-fixture-hash",
        source_content=source,
    )
    findings = list(authenticated((detector or EndpointDetector()).match(ir, context), context.source_content))

    http: list[_HttpRow] = []
    graphql: list[_GraphqlRow] = []
    for finding in findings:
        metadata = finding.metadata
        if finding.value_type == "api_endpoint":
            contract = metadata.get("request_contract")
            variants = metadata.get("request_contract_variants")
            call_sites = metadata.get("call_sites")
            assert isinstance(contract, dict)
            assert isinstance(variants, list)
            assert all(isinstance(variant, dict) for variant in variants)
            assert isinstance(call_sites, list)
            assert all(
                isinstance(site, (list, tuple))
                and len(site) == 2
                and all(type(coordinate) is int for coordinate in site)
                for site in call_sites
            )
            http.append(
                _HttpRow(
                    value=finding.extracted_value,
                    confidence=finding.confidence.value,
                    line=int(finding.line or 0),
                    column=int(finding.column or 0),
                    function=str(metadata.get("function") or ""),
                    call_sites=tuple((int(site[0]), int(site[1])) for site in call_sites),
                    request_contract=_canonical(contract),
                    request_contract_variants=tuple(
                        sorted(_canonical(variant) for variant in variants)
                    ),
                )
            )
        elif finding.value_type == "graphql_operation":
            fields = metadata.get("fields")
            assert isinstance(fields, list)
            assert all(isinstance(field, str) for field in fields)
            graphql.append(
                _GraphqlRow(
                    value=finding.extracted_value,
                    confidence=finding.confidence.value,
                    line=int(finding.line or 0),
                    column=int(finding.column or 0),
                    operation_name=str(metadata.get("operation_name") or ""),
                    operation_type=str(metadata.get("operation_type") or ""),
                    fields=tuple(fields),
                    source=str(metadata.get("source") or ""),
                )
            )
        else:
            assert "request_contract" not in metadata

    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert all(isinstance(event, dict) for event in raw_events)
    return _Snapshot(
        http=tuple(sorted(http)),
        graphql=tuple(sorted(graphql)),
        events=tuple(sorted(_canonical(event) for event in raw_events)),
    )


_NODE_DRIVER = r"""
const vm = require("node:vm");
const source = process.argv[1];
const scenarios = JSON.parse(process.argv[2]);
const traces = [];
for (const scenario of scenarios) {
  const hits = [];
  class ApolloClient {
    query(payload) {
      hits.push(["GRAPHQL", String(payload.query), []]);
      return Promise.resolve();
    }
  }
  const sandbox = {
    safe: "/api/safe",
    atob: value => Buffer.from(String(value), "base64").toString("binary"),
    fetch: value => {
      hits.push(["HTTP", String(value), []]);
      return Promise.resolve();
    },
    axios: {
      create: config => {
        const headers = {...((config && config.headers) || {})};
        return {
          get: url => {
            hits.push(["HTTP", String(url), Object.entries(headers).sort()]);
            return Promise.resolve();
          },
        };
      },
    },
    require: name => {
      if (name !== "@apollo/client") throw new Error("unsupported module");
      return {ApolloClient};
    },
  };
  Object.assign(sandbox, scenario);
  if (scenario.__replace_fetch_on_read) {
    const key=scenario.__replace_fetch_on_read, value=sandbox[key];
    Object.defineProperty(sandbox,key,{get(){sandbox.fetch=()=>undefined;return value}});
  }
  vm.runInNewContext(source, sandbox, {filename: "fixture.js", timeout: 2000});
  traces.push(hits);
}
process.stdout.write(JSON.stringify(traces));
"""


def _node_traces(
    case: _Case, *, source: str | None = None, replace_on_read: str | None = None,
) -> tuple[tuple[_RuntimeEvent, ...], ...]:
    scenario_globals = [dict(scenario.globals) for scenario in case.scenarios]
    if replace_on_read is not None:
        scenario_globals = [dict(values, __replace_fetch_on_read=replace_on_read) for values in scenario_globals]
    try:
        completed = subprocess.run(
            ["node", "-e", _NODE_DRIVER, source or case.source, json.dumps(scenario_globals)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        pytest.skip("Node.js is required for the invocation runtime oracle")
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    raw = json.loads(completed.stdout)
    assert isinstance(raw, list)
    return tuple(
        tuple(
            (
                str(event[0]),
                str(event[1]),
                tuple((str(header[0]), str(header[1])) for header in event[2]),
            )
            for event in trace
        )
        for trace in raw
    )


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_invocation_activation_public_scanner_contract(case: _Case) -> None:
    snapshot = _snapshot(case.source)

    expected_http = case.http
    if case.case_id in {"custom-then-http", "conditional-alternative-family"}:
        expected_http = ()
    elif case.case_id == "headers-shared-url":
        # Each concrete contract is a separate row. Its variants ledger also
        # records the other contract observed for this same method and URL.
        variants = tuple(sorted(row.request_contract for row in case.http))
        expected_http = tuple(replace(row, request_contract_variants=variants) for row in case.http)
    assert snapshot.http == tuple(sorted(expected_http))
    assert snapshot.graphql == tuple(sorted(case.graphql))
    reasons = {
        "http-then-custom": ("ambient_property_read_unresolved",),
        "custom-then-http": ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved"),
        "headers-distinct-url": ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved"),
        "headers-shared-url": ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved"),
        "identical-completed-dedup": ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved"),
        "conditional-alternative-family": ("ambient_property_read_unresolved", "escaped_callback_graph_unresolved"),
        "call-info-nested-coordinate-collision": ("ambient_property_read_unresolved",),
    }.get(case.case_id, ())
    assert snapshot.events == tuple(sorted(_canonical({
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }) for reason in reasons))


@pytest.mark.parametrize("case", [case for case in _CASES if case.case_id in {
    "custom-then-http", "conditional-alternative-family",
}], ids=lambda case: case.case_id)
def test_captured_transport_keeps_invocation_local_contract_after_global_getter(case):
    captured = "const nativeFetch=fetch;\n" + case.source.replace(
        "send(fetch,", "send(nativeFetch,",
    ).replace("?fetch:", "?nativeFetch:")
    snapshot = _snapshot(captured)
    assert snapshot.http == tuple(sorted(replace(
        row, line=row.line + 1,
        call_sites=tuple((line + 1, column) for line, column in row.call_sites),
    ) for row in case.http))
    assert snapshot.graphql == case.graphql
    assert snapshot.events == (_canonical({
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    }),)
    getter = "safe" if case.case_id == "custom-then-http" else "flag"
    assert _node_traces(case, replace_on_read=getter) == tuple(() for _ in case.scenarios)
    assert _node_traces(case, source=captured, replace_on_read=getter) == tuple(
        scenario.events for scenario in case.scenarios
    )


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_invocation_activation_node_runtime_order(case: _Case) -> None:
    assert _node_traces(case) == tuple(scenario.events for scenario in case.scenarios)


def _iter_call_coordinates(node: Any) -> list[tuple[tuple[int, int], tuple[int, int]]]:
    found: list[tuple[tuple[int, int], tuple[int, int]]] = []
    if isinstance(node, dict):
        if node.get("type") == "CallExpression":
            start = (node.get("loc") or {}).get("start") or {}
            node_range = node.get("range")
            assert isinstance(node_range, list)
            assert len(node_range) == 2
            found.append(
                (
                    (int(start.get("line") or 0), int(start.get("column") or 0)),
                    (int(node_range[0]), int(node_range[1])),
                )
            )
        for value in node.values():
            found.extend(_iter_call_coordinates(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(_iter_call_coordinates(value))
    return found


def test_nested_call_info_coordinate_collisions_are_real_and_range_distinct() -> None:
    parsed = parse_js(_CALL_INFO_COLLISION)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    grouped: dict[tuple[int, int], list[tuple[int, int]]] = {}
    for coordinate, node_range in _iter_call_coordinates(parsed.ast):
        grouped.setdefault(coordinate, []).append(node_range)

    assert set(grouped) == {(2, 0), (3, 0)}
    assert all(len(ranges) == 2 for ranges in grouped.values())
    assert all(len(set(ranges)) == 2 for ranges in grouped.values())


def test_invocation_activation_identity_and_repeat_reverse_determinism() -> None:
    assert endpoints_module._MAX_HTTP_FLOW_OCCURRENCES == _OCCURRENCE_LIMIT
    assert len(_CASES) == 11
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert {case.family for case in _CASES} == {
        "activation",
        "request-ordinal",
        "activation-control",
        "alternative-control",
        "graphql-activation",
        "graphql-control",
        "call-info-control",
    }
    assert len({case.source for case in _CASES}) == len(_CASES)
    assert all(case.source.isascii() and "\r" not in case.source for case in _CASES)
    assert all(
        not line.endswith((" ", "\t")) for case in _CASES for line in case.source.splitlines()
    )

    detector = EndpointDetector()
    forward = {case.case_id: _snapshot(case.source, detector) for case in _CASES}
    repeated = {case.case_id: _snapshot(case.source, detector) for case in _CASES}
    reverse = {case.case_id: _snapshot(case.source, detector) for case in reversed(_CASES)}
    fresh = {case.case_id: _snapshot(case.source) for case in _CASES}
    assert repeated == forward
    assert reverse == forward
    assert fresh == forward


def _cap_source(count: int) -> str:
    return 'function send(i){fetch("/api/cap/"+i)}\n' + "\n".join(
        f"send({ordinal});" for ordinal in range(count)
    )


def _cap_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "http_occurrence_budget_exhausted",
        "partial_results": True,
        "limit": _OCCURRENCE_LIMIT,
    }


@pytest.mark.parametrize(
    ("count", "expect_event"),
    [
        pytest.param(_OCCURRENCE_LIMIT, False, id="exact-4096"),
        pytest.param(_OCCURRENCE_LIMIT + 1, True, id="first-overflow-4097"),
    ],
)
def test_http_occurrence_cap_public_retention_and_private_telemetry(
    count: int,
    expect_event: bool,
) -> None:
    source = _cap_source(count)
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "cap-fixture.js", "cap-fixture-hash")
    context = AnalysisContext(
        file_url="cap-fixture.js",
        file_hash="cap-fixture-hash",
        source_content=source,
    )
    findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    endpoints = [finding for finding in findings if finding.value_type == "api_endpoint"]

    expected_values = frozenset(f"/api/cap/{ordinal}" for ordinal in range(_OCCURRENCE_LIMIT))
    assert len(endpoints) == _OCCURRENCE_LIMIT
    assert frozenset(finding.extracted_value for finding in endpoints) == expected_values
    for finding in endpoints:
        contract = finding.metadata.get("request_contract")
        variants = finding.metadata.get("request_contract_variants")
        assert finding.confidence.value == "high"
        assert (finding.line, finding.column) == (1, 17)
        assert finding.metadata.get("function") == "fetch"
        assert finding.metadata.get("call_sites") == [(1, 17)]
        assert isinstance(contract, dict)
        assert contract == _request_contract(finding.extracted_value, "high")
        assert variants == [contract]

    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert raw_events == ([_cap_event()] if expect_event else [])
    serialized = _canonical(raw_events)
    assert len(serialized.encode("utf-8")) <= 256
    assert source not in serialized
    assert "/api/cap/" not in serialized
    assert "cap-fixture" not in serialized
