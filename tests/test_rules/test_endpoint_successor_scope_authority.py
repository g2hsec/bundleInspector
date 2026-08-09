"""Lexical-scope and allocation authority for Endpoint successor correlation."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from typing import Any, TypeAlias

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_SAFE = "/api/safe"
_LONG_BRANCHES = 32
_LONG_SUFFIX_WIDTH = 1_024
_SCANNER_TIMEOUT_SECONDS = 5

_JsonScalar: TypeAlias = bool | int | str | None
_EndpointRow: TypeAlias = tuple[str, str]
_RoleGroup: TypeAlias = tuple[frozenset[str], frozenset[str]]
_Snapshot: TypeAlias = tuple[tuple[_EndpointRow, ...], tuple[dict[str, object], ...]]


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


def _scenario(
    *requests: str,
    globals: tuple[tuple[str, _JsonScalar], ...] = (),
) -> _Scenario:
    return _Scenario(globals=globals, requests=requests)


_CASES = (
    _Case(
        "scope-block-lifetime-outer-read",
        "lexical",
        'let u="/before";function send(){{let u="/shadow";void u}fetch(u)}'
        'if(globalThis.flag)u="/after";send();',
        (("/before", "high"), ("/after", "high")),
        (
            _scenario("/before", globals=(("flag", False),)),
            _scenario("/after", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-catch-lifetime-outer-read",
        "lexical",
        'let u="/before";function send(){try{throw 1}catch(u){void u}fetch(u)}'
        'if(globalThis.flag)u="/after";send();',
        (("/before", "high"), ("/after", "high")),
        (
            _scenario("/before", globals=(("flag", False),)),
            _scenario("/after", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-top-level-block-shadow",
        "allocation",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
        "{let useArray=globalThis.inner;fetch(useArray?a[0]:endpoint)}",
        ((_DYNAMIC, "low"),),
        (
            _scenario(_DECODED, globals=(("flag", False), ("inner", False))),
            _scenario(_DECODED, globals=(("flag", False), ("inner", True))),
            _scenario(_DECODED, globals=(("flag", True), ("inner", False))),
            _scenario(_SAFE, globals=(("flag", True), ("inner", True))),
        ),
    ),
    _Case(
        "scope-partial-array-allocation",
        "allocation",
        f'const endpoint=atob("{_ENCODED}");let a=[endpoint];let useArray=true;'
        "if(globalThis.flag){a={0:globalThis.safe};useArray=false}"
        "fetch(useArray?a[0]:globalThis.safe);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_SAFE, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-all-path-same-array-allocation",
        "allocation",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
        "fetch(useArray?a[0]:endpoint);",
        ((_DECODED, "high"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_DECODED, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-helper-argument-ignored",
        "parameter",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        'function ignored(value){fetch("/live")}'
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
        "ignored(useArray?a[0]:endpoint);",
        (("/live", "high"),),
        (
            _scenario("/live", globals=(("flag", False),)),
            _scenario("/live", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-helper-argument-consumed",
        "parameter",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "function consumed(value){fetch(value)}"
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}"
        "consumed(useArray?a[0]:endpoint);",
        ((_DECODED, "high"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_DECODED, globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-declaration-site-capture",
        "lexical",
        'let u="/before";function outer(){function send(){fetch(u)}'
        '{let u="/call-site-shadow";send()}}'
        'if(globalThis.flag)u="/after";outer();',
        (("/before", "high"), ("/after", "high")),
        (
            _scenario("/before", globals=(("flag", False),)),
            _scenario("/after", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-same-depth-different-activation",
        "lexical",
        'let send;{let u="/captured";send=function(){fetch(u)}}'
        '{let u=globalThis.flag?"/shadow-a":"/shadow-b";send()}',
        ((_DYNAMIC, "low"),),
        (
            _scenario("/captured", globals=(("flag", False),)),
            _scenario("/captured", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-descendant-block-survives-helper-writeback",
        "lexical",
        'let target="/before";function update(){target="/after"}'
        '{let local=globalThis.flag?"/block-a":"/block-b";'
        "update();fetch(local);fetch(target)}",
        (("/after", "high"), ("/block-a", "high"), ("/block-b", "high")),
        (
            _scenario("/block-b", "/after", globals=(("flag", False),)),
            _scenario("/block-a", "/after", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "scope-ignored-getter-argument-effect",
        "parameter",
        f'const endpoint=atob("{_ENCODED}");const a=[endpoint];let useArray=true;'
        "function ignored(v){}const box={get x(){"
        "fetch(useArray?a[0]:endpoint);return 1}};"
        "if(globalThis.flag){a[0]=globalThis.safe;useArray=false}ignored(box.x);",
        ((_DECODED, "high"),),
        (
            _scenario(_DECODED, globals=(("flag", False),)),
            _scenario(_DECODED, globals=(("flag", True),)),
        ),
    ),
)


def _scanner_snapshot(
    source: str,
    detector: EndpointDetector | None = None,
) -> _Snapshot:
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
        for finding in (detector or EndpointDetector()).match(ir, context)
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
    sandbox[name] = value;
  }
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  vm.runInNewContext(payload.source, sandbox, {timeout: 500});
  traces.push(hits);
}
process.stdout.write(JSON.stringify(traces));
"""


def _runtime_traces(case: _Case) -> tuple[tuple[str, ...], ...]:
    payload = {
        "source": case.source,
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


def _assert_events_are_bounded_and_private(
    case_id: str,
    source: str,
    events: tuple[dict[str, object], ...],
) -> None:
    serialized = json.dumps(
        events,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    assert len(serialized.encode("utf-8")) < 256
    for forbidden in (case_id, source, _ENCODED, _DECODED, _SAFE):
        assert forbidden not in serialized


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_successor_scope_semantics(case: _Case) -> None:
    assert _runtime_traces(case) == tuple(scenario.requests for scenario in case.scenarios)

    endpoints, events = _scanner_snapshot(case.source)
    _assert_events_are_bounded_and_private(case.case_id, case.source, events)
    assert endpoints == tuple(sorted(case.expected_endpoints))
    assert events == ()


class _DependencyRecordingDetector(EndpointDetector):
    def __init__(self) -> None:
        super().__init__()
        self.dependency_observations: list[tuple[frozenset[str], tuple[_RoleGroup, ...]]] = []

    def _flow_successor_dependency_roles(
        self,
        successors: list[Any],
        names: set[str],
        envs: list[list[dict[str, dict[str, Any]]]],
        flow: dict[str, Any],
    ) -> tuple[_RoleGroup, ...]:
        result = super()._flow_successor_dependency_roles(successors, names, envs, flow)
        self.dependency_observations.append((frozenset(names), result))
        return result


def _argument_dependency_roles(detector: _DependencyRecordingDetector) -> tuple[_RoleGroup, ...]:
    owned = frozenset({"a", "useArray"})
    return tuple(
        group
        for names, groups in detector.dependency_observations
        if owned <= names
        for group in groups
        if bool((group[0] | group[1]) & owned)
    )


def test_exact_helper_argument_dependency_is_consumption_qualified() -> None:
    ignored = next(case for case in _CASES if case.case_id == "scope-helper-argument-ignored")
    consumed = next(case for case in _CASES if case.case_id == "scope-helper-argument-consumed")
    getter = next(case for case in _CASES if case.case_id == "scope-ignored-getter-argument-effect")
    ignored_detector = _DependencyRecordingDetector()
    consumed_detector = _DependencyRecordingDetector()
    getter_detector = _DependencyRecordingDetector()

    assert _scanner_snapshot(ignored.source, ignored_detector) == (ignored.expected_endpoints, ())
    assert _scanner_snapshot(consumed.source, consumed_detector) == (
        consumed.expected_endpoints,
        (),
    )
    getter_snapshot = _scanner_snapshot(getter.source, getter_detector)
    assert _argument_dependency_roles(ignored_detector) == ()
    assert _argument_dependency_roles(consumed_detector) == (
        (frozenset({"a"}), frozenset({"useArray"})),
    )
    assert _argument_dependency_roles(getter_detector) == (
        (frozenset({"a"}), frozenset({"useArray"})),
    )
    assert getter_snapshot == (getter.expected_endpoints, ())


def _long_irrelevant_case() -> _Case:
    initializers = ",".join(f"x{index}=0" for index in range(_LONG_BRANCHES))
    branches = "".join(f"if(globalThis.f{index})x{index}=1;" for index in range(_LONG_BRANCHES))
    suffix = "void 0;" * _LONG_SUFFIX_WIDTH
    source = "let " + initializers + ";" + branches + suffix + 'fetch("/live");'
    all_false = tuple((f"f{index}", False) for index in range(_LONG_BRANCHES))
    all_true = tuple((f"f{index}", True) for index in range(_LONG_BRANCHES))
    return _Case(
        "scope-long-irrelevant-prefix-suffix",
        "performance",
        source,
        (("/live", "high"),),
        (
            _scenario("/live", globals=all_false),
            _scenario("/live", globals=all_true),
        ),
    )


_SCANNER_WORKER = r"""
import json
import sys
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector

source = json.loads(sys.stdin.read())["source"]
parsed = parse_js(source)
if not parsed.success or parsed.partial or parsed.ast is None:
    raise SystemExit(2)
ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
context = AnalysisContext(
    file_url="fixture.js",
    file_hash="fixture-hash",
    source_content=source,
)
rows = sorted(
    (finding.extracted_value, finding.confidence.value)
    for finding in EndpointDetector().match(ir, context)
    if finding.value_type == "api_endpoint"
)
events = context.metadata.get("analysis_incomplete", [])
sys.stdout.write(json.dumps({"events": events, "rows": rows}, separators=(",", ":"), sort_keys=True))
"""


def _bounded_scanner_snapshot(source: str) -> _Snapshot | None:
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", _SCANNER_WORKER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        try:
            stdout, stderr = process.communicate(
                input=json.dumps({"source": source}, allow_nan=False, separators=(",", ":")),
                timeout=_SCANNER_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            return None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    assert process.returncode == 0, stderr
    assert stderr == ""
    decoded = json.loads(stdout)
    assert isinstance(decoded, dict)
    rows = decoded.get("rows")
    events = decoded.get("events")
    assert isinstance(rows, list)
    assert isinstance(events, list)
    assert all(
        isinstance(row, list) and len(row) == 2 and all(isinstance(value, str) for value in row)
        for row in rows
    )
    assert all(isinstance(event, dict) for event in events)
    return (
        tuple((str(row[0]), str(row[1])) for row in rows),
        tuple(dict(event) for event in events),
    )


def test_long_irrelevant_prefix_suffix_is_bounded_and_exact() -> None:
    case = _long_irrelevant_case()
    assert len(case.source.encode("utf-8")) == 8_117
    assert _runtime_traces(case) == tuple(scenario.requests for scenario in case.scenarios)

    snapshot = _bounded_scanner_snapshot(case.source)
    assert snapshot is not None
    _assert_events_are_bounded_and_private(case.case_id, case.source, snapshot[1])
    assert snapshot == (case.expected_endpoints, ())


def test_successor_scope_repeat_reverse_and_fresh_determinism() -> None:
    detector = EndpointDetector()
    forward = {case.case_id: _scanner_snapshot(case.source, detector) for case in _CASES}
    repeated = {case.case_id: _scanner_snapshot(case.source, detector) for case in _CASES}
    reverse = {case.case_id: _scanner_snapshot(case.source, detector) for case in reversed(_CASES)}
    fresh = {case.case_id: _scanner_snapshot(case.source) for case in _CASES}
    assert repeated == forward
    assert reverse == forward
    assert fresh == forward


def test_successor_scope_manifest_is_bounded_and_complete() -> None:
    assert len(_CASES) == 11
    assert Counter(case.family for case in _CASES) == {
        "allocation": 3,
        "lexical": 5,
        "parameter": 3,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert len({case.source for case in _CASES}) == len(_CASES)
    assert all(case.case_id.isascii() and case.source.isascii() for case in _CASES)
    assert all(len(case.source.encode("utf-8")) <= 512 for case in _CASES)
    assert all(len(case.scenarios) >= 2 for case in _CASES)
