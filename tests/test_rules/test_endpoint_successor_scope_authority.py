"""Lexical-scope and allocation authority for Endpoint successor correlation."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, TypeAlias

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import _MAX_HTTP_FLOW_WORK, EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_SAFE = "/api/safe"
_LONG_BRANCHES = 32
_LONG_SUFFIX_WIDTH = 1_024
# Only a hang guard: boundedness is asserted on counted provenance work (D6), never on time.
_SCANNER_HANG_GUARD_SECONDS = 600
# Marginal counted work per added statement/branch may grow at most this much from one
# doubling of the irrelevant code to the next (linear: 1.0; measured: 1.00 suffix, 1.06
# branches; pure quadratic: 2.0; a quadratic term carrying 30 % of the smaller marginal
# already exceeds it).
_MAX_MARGINAL_WORK_GROWTH = 1.3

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


# Escaping lexical cells now retain their declaration owner. Conditional
# values in one assignment remain alternatives rather than separate paths.
_CASES = tuple(
    replace(case, expected_endpoints=(("/captured", "high"),))
    if case.case_id == "scope-same-depth-different-activation"
    else replace(case, expected_endpoints=(
        ("/after", "high"), ("/block-a", "medium"), ("/block-b", "medium"),
    ))
    if case.case_id == "scope-descendant-block-survives-helper-writeback"
    else case
    for case in _CASES
)


def _expected_events(case: _Case, *, original: bool = False) -> tuple[dict[str, object], ...]:
    events = [_event("ambient_property_read_unresolved")]
    if original and case.case_id in {
        "scope-block-lifetime-outer-read",
        "scope-catch-lifetime-outer-read",
        "scope-helper-argument-ignored",
        "scope-helper-argument-consumed",
        "scope-declaration-site-capture",
        "scope-same-depth-different-activation",
        "scope-ignored-getter-argument-effect",
    }:
        events.append(_event("escaped_callback_graph_unresolved"))
    if original and case.case_id == "scope-ignored-getter-argument-effect":
        events.append(_event("exposed_array_state_unresolved"))
    if not original and case.expected_endpoints == ((_DYNAMIC, "low"),):
        events.append(_event("implicit_coercion_unresolved"))
    return tuple(events)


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
        for finding in authenticated((detector or EndpointDetector()).match(ir, context), context.source_content)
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
    assert len(serialized.encode("utf-8")) < 1_024
    assert all(len(json.dumps(event).encode("utf-8")) < 256 for event in events)
    for forbidden in (case_id, source, _ENCODED, _DECODED, _SAFE):
        assert forbidden not in serialized


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_successor_scope_semantics(case: _Case) -> None:
    expected_traces = tuple(scenario.requests for scenario in case.scenarios)
    assert _runtime_traces(case) == expected_traces
    assert _runtime_traces(case, getter_replaces_fetch=True) == expected_traces

    endpoints, events = _scanner_snapshot(case.source)
    _assert_events_are_bounded_and_private(case.case_id, case.source, events)
    assert endpoints == tuple(sorted(case.expected_endpoints))
    assert events == _expected_events(case)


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


def _recording_detector_events(case: _Case) -> tuple[dict[str, object], ...]:
    """Expected events of a run through a recording detector subclass.

    A subclass does not yield the request-site candidate lane, so its abstention events
    are not flagged coverage-preserving.
    """
    return tuple(
        {key: value for key, value in event.items() if key != "coverage_preserved"}
        for event in _expected_events(case)
    )


def test_exact_helper_argument_dependency_is_consumption_qualified() -> None:
    ignored = next(case for case in _CASES if case.case_id == "scope-helper-argument-ignored")
    consumed = next(case for case in _CASES if case.case_id == "scope-helper-argument-consumed")
    getter = next(case for case in _CASES if case.case_id == "scope-ignored-getter-argument-effect")
    ignored_detector = _DependencyRecordingDetector()
    consumed_detector = _DependencyRecordingDetector()
    getter_detector = _DependencyRecordingDetector()

    assert _scanner_snapshot(ignored.source, ignored_detector) == (
        ignored.expected_endpoints, _recording_detector_events(ignored),
    )
    assert _scanner_snapshot(consumed.source, consumed_detector) == (
        consumed.expected_endpoints,
        _recording_detector_events(consumed),
    )
    getter_snapshot = _scanner_snapshot(getter.source, getter_detector)
    assert _argument_dependency_roles(ignored_detector) == ()
    assert _argument_dependency_roles(consumed_detector) == (
        (frozenset({"a"}), frozenset({"useArray"})),
    )
    assert _argument_dependency_roles(getter_detector) == (
        (frozenset({"a"}), frozenset({"useArray"})),
    )
    assert getter_snapshot == (getter.expected_endpoints, _recording_detector_events(getter))


def _long_irrelevant_case(
    branch_count: int = _LONG_BRANCHES,
    suffix_width: int = _LONG_SUFFIX_WIDTH,
) -> _Case:
    initializers = ",".join(f"x{index}=0" for index in range(branch_count))
    branches = "".join(f"if(globalThis.f{index})x{index}=1;" for index in range(branch_count))
    suffix = "void 0;" * suffix_width
    source = "let " + initializers + ";" + branches + suffix + 'fetch("/live");'
    all_false = tuple((f"f{index}", False) for index in range(branch_count))
    all_true = tuple((f"f{index}", True) for index in range(branch_count))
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

snapshots = []
for source in json.loads(sys.stdin.read())["sources"]:
    parsed = parse_js(source)
    if not parsed.success or parsed.partial or parsed.ast is None:
        raise SystemExit(2)
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    detector = EndpointDetector()
    rows = sorted(
        (finding.extracted_value, finding.confidence.value)
        for finding in detector.match(ir, context)
        if finding.value_type == "api_endpoint"
    )
    events = context.metadata.get("analysis_incomplete", [])
    # The provenance walk charges one unit per step plus its state clones: the same count for
    # the same source on every machine and under any load.
    snapshots.append({"events": events, "rows": rows, "work": detector._flow_work})
sys.stdout.write(json.dumps(snapshots, separators=(",", ":"), sort_keys=True))
"""


def _scanner_snapshots_with_work(sources: tuple[str, ...]) -> tuple[tuple[_Snapshot, int], ...]:
    """Scan every source in a fresh worker; return each snapshot with its counted walk work."""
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
                input=json.dumps({"sources": list(sources)}, allow_nan=False, separators=(",", ":")),
                timeout=_SCANNER_HANG_GUARD_SECONDS,
            )
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.communicate()
            raise AssertionError("scanner_worker_hang_guard") from error
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    assert process.returncode == 0, stderr
    assert stderr == ""
    decoded = json.loads(stdout)
    assert isinstance(decoded, list)
    assert len(decoded) == len(sources)
    results: list[tuple[_Snapshot, int]] = []
    for item in decoded:
        assert isinstance(item, dict)
        rows = item.get("rows")
        events = item.get("events")
        work = item.get("work")
        assert isinstance(rows, list)
        assert isinstance(events, list)
        assert all(
            isinstance(row, list) and len(row) == 2 and all(isinstance(value, str) for value in row)
            for row in rows
        )
        assert all(isinstance(event, dict) for event in events)
        assert type(work) is int
        snapshot = (
            tuple((str(row[0]), str(row[1])) for row in rows),
            tuple(dict(event) for event in events),
        )
        results.append((snapshot, work))
    return tuple(results)


def _assert_linear_marginal_work(work: tuple[int, int, int], step: int, axis: str) -> None:
    """``work`` was counted at sizes n, 2n and 4n (``step`` = n added units of irrelevant code)."""
    first = (work[1] - work[0]) / step
    second = (work[2] - work[1]) / (2 * step)
    assert first > 0, (axis, work)
    assert second <= _MAX_MARGINAL_WORK_GROWTH * first, (
        f"provenance work is super-linear in the irrelevant {axis}: {work} "
        f"(marginal {first:.0f} -> {second:.0f} units)"
    )


def test_long_irrelevant_prefix_suffix_is_bounded_and_exact() -> None:
    original = _long_irrelevant_case()
    assert len(original.source.encode("utf-8")) == 8_117
    case = _saved_native_case(original)
    assert len(case.source) == len(original.source) + len("const observedFetch=fetch;") + 8
    assert _runtime_traces(case) == tuple(scenario.requests for scenario in case.scenarios)

    # D6: boundedness is the provenance walk's counted work (identical on every machine and under
    # any load), not the worker's wall-clock time, whose timeout is only a hang guard. Smaller
    # irrelevant suffixes and branch prefixes are counted too: each added statement or branch
    # must cost about the same, never more the more code precedes it.
    ladder = (
        (_LONG_BRANCHES, _LONG_SUFFIX_WIDTH // 4),
        (_LONG_BRANCHES, _LONG_SUFFIX_WIDTH // 2),
        (_LONG_BRANCHES // 4, _LONG_SUFFIX_WIDTH),
        (_LONG_BRANCHES // 2, _LONG_SUFFIX_WIDTH),
    )
    sources = (
        case.source,
        *(_saved_native_case(_long_irrelevant_case(*shape)).source for shape in ladder),
    )
    (snapshot, work), *variants = _scanner_snapshots_with_work(sources)
    _assert_events_are_bounded_and_private(case.case_id, case.source, snapshot[1])
    assert snapshot == (case.expected_endpoints, _expected_events(case))
    # Every smaller variant is analysed exactly too: the same row and the same single event.
    assert [variant for variant, _units in variants] == [snapshot] * len(ladder)
    counted = dict(zip(ladder, (units for _variant, units in variants), strict=True))
    counted[(_LONG_BRANCHES, _LONG_SUFFIX_WIDTH)] = work
    assert 0 < work < _MAX_HTTP_FLOW_WORK
    _assert_linear_marginal_work(
        tuple(counted[(_LONG_BRANCHES, _LONG_SUFFIX_WIDTH // d)] for d in (4, 2, 1)),
        _LONG_SUFFIX_WIDTH // 4,
        "suffix",
    )
    _assert_linear_marginal_work(
        tuple(counted[(_LONG_BRANCHES // d, _LONG_SUFFIX_WIDTH)] for d in (4, 2, 1)),
        _LONG_BRANCHES // 4,
        "branches",
    )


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


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _ORIGINAL_CASES])
def test_original_ambient_getter_can_replace_transport(case: _Case) -> None:
    assert _runtime_traces(case) == tuple(scenario.requests for scenario in case.scenarios)
    assert _runtime_traces(case, getter_replaces_fetch=True) == tuple(() for _ in case.scenarios)
    assert _scanner_snapshot(case.source) == ((), _expected_events(case, original=True))
