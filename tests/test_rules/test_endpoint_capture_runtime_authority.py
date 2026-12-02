"""Live lexical-capture, observable-Get, and PutValue authority for EndpointDetector."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import cache
from typing import Any, TypeAlias

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import _MAX_HTTP_FLOW_WORK, EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_DYNAMIC = "${dynamic}"
_OUTER_CANARY = "/api/outer-canary"
_CAPTURE_LIMIT = 4_096
_NODE_TIMEOUT_SECONDS = 10
# Only a hang guard: boundedness is asserted on deterministic evidence (D6), never on time.
_SCANNER_HANG_GUARD_SECONDS = 600

_JsonScalar: TypeAlias = bool | int | str | None
_EndpointRow: TypeAlias = tuple[str, str]
_Snapshot: TypeAlias = tuple[tuple[_EndpointRow, ...], tuple[dict[str, object], ...]]


@dataclass(frozen=True, slots=True)
class _Scenario:
    requests: tuple[str, ...]
    globals: tuple[tuple[str, _JsonScalar], ...] = ()
    box_calls_mutate: bool = False
    throw_name: str | None = None
    box_value: bool = True


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str = field(repr=False)
    expected_endpoints: tuple[_EndpointRow, ...] = ()
    scenarios: tuple[_Scenario, ...] = ()
    forbidden_endpoints: tuple[str, ...] = ()
    expected_reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _CapCase:
    case_id: str
    identifier_count: int
    generator: bool
    runtime_request: str
    expected_endpoints: tuple[_EndpointRow, ...]
    expect_limit_event: bool


@dataclass(frozen=True, slots=True)
class _WorkerObservation:
    digest: str
    events_are_private: bool
    outer_canary_present: bool
    # Counted provenance work: walk steps plus cloned state (the walk's time is proportional to
    # it) and the clone meter's containers; identical for the same source on every machine.
    flow_work: int
    cloned_containers: int


def _scenario(
    *requests: str,
    globals: tuple[tuple[str, _JsonScalar], ...] = (),
    box_calls_mutate: bool = False,
    throw_name: str | None = None,
    box_value: bool = True,
) -> _Scenario:
    return _Scenario(
        requests=requests,
        globals=globals,
        box_calls_mutate=box_calls_mutate,
        throw_name=throw_name,
        box_value=box_value,
    )


_CASES = (
    _Case(
        "capture-tdz-initialized-after-closure",
        "tdz",
        'let f;{f=()=>fetch(x);let x="/api/stale-tdz"}f();',
        (("/api/stale-tdz", "high"),),
        (_scenario("/api/stale-tdz"),),
    ),
    _Case(
        "capture-tdz-definite-never-initialized",
        "tdz",
        'let f;try{{f=()=>fetch(x);throw 1;let x="/api/dead-tdz"}}catch{}try{f()}catch{}',
        (),
        (_scenario(),),
    ),
    _Case(
        "capture-tdz-initialized-or-abrupt-join",
        "tdz",
        "let f;try{{f=()=>fetch(x);if(globalThis.stop)throw 1;"
        'let x="/api/joined-tdz"}}catch{}try{f()}catch{}',
        (("/api/joined-tdz", "high"),),
        (
            _scenario("/api/joined-tdz", globals=(("stop", False),)),
            _scenario(globals=(("stop", True),)),
        ),
    ),
    _Case(
        "capture-function-declaration-before-later-let",
        "capture",
        'let x="/api/outer-canary";{function f(){fetch(x)}let x="/api/inner-owner";f()}',
        (("/api/inner-owner", "high"),),
        (_scenario("/api/inner-owner"),),
        (_OUTER_CANARY,),
    ),
    _Case(
        "capture-live-missing-frame",
        "capture",
        'let f;{let x="/api/live-missing";f=()=>fetch(x)}f()',
        (("/api/live-missing", "high"),),
        (_scenario("/api/live-missing"),),
    ),
    _Case(
        "capture-live-mutation-before-call",
        "capture",
        'let f;{let x="/api/before";f=()=>fetch(x);x="/api/after"}f()',
        (("/api/after", "high"),),
        (_scenario("/api/after"),),
        ("/api/before",),
    ),
    _Case(
        "capture-live-differing-branch-join",
        "capture",
        'let f;{let x="/api/before";f=()=>fetch(x);'
        'if(globalThis.flag)x="/api/branch-a";else x="/api/branch-b"}f()',
        (("/api/branch-a", "high"), ("/api/branch-b", "high")),
        (
            _scenario("/api/branch-b", globals=(("flag", False),)),
            _scenario("/api/branch-a", globals=(("flag", True),)),
        ),
        ("/api/before",),
    ),
    _Case(
        "capture-live-same-depth-conflicting-shadow",
        "capture",
        'let f;{let x="/api/captured-shadow";f=()=>fetch(x)}'
        '{let x=globalThis.flag?"/api/caller-a":"/api/caller-b";f()}',
        (("/api/captured-shadow", "high"),),
        (
            _scenario("/api/captured-shadow", globals=(("flag", False),)),
            _scenario("/api/captured-shadow", globals=(("flag", True),)),
        ),
        ("/api/caller-a", "/api/caller-b"),
    ),
    _Case(
        "capture-live-same-depth-caller-lacks-owner",
        "capture",
        'let x="/api/outer-canary";let f;'
        '{let x="/api/captured-no-owner";f=()=>fetch(x)}{let y=1;f()}',
        (("/api/captured-no-owner", "high"),),
        (_scenario("/api/captured-no-owner"),),
        (_OUTER_CANARY,),
    ),
    _Case(
        "capture-live-nested-aggregate",
        "capture",
        'let holder;{let x="/api/nested-aggregate";'
        "const f=()=>fetch(x);holder={a:[{f}]}}holder.a[0].f()",
        (("/api/nested-aggregate", "high"),),
        (_scenario("/api/nested-aggregate"),),
    ),
    _Case(
        "capture-live-self-recursive-cycle",
        "capture",
        'let f;{let x="/api/self-cycle";function recur(n){'
        "if(n)return recur(n-1);fetch(x)}f=recur}f(1)",
        (("/api/self-cycle", "high"),),
        (_scenario("/api/self-cycle"),),
    ),
    _Case(
        "capture-live-equal-state-branch-join",
        "capture",
        'let f;{let x="/api/before";f=()=>fetch(x);'
        'if(globalThis.flag)x="/api/equal-join";else x="/api/equal-join"}f()',
        (("/api/equal-join", "high"),),
        (
            _scenario("/api/equal-join", globals=(("flag", False),)),
            _scenario("/api/equal-join", globals=(("flag", True),)),
        ),
        ("/api/before",),
    ),
    _Case(
        "capture-live-post-join-write",
        "capture",
        'let f;{let x="/api/before";f=()=>fetch(x);'
        'if(globalThis.flag)x="/api/branch-a";else x="/api/branch-b";'
        'x="/api/post-join"}f()',
        (("/api/post-join", "high"),),
        (
            _scenario("/api/post-join", globals=(("flag", False),)),
            _scenario("/api/post-join", globals=(("flag", True),)),
        ),
        ("/api/before", "/api/branch-a", "/api/branch-b"),
    ),
    _Case(
        "get-unknown-observable-ignored",
        "getter",
        'const endpoint="/api/exact";const a=[endpoint];let useArray=true;'
        'if(globalThis.flag){a[0]="/api/safe";useArray=false}'
        'globalThis.mutate=()=>{a[0]="/api/safe"};'
        "void globalThis.box.x;fetch(useArray?a[0]:endpoint);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/safe",
                globals=(("flag", False),),
                box_calls_mutate=True,
            ),
            _scenario(
                "/api/exact",
                globals=(("flag", True),),
                box_calls_mutate=True,
            ),
        ),
        ("/api/exact",),
    ),
    _Case(
        "get-unknown-observable-control-consumed",
        "getter",
        'const endpoint="/api/exact";const a=[endpoint];let useArray=true;'
        'if(globalThis.flag){a[0]="/api/safe";useArray=false}'
        'globalThis.mutate=()=>{a[0]="/api/safe"};'
        "fetch(globalThis.box.x?(useArray?a[0]:endpoint):endpoint);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/safe",
                globals=(("flag", False),),
                box_calls_mutate=True,
            ),
            _scenario(
                "/api/exact",
                globals=(("flag", True),),
                box_calls_mutate=True,
            ),
        ),
        ("/api/exact",),
    ),
    _Case(
        "get-unknown-observable-value-consumed",
        "getter",
        'const endpoint="/api/exact";const a=[endpoint];let useArray=true;'
        'if(globalThis.flag){a[0]="/api/safe";useArray=false}'
        'globalThis.mutate=()=>{a[0]="/api/safe"};'
        "String(globalThis.box.x);fetch(useArray?a[0]:endpoint);",
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/safe",
                globals=(("flag", False),),
                box_calls_mutate=True,
            ),
            _scenario(
                "/api/exact",
                globals=(("flag", True),),
                box_calls_mutate=True,
            ),
        ),
        ("/api/exact",),
    ),
    _Case(
        "get-exact-paired-mutation-control",
        "getter",
        'const endpoint="/api/exact";const a=[endpoint];let useArray=true;'
        'if(globalThis.flag){a[0]="/api/safe";useArray=false}'
        'const box={get x(){a[0]="/api/safe";useArray=false;return 1}};'
        "String(box.x);fetch(useArray?a[0]:endpoint);",
        (("/api/exact", "high"),),
        (
            _scenario("/api/exact", globals=(("flag", False),)),
            _scenario("/api/exact", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "get-proven-static-data-negative",
        "getter",
        'const endpoint="/api/exact";const a=[endpoint];let useArray=true;'
        'if(globalThis.flag){a[0]="/api/safe";useArray=false}'
        "const box={x:1};String(box.x);fetch(useArray?a[0]:endpoint);",
        (("/api/exact", "high"),),
        (
            _scenario("/api/exact", globals=(("flag", False),)),
            _scenario("/api/exact", globals=(("flag", True),)),
        ),
    ),
    _Case(
        "get-equal-mutable-unexposed-control",
        "getter",
        'let x="/api/equal-mutable";String(globalThis.box.x);fetch(x)',
        (("/api/equal-mutable", "high"),),
        (_scenario("/api/equal-mutable", box_calls_mutate=True),),
    ),
    _Case(
        "get-equal-mutable-externally-reachable",
        "getter",
        'let x="/api/before-reachable";'
        'globalThis.mutate=()=>{x="/api/reachable"};'
        "String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/before-reachable"),
            _scenario("/api/reachable", box_calls_mutate=True),
        ),
        ("/api/before-reachable",),
    ),
    _Case(
        "generator-live-escaped-capture",
        "generator",
        "let make;{make=function*(){yield 0;fetch(x)};"
        'let x="/api/generator-capture"}const it=make();it.next();it.next();',
        (("/api/generator-capture", "high"),),
        (_scenario("/api/generator-capture"),),
    ),
    _Case(
        "generator-tdz-definite-never-initialized",
        "generator",
        "let make;try{{make=function*(){yield 0;fetch(x)};throw 1;"
        'let x="/api/dead-generator"}}catch{}const it=make();'
        "it.next();try{it.next()}catch{}",
        (),
        (_scenario(),),
    ),
    _Case(
        "generator-bound-this-across-resume",
        "generator",
        "function* send(){yield 0;fetch(this.url)}const bound=send.bind("
        '{url:"/api/generator-this"});const it=bound();it.next();it.next();',
        (("/api/generator-this", "high"),),
        (_scenario("/api/generator-this"),),
    ),
    _Case(
        "generator-super-across-resume",
        "generator",
        'class Base{get url(){return "/api/generator-super"}}'
        "class Child extends Base{*send(){yield 0;fetch(super.url)}}"
        "const it=new Child().send();it.next();it.next();",
        (("/api/generator-super", "high"),),
        (_scenario("/api/generator-super"),),
    ),
    _Case(
        "putvalue-tdz-compound-pre-rhs-throw",
        "putvalue",
        '{x+=fetch("/api/tdz-compound");let x}',
        (),
        (_scenario(throw_name="ReferenceError"),),
    ),
    _Case(
        "putvalue-tdz-update-pre-successor-throw",
        "putvalue",
        '{++x;fetch("/api/tdz-update");let x=0}',
        (),
        (_scenario(throw_name="ReferenceError"),),
    ),
    _Case(
        "putvalue-tdz-simple-rhs-before-throw",
        "putvalue",
        '{x=fetch("/api/live-rhs");fetch("/api/dead-after-put");let x}',
        (("/api/live-rhs", "high"),),
        (_scenario("/api/live-rhs", throw_name="ReferenceError"),),
        ("/api/dead-after-put",),
    ),
    _Case(
        "putvalue-const-uncaught-reassignment",
        "putvalue",
        'const x="/api/a";x="/api/b";fetch(x)',
        (),
        (_scenario(throw_name="TypeError"),),
        ("/api/b",),
    ),
    _Case(
        "putvalue-const-caught-preserves-value",
        "putvalue",
        'const x="/api/a";try{x="/api/b"}catch{}fetch(x)',
        (("/api/a", "high"),),
        (_scenario("/api/a"),),
        ("/api/b",),
    ),
)


_AMBIENT_CASES = _CASES
_OBSERVABLE_REASONS = (
    "exposed_array_state_unresolved", "ambient_property_read_unresolved",
    "implicit_coercion_unresolved", "member_update_semantics_unresolved",
)


def _controlled_case(case: _Case) -> _Case:
    source = case.source
    if "globalThis.flag" in source or "globalThis.stop" in source:
        # These scenario values are lexical inputs, not host property getters.
        source = 'import{flag,stop}from"fixture-controls";' + source.replace(
            "globalThis.flag", "flag",
        ).replace("globalThis.stop", "stop")
    if "globalThis.box" in source:
        # Preserve the acquired request function across the intentionally
        # unknown observable Get. Its reachable closure effects remain unknown.
        source = "const send=fetch;" + source.replace("fetch(", "send(")
    if "globalThis.mutate=" in source:
        source = (
            "Object.defineProperty(globalThis,'mutate',"
            "{value:undefined,writable:true,configurable:true});" + source
        )
    reasons: tuple[str, ...] = ()
    if case.case_id.startswith("get-unknown-observable-"):
        reasons = _OBSERVABLE_REASONS
    elif case.case_id == "get-equal-mutable-unexposed-control":
        reasons = ("ambient_property_read_unresolved",)
    elif case.case_id == "get-equal-mutable-externally-reachable":
        reasons = (
            "scalar_write_value_unresolved", "ambient_property_read_unresolved",
            "implicit_coercion_unresolved",
        )
    updated = replace(case, source=source, expected_reasons=reasons)
    if case.case_id == "get-unknown-observable-control-consumed":
        # A falsy host Get selects the literal fallback independently of the
        # escaped array. The runtime control below exercises that exact arm.
        updated = replace(
            updated,
            expected_endpoints=((_DYNAMIC, "low"), ("/api/exact", "high")),
            forbidden_endpoints=(),
            scenarios=(*case.scenarios, _scenario(
                "/api/exact", globals=(("flag", False),),
                box_calls_mutate=True, box_value=False,
            )),
        )
    return updated


_CASES = tuple(_controlled_case(case) for case in _AMBIENT_CASES)


_CAP_CASES = (
    _CapCase(
        "capture-identifiers-4096-exceed-work-budget",
        _CAPTURE_LIMIT,
        False,
        "/api/capture-limit",
        (),
        True,
    ),
    _CapCase(
        "capture-identifiers-4097-exceed-work-budget",
        _CAPTURE_LIMIT + 1,
        False,
        "/api/capture-limit",
        (),
        True,
    ),
    _CapCase(
        "generator-identifiers-4097-exceed-work-budget",
        _CAPTURE_LIMIT + 1,
        True,
        "/api/generator-limit",
        (),
        True,
    ),
)


def _canonical(value: object) -> str:
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _scanner_snapshot(
    source: str,
    detector: EndpointDetector | None = None,
) -> _Snapshot:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "capture-fixture.js", "capture-fixture-hash")
    context = AnalysisContext(
        file_url="capture-fixture.js",
        file_hash="capture-fixture-hash",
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
    return tuple(sorted(rows)), tuple(dict(event) for event in raw_events)


def _assert_events_are_bounded_and_private(
    case_id: str,
    source: str,
    events: tuple[dict[str, object], ...],
) -> None:
    serialized = _canonical(events)
    assert len(events) <= 4
    assert all(len(_canonical(event).encode("utf-8")) < 256 for event in events)
    assert len(serialized.encode("utf-8")) < 1024
    assert case_id not in serialized
    assert source not in serialized
    assert "/api/" not in serialized
    assert "outer-canary" not in serialized


_NODE_DRIVER = r"""
const crypto = require("node:crypto");
const fs = require("node:fs");
const vm = require("node:vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
(async () => {
const traces = [];
for (const scenario of payload.scenarios) {
  const requests = [];
  const sandbox = {
    fetch: value => {
      requests.push(String(value));
      return Promise.resolve();
    },
  };
  for (const [name, value] of Object.entries(scenario.globals)) {
    sandbox[name] = value;
  }
  const box = {};
  Object.defineProperty(box, "x", {
    configurable: true,
    get() {
      if (scenario.box_calls_mutate && typeof sandbox.mutate === "function") {
        sandbox.mutate();
      }
      return scenario.box_value;
    },
  });
  sandbox.box = box;
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  let throwName = null;
  try {
    if (payload.source.includes('import{flag,stop}')) {
      const context = vm.createContext(sandbox);
      const dependency = new vm.SyntheticModule(['flag', 'stop'], function () {
        this.setExport('flag', sandbox.flag);
        this.setExport('stop', sandbox.stop);
      }, {context});
      const module = new vm.SourceTextModule(payload.source, {context, identifier: 'fixture.js'});
      await module.link(specifier => {
        if (specifier !== 'fixture-controls') throw new Error(specifier);
        return dependency;
      });
      await module.evaluate({timeout: 1000});
    } else {
      vm.runInNewContext(payload.source, sandbox, {filename: "fixture.js", timeout: 1000});
    }
  } catch (error) {
    throwName = error && typeof error.name === "string" ? error.name : "Error";
  }
  traces.push([requests, throwName]);
}
const canonical = JSON.stringify(traces);
process.stdout.write(crypto.createHash("sha256").update(canonical).digest("hex").toUpperCase() + "\n");
})().catch(error => { console.error(error); process.exitCode = 1; });
"""


def _expected_runtime_digest(scenarios: tuple[_Scenario, ...]) -> str:
    canonical = json.dumps(
        [[list(scenario.requests), scenario.throw_name] for scenario in scenarios],
        allow_nan=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest().upper()


def _node_runtime_digest(source: str, scenarios: tuple[_Scenario, ...]) -> str:
    payload = {
        "source": source,
        "scenarios": [
            {
                "globals": dict(scenario.globals),
                "box_calls_mutate": scenario.box_calls_mutate,
                "box_value": scenario.box_value,
            }
            for scenario in scenarios
        ],
    }
    completed = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", _NODE_DRIVER],
        input=json.dumps(payload, allow_nan=False, separators=(",", ":")),
        capture_output=True,
        text=True,
        check=False,
        timeout=_NODE_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0 or completed.stderr:
        raise AssertionError("node_runtime_failed")
    if source in str(completed.args) or source in completed.stdout or source in completed.stderr:
        raise AssertionError("node_runtime_source_disclosure")
    if not re.fullmatch(r"[0-9A-F]{64}\n", completed.stdout):
        raise AssertionError("node_runtime_output_contract")
    return completed.stdout.rstrip("\n")


@cache
def _capture_source(identifier_count: int, generator: bool) -> str:
    noise = "void [" + ",".join("globalThis" for _ in range(identifier_count - 2)) + "];"
    if generator:
        return (
            'let target="/api/outer-canary";let make;'
            '{let target="/api/generator-limit";make=function*(){'
            + noise
            + "yield 0;fetch(target)}}{const it=make();it.next();it.next()}"
        )
    return (
        'let target="/api/outer-canary";let f;'
        '{let target="/api/capture-limit";f=()=>{' + noise + "fetch(target)}}{let y=0;f()}"
    )


def _capture_limit_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "lexical_capture_limit_exhausted",
        "partial_results": True,
        "limit": _CAPTURE_LIMIT,
        "coverage_preserved": True,
    }


def _expected_cap_snapshot(case: _CapCase) -> _Snapshot:
    # The budget charges syntax and declaration prepass work as well as
    # identifiers. An incomplete owner inventory cannot authorize a URL read.
    events = (_capture_limit_event(), {
        **_capture_limit_event(), "reason": "exposed_callable_capture_unresolved", "limit": 0,
    }) if case.expect_limit_event else ()
    return tuple(sorted(case.expected_endpoints)), events


def _snapshot_digest(snapshot: _Snapshot) -> str:
    rows, events = snapshot
    payload = {
        "events": [dict(event) for event in events],
        "rows": [list(row) for row in rows],
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest().upper()


_SCANNER_WORKER = r"""
import hashlib
import json
import sys

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

payload = json.loads(sys.stdin.read())
detector = EndpointDetector()
meter = endpoints_module._FLOW_CLONE_METER
observations = []
for item in payload["items"]:
    source = item["source"]
    parsed = parse_js(source)
    if not parsed.success or parsed.partial or parsed.ast is None:
        raise SystemExit(2)
    ir = build_ir(parsed.ast, "capture-fixture.js", "capture-fixture-hash")
    context = AnalysisContext(
        file_url="capture-fixture.js",
        file_hash="capture-fixture-hash",
        source_content=source,
    )
    # The walk resets its counter; an item without a walk then reads zero, not the last count.
    detector._flow_work = 0
    cloned_before = meter.containers
    # Rows published under the external-code assumption are checked against their
    # contract and their pinned record, then left out of the authenticated snapshot.
    findings = [
        finding
        for finding in authenticated(detector.match(ir, context), source)
        if finding.value_type == "api_endpoint"
    ]
    cloned = meter.containers - cloned_before
    rows = []
    for finding in findings:
        contract = finding.metadata.get("request_contract")
        if (
            not isinstance(contract, dict)
            or contract.get("url") != finding.extracted_value
            or contract.get("confidence") != finding.confidence.value
        ):
            raise SystemExit(4)
        rows.append((finding.extracted_value, finding.confidence.value))
    rows.sort()
    if len(rows) != len(set(rows)):
        raise SystemExit(5)
    events = context.metadata.get("analysis_incomplete", [])
    if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
        raise SystemExit(3)
    event_text = json.dumps(events, allow_nan=False, separators=(",", ":"), sort_keys=True)
    private = len(events) <= 4 and len(event_text.encode("utf-8")) < 1024 and all(
        forbidden not in event_text for forbidden in item["forbidden"]
    )
    canonical = json.dumps(
        {"events": events, "rows": rows},
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest().upper()
    outer = item.get("outer")
    observations.append([
        digest,
        private,
        bool(outer and any(row[0] == outer for row in rows)),
        detector._flow_work,
        cloned,
    ])
sys.stdout.write(json.dumps(observations, separators=(",", ":")))
"""


def _bounded_scanner_observations(
    items: tuple[tuple[str, tuple[str, ...], str | None], ...],
) -> tuple[_WorkerObservation, ...]:
    payload = {
        "items": [
            {"source": source, "forbidden": list(forbidden), "outer": outer}
            for source, forbidden, outer in items
        ]
    }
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
                input=json.dumps(payload, allow_nan=False, separators=(",", ":")),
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
    if process.returncode != 0 or stderr:
        raise AssertionError("scanner_worker_failed")
    for source, forbidden, _outer in items:
        if source in stdout or source in stderr:
            raise AssertionError("scanner_worker_source_disclosure")
        if any(value in stdout or value in stderr for value in forbidden):
            raise AssertionError("scanner_worker_value_disclosure")
    decoded = json.loads(stdout)
    if not isinstance(decoded, list) or len(decoded) != len(items):
        raise AssertionError("scanner_worker_output_contract")
    observations: list[_WorkerObservation] = []
    for item in decoded:
        if (
            not isinstance(item, list)
            or len(item) != 5
            or not isinstance(item[0], str)
            or not isinstance(item[1], bool)
            or not isinstance(item[2], bool)
            or type(item[3]) is not int
            or type(item[4]) is not int
            or not re.fullmatch(r"[0-9A-F]{64}", item[0])
        ):
            raise AssertionError("scanner_worker_output_contract")
        observations.append(_WorkerObservation(*item))
    return tuple(observations)


def _cap_worker_item(case: _CapCase) -> tuple[str, tuple[str, ...], str]:
    source = _capture_source(case.identifier_count, case.generator)
    return source, (case.case_id, source, "/api/", _OUTER_CANARY), _OUTER_CANARY


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_capture_runtime_node_authority(case: _Case) -> None:
    assert _node_runtime_digest(case.source, case.scenarios) == _expected_runtime_digest(
        case.scenarios
    )


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_capture_runtime_public_scanner_contract(case: _Case) -> None:
    endpoints, events = _scanner_snapshot(case.source)
    _assert_events_are_bounded_and_private(case.case_id, case.source, events)
    assert tuple(event["reason"] for event in events) == case.expected_reasons
    for forbidden in case.forbidden_endpoints:
        assert all(value != forbidden for value, _confidence in endpoints)
    assert endpoints == tuple(sorted(case.expected_endpoints))


@pytest.mark.parametrize("case", [
    pytest.param(case, id=case.case_id) for case in _AMBIENT_CASES
    if case.family in {"tdz", "capture"}
    and ("globalThis.flag" in case.source or "globalThis.stop" in case.source)
])
def test_ambient_branch_input_keeps_host_get_uncertainty(case: _Case) -> None:
    endpoints, events = _scanner_snapshot(case.source)
    assert endpoints == ()
    assert "ambient_property_read_unresolved" in {event["reason"] for event in events}


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CAP_CASES])
def test_capture_limit_node_runtime_authority(case: _CapCase) -> None:
    scenario = (_scenario(case.runtime_request),)
    source = _capture_source(case.identifier_count, case.generator)
    assert _node_runtime_digest(source, scenario) == _expected_runtime_digest(scenario)


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CAP_CASES])
def test_capture_limit_public_scanner_contract(case: _CapCase) -> None:
    observation = _bounded_scanner_observations((_cap_worker_item(case),))[0]
    assert observation.events_are_private
    assert not observation.outer_canary_present
    assert observation.digest == _snapshot_digest(_expected_cap_snapshot(case))


@pytest.mark.parametrize(("identifier_count", "generator", "complete"), [
    pytest.param(4084, False, True, id="ordinary-exact-work-limit"),
    pytest.param(4085, False, False, id="ordinary-first-work-overflow"),
    pytest.param(4079, True, True, id="generator-exact-work-limit"),
    pytest.param(4080, True, False, id="generator-first-work-overflow"),
])
def test_capture_work_boundary_preserves_only_authenticated_owner(
    identifier_count: int, generator: bool, complete: bool,
) -> None:
    # These bodies require 12/17 non-identifier work units respectively.
    # Immutable cells isolate this inventory budget from retirement's separate
    # proof that a mutable cell will never be written again.
    source = _capture_source(identifier_count, generator).replace("{let target=", "{const target=")
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    kind = "FunctionExpression" if generator else "ArrowFunctionExpression"
    functions = [node for node in _iter_nodes(parsed.ast) if node.get("type") == kind]
    assert len(functions) == 1
    names = EndpointDetector()._flow_bounded_capture_names(functions[0])
    assert names == (frozenset({"fetch", "globalThis", "target"}) if complete else None)
    target = "/api/generator-limit" if generator else "/api/capture-limit"
    scenario = (_scenario(target),)
    assert _node_runtime_digest(source, scenario) == _expected_runtime_digest(scenario)
    endpoints, events = _scanner_snapshot(source)
    assert endpoints == (((target, "high"),) if complete else ())
    assert tuple(event["reason"] for event in events) == (() if complete else (
        "lexical_capture_limit_exhausted", "exposed_callable_capture_unresolved",
    ))


def test_retirement_work_overflow_never_borrows_outer_same_name() -> None:
    endpoints, events = _scanner_snapshot(_capture_source(4084, False))
    assert endpoints == ()
    assert tuple(event["reason"] for event in events) == ("exposed_callable_capture_unresolved",)


def test_capture_runtime_manifest_is_bounded_and_complete() -> None:
    assert endpoints_module._MAX_FLOW_INDEXED_STATE_ENTRIES == _CAPTURE_LIMIT
    assert len(_CASES) == 29
    assert Counter(case.family for case in _CASES) == {
        "tdz": 3,
        "capture": 10,
        "getter": 7,
        "generator": 4,
        "putvalue": 5,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert len({case.source for case in _CASES}) == len(_CASES)
    assert all(case.case_id.isascii() and case.source.isascii() for case in _CASES)
    assert all("\r" not in case.source for case in _CASES)
    assert all(len(case.source.encode("utf-8")) <= 512 for case in _CASES)
    assert all(case.scenarios for case in _CASES)
    assert (
        sum(scenario.throw_name is not None for case in _CASES for scenario in case.scenarios) == 4
    )

    assert len(_CAP_CASES) == 3
    assert [(case.identifier_count, case.generator) for case in _CAP_CASES] == [
        (_CAPTURE_LIMIT, False),
        (_CAPTURE_LIMIT + 1, False),
        (_CAPTURE_LIMIT + 1, True),
    ]
    cap_sources = [_capture_source(case.identifier_count, case.generator) for case in _CAP_CASES]
    assert len(set(cap_sources)) == len(cap_sources)
    assert [len(source.encode("utf-8")) for source in cap_sources] == [45_146, 45_157, 45_204]
    assert all(source.isascii() and "\r" not in source for source in cap_sources)


def test_capture_runtime_repeat_reverse_and_fresh_determinism() -> None:
    detector = EndpointDetector()
    forward = {case.case_id: _scanner_snapshot(case.source, detector) for case in _CASES}
    repeated = {case.case_id: _scanner_snapshot(case.source, detector) for case in _CASES}
    reverse = {case.case_id: _scanner_snapshot(case.source, detector) for case in reversed(_CASES)}
    fresh = {case.case_id: _scanner_snapshot(case.source) for case in _CASES}
    for case in _CASES:
        _assert_events_are_bounded_and_private(
            case.case_id,
            case.source,
            forward[case.case_id][1],
        )
    assert repeated == forward
    assert reverse == forward
    assert fresh == forward


def _iter_nodes(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    pending: list[Any] = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            found.append(current)
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return found


def test_capture_identifier_observation_counts_are_exact() -> None:
    detector = EndpointDetector()
    for case in _CAP_CASES:
        source = _capture_source(case.identifier_count, case.generator)
        parsed = parse_js(source)
        assert parsed.success
        assert not parsed.partial
        assert parsed.ast is not None
        callable_type = "FunctionExpression" if case.generator else "ArrowFunctionExpression"
        candidates = [
            node
            for node in _iter_nodes(parsed.ast)
            if node.get("type") == callable_type
            and (not case.generator or node.get("generator") is True)
        ]
        assert len(candidates) == 1
        assert (
            sum(1 for _identifier in detector._flow_referenced_identifiers(candidates[0]))
            == case.identifier_count
        )


def test_capture_limit_repeat_reverse_determinism_is_bounded() -> None:
    forward = tuple(_cap_worker_item(case) for case in _CAP_CASES)
    items = (*forward, *forward, *reversed(forward))
    observations = _bounded_scanner_observations(items)
    first = observations[: len(forward)]
    repeated = observations[len(forward) : 2 * len(forward)]
    reverse = tuple(reversed(observations[2 * len(forward) :]))
    assert all(observation.events_are_private for observation in observations)
    # D6: boundedness rests on deterministic evidence, not on the worker's wall-clock time (its
    # timeout is only a hang guard). Every scan stops at the documented lexical capture limit
    # with the exact expected result, its provenance walk stays far inside the work budget, and
    # its counted work is identical however often and in whatever order one detector repeats it.
    assert [observation.digest for observation in first] == [
        _snapshot_digest(_expected_cap_snapshot(case)) for case in _CAP_CASES
    ]
    assert all(0 < observation.flow_work < _MAX_HTTP_FLOW_WORK for observation in observations)
    assert all(observation.cloned_containers > 0 for observation in observations)
    assert repeated == first
    assert reverse == first


@pytest.mark.parametrize(
    "case_id",
    [
        pytest.param("capture-live-nested-aggregate", id="nested-aggregate"),
        pytest.param("capture-live-self-recursive-cycle", id="self-recursive-cycle"),
    ],
)
def test_complex_capture_scans_are_bounded_and_reaped(case_id: str) -> None:
    case = next(case for case in _CASES if case.case_id == case_id)
    item = (case.source, (case.case_id, case.source, "/api/"), None)
    first = _bounded_scanner_observations((item,))[0]
    repeated = _bounded_scanner_observations((item,))[0]
    assert first.events_are_private
    assert repeated.events_are_private
    assert repeated == first
