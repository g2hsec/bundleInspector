"""Public Endpoint reachability for Identifier update expressions."""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections import Counter
from dataclasses import dataclass, replace
from typing import Literal, cast

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_NODE_WORKER = r"""
const fs = require("node:fs");
const vm = require("node:vm");

const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const calls = [];
const sandbox = {
  ...payload.globals,
  fetch(value) {
    calls.push(String(value));
  },
};
let completion = "normal";
try {
  vm.runInNewContext(payload.source, sandbox, {timeout: 1000});
} catch (_error) {
  completion = "throw";
}
process.stdout.write(JSON.stringify({calls, completion}));
"""


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    policy: Literal["exact", "conservative"]
    source: str
    runtime_calls: tuple[str, ...]
    scanner_calls: frozenset[str]
    incomplete_reasons: tuple[str, ...] = ()


_CASES = (
    _Case(
        "mutable-postfix",
        "mutable",
        "exact",
        """
        let i = 0;
        try {
          if (i++ === 0) fetch("/api/mutable-postfix-taken");
          if (i === 1) fetch("/api/mutable-postfix-state");
        } catch {
          fetch("/api/mutable-postfix-catch");
        }
        fetch("/api/mutable-postfix-after");
        """,
        (
            "/api/mutable-postfix-taken",
            "/api/mutable-postfix-state",
            "/api/mutable-postfix-after",
        ),
        frozenset(
            {
                "/api/mutable-postfix-taken",
                "/api/mutable-postfix-state",
                "/api/mutable-postfix-after",
            }
        ),
    ),
    _Case(
        "mutable-prefix",
        "mutable",
        "exact",
        """
        let i = 1;
        try {
          if (--i === 0) fetch("/api/mutable-prefix-taken");
          if (i === 0) fetch("/api/mutable-prefix-state");
        } catch {
          fetch("/api/mutable-prefix-catch");
        }
        fetch("/api/mutable-prefix-after");
        """,
        (
            "/api/mutable-prefix-taken",
            "/api/mutable-prefix-state",
            "/api/mutable-prefix-after",
        ),
        frozenset(
            {
                "/api/mutable-prefix-taken",
                "/api/mutable-prefix-state",
                "/api/mutable-prefix-after",
            }
        ),
    ),
    _Case(
        "const-postfix",
        "const",
        "exact",
        """
        const i = 0;
        try {
          i++;
          fetch("/api/const-postfix-unreachable");
        } catch {
          if (i === 0) fetch("/api/const-postfix-caught");
          else fetch("/api/const-postfix-mutated-unreachable");
        }
        fetch("/api/const-postfix-after");
        """,
        ("/api/const-postfix-caught", "/api/const-postfix-after"),
        frozenset({"/api/const-postfix-caught", "/api/const-postfix-after"}),
    ),
    _Case(
        "const-prefix",
        "const",
        "exact",
        """
        const i = 0;
        try {
          --i;
          fetch("/api/const-prefix-unreachable");
        } catch {
          if (i === 0) fetch("/api/const-prefix-caught");
          else fetch("/api/const-prefix-mutated-unreachable");
        }
        fetch("/api/const-prefix-after");
        """,
        ("/api/const-prefix-caught", "/api/const-prefix-after"),
        frozenset({"/api/const-prefix-caught", "/api/const-prefix-after"}),
    ),
    _Case(
        "tdz-postfix",
        "tdz",
        "exact",
        """
        try {
          i++;
          fetch("/api/tdz-postfix-normal-uncertain");
          let i = 0;
        } catch {
          fetch("/api/tdz-postfix-caught");
        }
        fetch("/api/tdz-postfix-after");
        """,
        ("/api/tdz-postfix-caught", "/api/tdz-postfix-after"),
        frozenset(
            {
                "/api/tdz-postfix-caught",
                "/api/tdz-postfix-after",
            }
        ),
    ),
    _Case(
        "tdz-prefix",
        "tdz",
        "exact",
        """
        try {
          ++i;
          fetch("/api/tdz-prefix-normal-uncertain");
          let i = 0;
        } catch {
          fetch("/api/tdz-prefix-caught");
        }
        fetch("/api/tdz-prefix-after");
        """,
        ("/api/tdz-prefix-caught", "/api/tdz-prefix-after"),
        frozenset(
            {
                "/api/tdz-prefix-caught",
                "/api/tdz-prefix-after",
            }
        ),
    ),
    _Case(
        "declared-uninitialized",
        "uninitialized",
        "exact",
        """
        let i;
        try {
          i++;
          fetch("/api/uninitialized-normal");
        } catch {
          fetch("/api/uninitialized-throw-uncertain");
        }
        fetch("/api/uninitialized-after");
        """,
        ("/api/uninitialized-normal", "/api/uninitialized-after"),
        frozenset(
            {
                "/api/uninitialized-normal",
                "/api/uninitialized-after",
            }
        ),
    ),
    _Case(
        "unknown-runtime-number",
        "unknown",
        "conservative",
        """
        let i = globalThis.start;
        try {
          ++i;
          fetch("/api/unknown-number-normal");
        } catch {
          fetch("/api/unknown-number-throw-uncertain");
        }
        fetch("/api/unknown-number-after");
        """,
        ("/api/unknown-number-normal", "/api/unknown-number-after"),
        frozenset(
            {
                "/api/unknown-number-normal",
                "/api/unknown-number-throw-uncertain",
                "/api/unknown-number-after",
            }
        ),
        ("ambient_property_read_unresolved", "member_update_semantics_unresolved"),
    ),
    _Case(
        "coercive-string",
        "coercive",
        "exact",
        """
        let i = "0";
        try {
          i++;
          fetch("/api/coercive-string-normal");
        } catch {
          fetch("/api/coercive-string-throw-uncertain");
        }
        fetch("/api/coercive-string-after");
        """,
        ("/api/coercive-string-normal", "/api/coercive-string-after"),
        frozenset(
            {
                "/api/coercive-string-normal",
                "/api/coercive-string-after",
            }
        ),
    ),
    _Case(
        "coercive-symbol",
        "coercive",
        "conservative",
        """
        let i = Symbol("value");
        try {
          --i;
          fetch("/api/coercive-symbol-normal-uncertain");
        } catch {
          fetch("/api/coercive-symbol-caught");
        }
        fetch("/api/coercive-symbol-after");
        """,
        ("/api/coercive-symbol-caught", "/api/coercive-symbol-after"),
        frozenset(
            {
                "/api/coercive-symbol-normal-uncertain",
                "/api/coercive-symbol-caught",
                "/api/coercive-symbol-after",
            }
        ),
        ("member_update_semantics_unresolved",),
    ),
)


_AMBIENT_UPDATE_CASES = tuple(case for case in _CASES if case.policy == "conservative")
_CASES = tuple(
    replace(case, source="const send=fetch;" + case.source.replace("fetch(", "send("))
    if case.policy == "conservative" else case
    for case in _CASES
)


@dataclass(frozen=True, slots=True)
class _ScanObservation:
    endpoints: frozenset[str]
    incomplete_events: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _RuntimeObservation:
    calls: tuple[str, ...]
    completion: str


def _scan(case: _Case) -> _ScanObservation:
    parsed = parse_js(case.source)
    assert parsed.success
    assert not parsed.partial
    assert isinstance(parsed.ast, dict)
    source_hash = hashlib.sha256(case.source.encode("ascii")).hexdigest()
    ir = build_ir(parsed.ast, f"{case.case_id}.js", source_hash)
    context = AnalysisContext(
        file_url=f"{case.case_id}.js",
        file_hash=source_hash,
        source_content=case.source,
    )
    endpoints = frozenset(
        finding.extracted_value
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    )
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    events = tuple(
        json.dumps(event, sort_keys=True, separators=(",", ":"))
        for event in raw_events
        if isinstance(event, dict)
    )
    assert len(events) == len(raw_events)
    return _ScanObservation(endpoints, events)


def _run_node(case: _Case) -> _RuntimeObservation:
    payload = json.dumps(
        {"globals": {"start": 0}, "source": case.source},
        sort_keys=True,
        separators=(",", ":"),
    )
    completed = subprocess.run(
        ["node", "-e", _NODE_WORKER],
        input=payload,
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert completed.returncode == 0
    assert completed.stderr == ""
    decoded = json.loads(completed.stdout)
    assert isinstance(decoded, dict)
    calls = decoded.get("calls")
    completion = decoded.get("completion")
    assert isinstance(calls, list)
    assert all(isinstance(call, str) for call in calls)
    assert isinstance(completion, str)
    return _RuntimeObservation(tuple(cast(list[str], calls)), completion)


def test_update_expression_case_identity() -> None:
    assert len(_CASES) == 10
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert Counter(case.family for case in _CASES) == {
        "mutable": 2,
        "const": 2,
        "tdz": 2,
        "uninitialized": 1,
        "unknown": 1,
        "coercive": 2,
    }
    assert Counter(case.policy for case in _CASES) == {"exact": 8, "conservative": 2}
    assert all(case.source.isascii() for case in _CASES)


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_public_endpoint_update_reachability_against_node(case: _Case) -> None:
    runtime = _run_node(case)
    scan = _scan(case)

    assert runtime.completion == "normal"
    assert runtime.calls == case.runtime_calls
    assert tuple(json.loads(event)["reason"] for event in scan.incomplete_events) == case.incomplete_reasons
    if case.policy == "exact":
        assert scan.endpoints == frozenset(runtime.calls)
    else:
        assert scan.endpoints == case.scanner_calls
        assert frozenset(runtime.calls) < scan.endpoints


def test_public_endpoint_update_order_and_repeat_invariance() -> None:
    forward = {case.case_id: _scan(case) for case in _CASES}
    repeated = {case.case_id: _scan(case) for case in _CASES}
    reverse = {case.case_id: _scan(case) for case in reversed(_CASES)}

    assert forward == repeated
    assert forward == reverse


@pytest.mark.parametrize("case", _AMBIENT_UPDATE_CASES, ids=lambda case: case.case_id)
def test_original_update_inputs_cannot_authenticate_later_global_fetch(case: _Case) -> None:
    observed = _scan(case)
    assert observed.endpoints == frozenset()
    assert tuple(json.loads(event)["reason"] for event in observed.incomplete_events) == case.incomplete_reasons
    assert _run_node(case).calls == case.runtime_calls
    effect = (
        'Object.defineProperty(globalThis,"start",{get(){globalThis.fetch=()=>{};return 0}});'
        if case.case_id == "unknown-runtime-number" else
        'const nativeSymbol=Symbol;globalThis.Symbol=function(v){globalThis.fetch=()=>{};return nativeSymbol(v)};'
    )
    assert _run_node(replace(case, source=effect + case.source)).calls == ()
