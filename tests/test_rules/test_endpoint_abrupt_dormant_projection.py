"""Completion-local program state for exported dormant HTTP closures."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_THROW_AFTER_WRITE = (
    'let i=0;function dormant(){fetch(i===1?"/api/safe":"/api/before")}'
    "globalThis.saved=dormant;i++;throw dormant;"
    'fetch("/api/dead-after-write");'
)
_THROW_BEFORE_WRITE = (
    'let i=0;function dormant(){fetch(i===1?"/api/safe":"/api/before")}'
    "globalThis.saved=dormant;throw dormant;i++;"
    'fetch("/api/dead-before-write");'
)
_NORMAL_COMPLETION = (
    'let i=0;function dormant(){fetch(i===1?"/api/safe":"/api/before")}'
    "globalThis.saved=dormant;i++;"
)
_CAUGHT_THROW = (
    'let i=0;function dormant(){fetch(i===1?"/api/safe":"/api/before")}'
    "globalThis.saved=dormant;try{i++;throw 0}catch{}"
)
_FINALLY_ABRUPT = (
    'let i=0;function dormant(){fetch(i===1?"/api/safe":"/api/before")}'
    "try{i++;throw 0}finally{globalThis.saved=dormant}"
    'fetch("/api/dead-finally-successor");'
)
_DECODED_THROW_AFTER_WRITE = (
    'let endpoint=atob("L2FwaS9hZG1pbi1leHBvcnQ=");'
    "function dormant(){fetch(endpoint)}globalThis.saved=dormant;"
    '(endpoint="/api/safe",(()=>{throw 0})());'
    'fetch("/api/dead-decoded-successor");'
)
_SAME_THROW_COMPLETION = (
    "let i=0;function dormant(){"
    'fetch(i===1?"/api/one":i===-1?"/api/two":"/api/zero")}'
    "globalThis.saved=dormant;"
    "if(globalThis.pick)i++;else i--;throw dormant;"
    'fetch("/api/dead-same-throw-successor");'
)
_MIXED_NORMAL_THROW_COMPLETIONS = (
    'let i=0;function dormant(){fetch(i===0?"/api/normal":"/api/throw")}'
    "globalThis.saved=dormant;"
    "if(globalThis.pick){i++;throw dormant}"
)

_NODE_WORKER = r"""
const fs = require("node:fs");
const vm = require("node:vm");

const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const observations = payload.scenarios.map((scenario) => {
  const calls = [];
  const sandbox = {
    atob(value) {
      return Buffer.from(value, "base64").toString("binary");
    },
    fetch(value) {
      calls.push(String(value));
    },
    pick: scenario.pick,
  };
  let completed = true;
  let thrownType = null;
  let invoked = null;
  try {
    vm.runInNewContext(payload.source, sandbox, {timeout: 1000});
  } catch (thrown) {
    completed = false;
    thrownType = typeof thrown;
    if (typeof thrown === "function") {
      thrown();
      invoked = "thrown";
    } else if (typeof sandbox.saved === "function") {
      sandbox.saved();
      invoked = "saved";
    }
  }
  if (completed && typeof sandbox.saved === "function") {
    sandbox.saved();
    invoked = "saved";
  }
  return {calls, completed, invoked, thrownType};
});
process.stdout.write(JSON.stringify(observations));
"""


def _scan(
    source: str,
    *,
    detector: EndpointDetector | None = None,
) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    parsed = parse_js(source)
    assert parsed.success
    assert isinstance(parsed.ast, dict)
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    findings = tuple((detector or EndpointDetector()).match(ir, context))
    assert not context.metadata.get("analysis_incomplete")
    return tuple(
        sorted(
            (
                finding.extracted_value,
                finding.confidence.value,
                tuple(finding.metadata.get("request_contract", {}).get("notes", ())),
            )
            for finding in findings
            if finding.value_type == "api_endpoint"
        )
    )


def _node_observations(
    source: str,
    scenarios: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    completed = subprocess.run(
        ["node", "-e", _NODE_WORKER],
        input=json.dumps({"source": source, "scenarios": scenarios}),
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    decoded = json.loads(completed.stdout)
    assert isinstance(decoded, list)
    assert all(isinstance(item, dict) for item in decoded)
    return decoded


def test_abrupt_program_projects_executed_prefix_to_dormant_export() -> None:
    assert _node_observations(_THROW_AFTER_WRITE, ({},)) == [
        {
            "calls": ["/api/safe"],
            "completed": False,
            "invoked": "thrown",
            "thrownType": "function",
        }
    ]

    assert _scan(_THROW_AFTER_WRITE) == (("/api/safe", "high", ()),)


def test_equivalent_terminal_call_throws_do_not_spend_path_budget() -> None:
    source = "".join(
        f'const cleanMape{index:03}=atob("YQ==");' for index in range(40)
    ) + 'fetch("/api/live");'

    assert _scan(source) == (("/api/live", "high", ()),)


def test_equivalent_unbound_member_assignment_throws_do_not_spend_path_budget() -> None:
    source = "".join(
        f'target.textContent="safe value {index}";' for index in range(40)
    )

    assert _scan(source) == ()


def test_distinct_terminal_throw_values_still_spend_path_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector = EndpointDetector()
    events: list[dict[str, Any]] = []

    def record_incomplete(**payload: Any) -> None:
        events.append(payload)

    monkeypatch.setattr(detector, "_record_endpoint_incomplete", record_incomplete)
    exits = tuple(
        endpoints_module._FlowStatementExit(
            endpoints_module._FLOW_THROW,
            [{}],
            {
                "kind": "static_string",
                "state": {"value": f"value-{index}"},
                "was_http": False,
                "declared": False,
            },
        )
        for index in range(33)
    )

    bounded = detector._flow_bound_statement_exits(
        exits,
        {},
        reconverge_terminal_program_throws=True,
    )

    assert len(bounded) == 1
    assert events[0] == {
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "limit": 32,
    }


@pytest.mark.parametrize(
    ("source", "runtime", "expected"),
    (
        (
            _THROW_BEFORE_WRITE,
            {
                "calls": ["/api/before"],
                "completed": False,
                "invoked": "thrown",
                "thrownType": "function",
            },
            (("/api/before", "high", ()),),
        ),
        (
            _NORMAL_COMPLETION,
            {
                "calls": ["/api/safe"],
                "completed": True,
                "invoked": "saved",
                "thrownType": None,
            },
            (("/api/safe", "high", ()),),
        ),
        (
            _CAUGHT_THROW,
            {
                "calls": ["/api/safe"],
                "completed": True,
                "invoked": "saved",
                "thrownType": None,
            },
            (("/api/safe", "high", ()),),
        ),
        (
            _FINALLY_ABRUPT,
            {
                "calls": ["/api/safe"],
                "completed": False,
                "invoked": "saved",
                "thrownType": "number",
            },
            (("/api/safe", "high", ()),),
        ),
    ),
    ids=(
        "throw-before-write",
        "normal-completion",
        "caught-throw",
        "finally-preserves-abrupt-prefix",
    ),
)
def test_completion_controls_preserve_only_executed_state(
    source: str,
    runtime: dict[str, Any],
    expected: tuple[tuple[str, str, tuple[str, ...]], ...],
) -> None:
    assert _node_observations(source, ({},)) == [runtime]
    assert _scan(source) == expected


def test_decoded_abrupt_export_is_conservative_without_false_exact_value() -> None:
    assert _node_observations(_DECODED_THROW_AFTER_WRITE, ({},)) == [
        {
            "calls": ["/api/safe"],
            "completed": False,
            "invoked": "saved",
            "thrownType": "number",
        }
    ]

    # The valid atob call and the later explicit throw are two same-kind abrupt paths in
    # the bounded model. Their closure states must join instead of claiming either literal.
    assert _scan(_DECODED_THROW_AFTER_WRITE) == (
        (
            "${dynamic}",
            "low",
            ("URL remained dynamic after bounded static resolution",),
        ),
    )


def test_same_throw_completion_joins_states_without_fabricating_successor() -> None:
    assert _node_observations(
        _SAME_THROW_COMPLETION,
        ({"pick": True}, {"pick": False}),
    ) == [
        {
            "calls": ["/api/one"],
            "completed": False,
            "invoked": "thrown",
            "thrownType": "function",
        },
        {
            "calls": ["/api/two"],
            "completed": False,
            "invoked": "thrown",
            "thrownType": "function",
        },
    ]
    assert _scan(_SAME_THROW_COMPLETION) == (
        (
            "${dynamic}",
            "low",
            ("URL remained dynamic after bounded static resolution",),
        ),
    )


def test_mixed_normal_and_throw_completions_are_not_cross_joined() -> None:
    assert _node_observations(
        _MIXED_NORMAL_THROW_COMPLETIONS,
        ({"pick": False}, {"pick": True}),
    ) == [
        {
            "calls": ["/api/normal"],
            "completed": True,
            "invoked": "saved",
            "thrownType": None,
        },
        {
            "calls": ["/api/throw"],
            "completed": False,
            "invoked": "thrown",
            "thrownType": "function",
        },
    ]
    assert _scan(_MIXED_NORMAL_THROW_COMPLETIONS) in (
        (("/api/normal", "high", ()),),
        (("/api/normal", "high", ()), ("/api/throw", "high", ())),
    )


def test_public_scans_are_repeat_and_order_invariant() -> None:
    cases = (
        _THROW_AFTER_WRITE,
        _THROW_BEFORE_WRITE,
        _NORMAL_COMPLETION,
        _CAUGHT_THROW,
        _FINALLY_ABRUPT,
        _DECODED_THROW_AFTER_WRITE,
        _SAME_THROW_COMPLETION,
        _MIXED_NORMAL_THROW_COMPLETIONS,
    )
    expected = {source: _scan(source) for source in cases}

    for order in (cases, tuple(reversed(cases)), cases):
        detector = EndpointDetector()
        assert {source: _scan(source, detector=detector) for source in order} == expected
