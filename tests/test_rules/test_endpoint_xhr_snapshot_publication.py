"""Retained completion snapshots must not overwrite published XHR lifecycle state."""

from __future__ import annotations

from copy import deepcopy

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module


def _request(headers, body=None):
    return {
        module.EndpointDetector._FLOW_XHR_OCCURRENCE_SLOT: 1,
        "kind": "xhr",
        "provenance": "xhr_allocation",
        "url": "/api/lifecycle",
        "method": "POST",
        "base_url": "",
        "base_headers": {},
        "extra_headers": dict(headers),
        "body_node": body,
        "notes": ["fixture"],
    }


def _environment(headers):
    binding = {"kind": "xhr", "state": {"active_request": _request(headers)}}
    return [{"xhr": binding, "alias": binding}]


def _detector():
    detector = module.EndpointDetector()
    canonical = _request({"X-Latest": "sent"}, {"type": "Literal", "value": "sent=1"})
    detector._flow_xhr_occurrence_records = {1: canonical}
    return detector, canonical


def _contract(source):
    parsed = parse_js(source)
    assert parsed.success
    context = AnalysisContext(file_url="fixture.js", file_hash="hash", source_content=source)
    findings = [
        finding
        for finding in module.EndpointDetector().match(
            build_ir(parsed.ast, "fixture.js", "hash"), context
        )
        if finding.value_type == "api_endpoint"
    ]
    assert len(findings) == 1
    return findings[0].metadata["request_contract"]


@pytest.mark.parametrize("suffix", ["", "const later = 1;", "unrelated();", "throw 'stop';"])
def test_later_completion_snapshots_do_not_erase_sent_request(suffix):
    source = (
        """
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/lifecycle');
        xhr.setRequestHeader('X-Latest', 'sent');
        xhr.send('sent=1');
    """
        + suffix
    )
    contract = _contract(source)
    assert contract["headers"] == {"X-Latest": "sent"}
    assert contract["body"]["kind"] == "urlencoded"
    assert contract["body"]["shape"] == {"sent": "string"}


@pytest.mark.parametrize(
    ("statements", "headers"),
    [
        (
            """
            if (flag) {
                xhr.setRequestHeader('X-Common', 'yes');
                xhr.setRequestHeader('X-Branch', 'a');
            } else {
                xhr.setRequestHeader('X-Common', 'yes');
                xhr.setRequestHeader('X-Branch', 'b');
            }
            xhr.send('body=1');
            """,
            {"X-Common": "yes"},
        ),
        (
            "if(flag){xhr.setRequestHeader('X-Branch','yes');}xhr.send('body=1');",
            {},
        ),
        (
            """
            try { throw 'stop'; }
            catch(error) { xhr.setRequestHeader('X-Catch','yes'); }
            xhr.send('body=1');
            """,
            {"X-Catch": "yes"},
        ),
        (
            """
            try { throw 'stop'; }
            finally { xhr.setRequestHeader('X-Final','yes'); xhr.send('body=1'); }
            """,
            {"X-Final": "yes"},
        ),
    ],
    ids=["common-branch", "conditional-header", "catch", "finally"],
)
def test_live_successors_still_publish_guaranteed_xhr_state(statements, headers):
    contract = _contract(
        "const xhr=new XMLHttpRequest();xhr.open('POST','/api/lifecycle');" + statements
    )
    assert contract["headers"] == headers
    assert contract["body"]["kind"] == "urlencoded"
    assert contract["body"]["shape"] == {"body": "string"}


def test_reconverging_terminal_throws_only_changes_owned_snapshots():
    detector, canonical = _detector()
    before = deepcopy(canonical)
    left, right = _environment({}), _environment({"X-Older": "before-send"})
    source_copies = deepcopy((left, right))
    result = detector._flow_bound_statement_exits(
        (
            module._FlowStatementExit(module._FLOW_THROW, left),
            module._FlowStatementExit(module._FLOW_THROW, right),
        ),
        {},
        reconverge_terminal_program_throws=True,
    )
    assert canonical == before
    assert (left, right) == source_copies
    assert len(result) == 1
    assert result[0].completion == module._FLOW_THROW
    assert result[0].env[0]["xhr"]["state"] is result[0].env[0]["alias"]["state"]
    assert result[0].env[0]["xhr"]["state"]["active_request"]["extra_headers"] == {}


@pytest.mark.parametrize(
    "kind", ["statement-normal", "statement-throw", "expression-normal", "expression-throw"]
)
def test_path_cap_compaction_does_not_publish_a_retained_snapshot(monkeypatch, kind):
    detector, canonical = _detector()
    before = deepcopy(canonical)
    incomplete = []
    monkeypatch.setattr(module, "_MAX_HTTP_FLOW_PATHS", 1)
    monkeypatch.setattr(
        detector, "_record_endpoint_incomplete", lambda **details: incomplete.append(details)
    )
    environments = [_environment({}), _environment({"X-Older": "before-send"})]
    if kind.startswith("statement"):
        completion = module._FLOW_NORMAL if kind.endswith("normal") else module._FLOW_THROW
        result = detector._flow_bound_statement_exits(
            tuple(module._FlowStatementExit(completion, env) for env in environments), {}
        )
    else:
        outcome = "normal" if kind.endswith("normal") else "throw"
        result = detector._flow_bound_expression_exits(
            tuple(
                module._FlowExpressionExit(outcome, detector._flow_unknown(), env)
                for env in environments
            ),
            {},
        )
    assert canonical == before
    assert len(result) == 1
    assert incomplete == [
        {"phase": "http_provenance", "reason": "provenance_budget_exhausted", "limit": 1}
    ]


@pytest.mark.parametrize("count", [1, 2, 3])
def test_live_merge_publishes_only_the_final_state(monkeypatch, count):
    detector, canonical = _detector()
    environments = [_environment({"X-Common": "yes", f"X-Branch-{i}": "no"}) for i in range(count)]
    target = [{}]
    publications = []
    native_sync = detector._flow_sync_xhr_env

    def sync(env):
        publications.append(deepcopy(env))
        native_sync(env)

    monkeypatch.setattr(detector, "_flow_sync_xhr_env", sync)
    detector._flow_join_many_envs(target, environments)
    expected = {"X-Common": "yes"}
    if count == 1:
        expected["X-Branch-0"] = "no"
    assert canonical["extra_headers"] == expected
    assert publications == [target]
    assert target[0]["xhr"]["state"] is target[0]["alias"]["state"]
    target[0]["xhr"]["state"]["active_request"]["extra_headers"]["X-After"] = "local"
    assert canonical["extra_headers"] == expected
    assert "X-After" not in environments[0][0]["xhr"]["state"]["active_request"]["extra_headers"]


def test_committing_one_normal_exit_still_publishes_its_guaranteed_state():
    detector, canonical = _detector()
    target = [{}]
    detector._flow_commit_statement_exits(
        target,
        (
            module._FlowStatementExit(module._FLOW_THROW, _environment({"X-Stale": "no"})),
            module._FlowStatementExit(module._FLOW_NORMAL, _environment({"X-Common": "yes"})),
        ),
    )
    assert canonical["extra_headers"] == {"X-Common": "yes"}
    assert target[0]["xhr"]["state"]["active_request"]["extra_headers"] == {"X-Common": "yes"}


def test_terminal_compatibility_projection_does_not_republish_old_request():
    detector, canonical = _detector()
    before = deepcopy(canonical)
    target = [{}]
    detector._flow_commit_statement_exits(
        target,
        (module._FlowStatementExit(module._FLOW_THROW, _environment({"X-Stale": "no"})),),
    )
    assert canonical == before
    assert target[0]["xhr"]["state"]["active_request"]["extra_headers"] == {"X-Stale": "no"}
